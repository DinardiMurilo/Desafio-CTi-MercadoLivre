from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from meli_cti.reporting import ThreatIntelligenceReport


@dataclass(frozen=True, slots=True)
class StoredScan:
    id: int
    sha256: str
    queried_at: str
    status: str
    family: str | None
    confidence: str
    report: ThreatIntelligenceReport


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
        with self._connection() as connection:
            connection.executescript(schema)

    def healthcheck(self) -> bool:
        try:
            with self._connection() as connection:
                return connection.execute("SELECT 1").fetchone()[0] == 1
        except sqlite3.Error:
            return False

    def save_report(self, report: ThreatIntelligenceReport, status: str) -> int:
        queried_at = datetime.now(timezone.utc).isoformat()
        agent = report.agentic_analysis
        family = agent.classification.family if agent else report.classification.family
        confidence = agent.classification.confidence if agent else report.confidence
        provider = agent.model_provider if agent else None
        model_name = agent.model_name if agent else None
        report_json = report.model_dump_json()

        with self._connection() as connection:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO scans(
                        sha256, queried_at, status, family, confidence,
                        model_provider, model_name, report_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report.sample_sha256,
                        queried_at,
                        status,
                        family,
                        confidence,
                        provider,
                        model_name,
                        report_json,
                    ),
                )
                scan_id = int(cursor.lastrowid)
                self._insert_indicators(connection, scan_id, report)
                self._insert_analysis(connection, scan_id, report)
        return scan_id

    def get_latest(self, sha256: str) -> StoredScan | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT id, sha256, queried_at, status, family, confidence, report_json
                FROM scans WHERE sha256 = ?
                ORDER BY queried_at DESC, id DESC LIMIT 1
                """,
                (sha256.lower(),),
            ).fetchone()
        return self._stored_scan(row) if row else None

    def get_by_id(self, scan_id: int) -> StoredScan | None:
        with self._connection() as connection:
            row = connection.execute(
                """SELECT id, sha256, queried_at, status, family, confidence, report_json
                   FROM scans WHERE id = ?""",
                (scan_id,),
            ).fetchone()
        return self._stored_scan(row) if row else None

    def list_history(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT id, sha256, queried_at, status, family, confidence,
                       model_provider, model_name
                FROM scans ORDER BY queried_at DESC, id DESC LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def search_indicators(
        self,
        indicator_type: str | None = None,
        value: str | None = None,
        sha256: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        conditions: list[str] = []
        parameters: list[Any] = []
        if indicator_type:
            conditions.append("i.type = ?")
            parameters.append(indicator_type)
        if value:
            conditions.append("i.value LIKE ? ESCAPE '\\'")
            parameters.append(f"%{_escape_like(value)}%")
        if sha256:
            conditions.append("s.sha256 = ?")
            parameters.append(sha256.lower())
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        parameters.extend([limit, offset])
        query = f"""
            SELECT i.id, i.scan_id, s.sha256, i.type, i.value, i.source,
                   i.relationship, i.classification, i.confidence,
                   i.evidence, i.observed_at
            FROM indicators i
            JOIN scans s ON s.id = i.scan_id
            {where}
            ORDER BY i.id DESC LIMIT ? OFFSET ?
        """
        with self._connection() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return [dict(row) for row in rows]

    def duplicate_indicators(self, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        """Repeated canonical indicators across distinct scans, not repeated sources."""
        with self._connection() as connection:
            rows = connection.execute(
                """SELECT type, value, COUNT(DISTINCT scan_id) AS scan_count,
                          COUNT(*) AS observation_count
                   FROM indicators GROUP BY type, value
                   HAVING COUNT(DISTINCT scan_id) > 1
                   ORDER BY scan_count DESC, type, value LIMIT ? OFFSET ?""",
                (limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    @staticmethod
    def _stored_scan(row: sqlite3.Row) -> StoredScan:
        return StoredScan(
            id=row["id"],
            sha256=row["sha256"],
            queried_at=row["queried_at"],
            status=row["status"],
            family=row["family"],
            confidence=row["confidence"],
            report=ThreatIntelligenceReport.model_validate_json(row["report_json"]),
        )

    @staticmethod
    def _insert_indicators(
        connection: sqlite3.Connection, scan_id: int, report: ThreatIntelligenceReport
    ) -> None:
        records = []
        for indicator in report.indicators:
            for observation in indicator.observations:
                records.append(
                    (
                        scan_id,
                        indicator.type,
                        indicator.value,
                        observation.source,
                        observation.relationship,
                        indicator.classification,
                        indicator.relationship_confidence,
                        observation.evidence,
                        observation.observed_at.isoformat() if observation.observed_at else None,
                    )
                )
        connection.executemany(
            """
            INSERT OR IGNORE INTO indicators(
                scan_id, type, value, source, relationship, classification,
                confidence, evidence, observed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            records,
        )

    @staticmethod
    def _insert_analysis(
        connection: sqlite3.Connection, scan_id: int, report: ThreatIntelligenceReport
    ) -> None:
        agent = report.agentic_analysis
        technical = agent.narrative.technical_analysis if agent else "\n".join(
            finding.statement for finding in report.key_findings
        )
        ttps = (
            [item.model_dump(mode="json") for item in agent.mitre_assessment.techniques]
            if agent
            else report.mitre_attack
        )
        recommendations = (
            agent.narrative.recommendations if agent else report.defensive_recommendations
        )
        conclusion = agent.narrative.conclusion if agent else report.conclusion
        connection.execute(
            """
            INSERT INTO analysis(
                scan_id, executive_summary, technical_analysis, ttps_json,
                recommendations_json, conclusion
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                agent.narrative.executive_summary if agent else report.executive_summary,
                technical,
                json.dumps(ttps, ensure_ascii=False),
                json.dumps(recommendations, ensure_ascii=False),
                conclusion,
            ),
        )


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
