import json
import sqlite3

import pytest

from meli_cti.database import Database
from meli_cti.html_report import render_html_report
from meli_cti.reporting import ThreatIntelligenceReport
from test_html_report import _agent_payload


BLOCK = "Bloquear preventivamente os endereços IP e domínios associados nos perímetros de rede."
HUNT = "Realizar varreduras por arquivos .plist nos diretórios de Launch Agents."


def _legacy_payload(recommendation=BLOCK):
    payload = _agent_payload()
    payload["defensive_recommendations"] = [recommendation, HUNT]
    payload["agentic_analysis"]["narrative"]["recommendations"] = [recommendation, HUNT]
    return payload


@pytest.mark.parametrize("recommendation", [
    BLOCK, "Block all associated infrastructure.", "Adicionar os destinos à lista de bloqueio.",
    "Deny outbound connections to the reported IPs and domains.",
])
def test_unconfirmed_network_blocking_is_withheld_in_both_json_locations(recommendation):
    report = ThreatIntelligenceReport.model_validate(_legacy_payload(recommendation))

    assert recommendation not in report.defensive_recommendations
    assert recommendation not in report.agentic_analysis.narrative.recommendations
    assert HUNT in report.defensive_recommendations
    assert HUNT in report.agentic_analysis.narrative.recommendations
    assert len(report.recommendation_reviews) == 1
    assert report.recommendation_reviews[0].original == recommendation
    assert report.recommendation_reviews[0].status == "pending_analyst_review"
    assert "unknown" in report.recommendation_reviews[0].reason
    assert any("antes de qualquer bloqueio" in item for item in report.defensive_recommendations)
    assert BLOCK not in render_html_report(report)
    assert "Propostas de bloqueio retidas para revisão" in render_html_report(report)


@pytest.mark.parametrize("recommendation", [
    "Não bloquear infraestrutura apenas por uma relação de terceiros.",
    "Correlacionar conexões com os processos antes de bloquear infraestrutura.",
    "Validate network indicators before blocking.",
    "Bloquear o hash da amostra confirmada na política do EDR.",
])
def test_protective_or_file_specific_advice_is_preserved(recommendation):
    report = ThreatIntelligenceReport.model_validate(_legacy_payload(recommendation))

    assert recommendation in report.defensive_recommendations
    assert report.recommendation_reviews == []


def test_review_is_idempotent_and_does_not_change_evidence_or_technical_narrative():
    payload = _legacy_payload()
    once = ThreatIntelligenceReport.model_validate(payload)
    twice = ThreatIntelligenceReport.model_validate_json(once.model_dump_json())

    assert twice.model_dump() == once.model_dump()
    assert once.agentic_analysis.narrative.technical_analysis == payload["agentic_analysis"]["narrative"]["technical_analysis"]
    assert once.evidence_ledger[0].statement == payload["evidence_ledger"][0]["statement"]


def test_cached_legacy_scan_is_reviewed_without_recollection_or_rewriting_original(tmp_path):
    database = Database(tmp_path / "cti.db")
    database.initialize()
    raw = json.dumps(_legacy_payload(), ensure_ascii=False)
    with sqlite3.connect(database.path) as connection:
        connection.execute(
            "INSERT INTO scans(sha256, queried_at, status, confidence, report_json) VALUES (?, ?, ?, ?, ?)",
            (_legacy_payload()["sample_sha256"], "2026-12-08T00:00:00Z", "complete", "medium", raw),
        )

    stored = database.get_latest(_legacy_payload()["sample_sha256"])

    assert BLOCK not in stored.report.defensive_recommendations
    assert stored.report.recommendation_reviews[0].original == BLOCK
    with sqlite3.connect(database.path) as connection:
        assert connection.execute("SELECT report_json FROM scans").fetchone()[0] == raw
