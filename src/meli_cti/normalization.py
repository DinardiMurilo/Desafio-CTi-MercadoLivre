from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, Field

from meli_cti.models import HashInvestigation

IndicatorType = Literal["sha256", "sha1", "md5", "ipv4", "ipv6", "domain", "url", "file_name"]
Confidence = Literal["high", "medium", "low", "unknown"]

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE,
)


class IndicatorObservation(BaseModel):
    source: str
    relationship: str
    evidence: str
    observed_at: datetime | None = None


class NormalizedIndicator(BaseModel):
    type: IndicatorType
    value: str
    original_values: list[str]
    classification: Literal["malicious", "suspicious", "benign", "unknown"] = "unknown"
    relationship_confidence: Confidence
    observations: list[IndicatorObservation]


class EvidenceRecord(BaseModel):
    id: str
    statement: str
    source: str
    evidence_type: Literal["confirmed_fact", "third_party_assessment", "hypothesis"]
    confidence: Confidence
    observed_at: datetime | None = None


class NormalizedInvestigation(BaseModel):
    sha256: str
    collection_status: str
    sources_ok: list[str]
    sources_failed: dict[str, str]
    indicators: list[NormalizedIndicator]
    evidence: list[EvidenceRecord]
    detection_labels: dict[str, list[str]] = Field(default_factory=dict)
    detection_statistics: dict[str, dict[str, int]] = Field(default_factory=dict)
    source_warnings: dict[str, list[str]] = Field(default_factory=dict)
    intelligence_gaps: list[str] = Field(default_factory=list)


def normalize_investigation(investigation: HashInvestigation) -> NormalizedInvestigation:
    buckets: dict[tuple[str, str], dict] = {}
    evidence: list[EvidenceRecord] = []
    sources_ok: list[str] = []
    sources_failed: dict[str, str] = {}
    detection_labels: dict[str, list[str]] = {}
    detection_statistics: dict[str, dict[str, int]] = {}
    source_warnings: dict[str, list[str]] = {}

    def record(statement: str, source: str, evidence_type: str, confidence: Confidence, observed_at=None):
        evidence.append(
            EvidenceRecord(
                id=f"E{len(evidence) + 1:03d}",
                statement=statement,
                source=source,
                evidence_type=evidence_type,
                confidence=confidence,
                observed_at=observed_at,
            )
        )

    for result in investigation.sources:
        if result.status != "ok" or result.facts is None:
            sources_failed[result.source] = result.error_code or result.status
            continue
        sources_ok.append(result.source)
        if result.warnings:
            source_warnings[result.source] = result.warnings
        facts = result.facts
        for statement in result.behavioral_evidence:
            record(statement, result.source, "third_party_assessment", "medium", result.retrieved_at)
        for indicator_type, value in (
            ("sha256", facts.sha256),
            ("sha1", facts.sha1),
            ("md5", facts.md5),
            ("file_name", facts.file_name),
        ):
            if value:
                _add_indicator(
                    buckets,
                    indicator_type,
                    value,
                    result.source,
                    "sample_metadata",
                    "reportado como metadado da amostra",
                    facts.first_seen,
                )
        record(
            f"Fonte retornou metadados para SHA-256 {facts.sha256}.",
            result.source,
            "confirmed_fact",
            "high",
            result.retrieved_at,
        )
        if facts.detection_names:
            detection_labels[result.source] = sorted(set(facts.detection_names))
            record(
                f"Fonte reportou {len(detection_labels[result.source])} rótulos de detecção de terceiros: {detection_labels[result.source]!r}.",
                result.source,
                "third_party_assessment",
                "medium",
                facts.last_analysis,
            )
        if facts.detection_stats:
            detection_statistics[result.source] = facts.detection_stats.model_dump()
            record(
                "Fonte reportou estatísticas de antivírus; são sinais de reputação, não prova de comportamento.",
                result.source,
                "third_party_assessment",
                "medium",
                facts.last_analysis,
            )
        for related in result.related_artifacts:
            _add_indicator(
                buckets,
                related.type,
                related.value,
                result.source,
                related.relationship,
                f"relação reportada pela fonte: {related.relationship}",
                related.observed_at,
            )
            record(
                f"{related.type} {related.value}: relação {related.relationship} reportada; maliciosidade e função C2 não confirmadas.",
                result.source,
                "third_party_assessment",
                "medium",
                related.observed_at,
            )

    indicators = [_build_indicator(key, bucket) for key, bucket in sorted(buckets.items())]
    gaps = _intelligence_gaps(indicators, detection_labels)
    if any("reports ATT&CK " in item.statement for item in evidence):
        gaps = [g for g in gaps if g != "No evidence currently supports MITRE ATT&CK technique attribution."]
    gaps.extend(f"{source}: {warning}" for source, warnings in source_warnings.items() for warning in warnings)
    return NormalizedInvestigation(
        sha256=investigation.sha256,
        collection_status=investigation.status,
        sources_ok=sorted(sources_ok),
        sources_failed=sources_failed,
        indicators=indicators,
        evidence=evidence,
        detection_labels=detection_labels,
        detection_statistics=detection_statistics,
        source_warnings=source_warnings,
        intelligence_gaps=gaps,
    )


def _add_indicator(
    buckets: dict,
    indicator_type: str,
    raw_value: str,
    source: str,
    relationship: str,
    evidence: str,
    observed_at: datetime | None,
) -> None:
    normalized = _normalize_value(indicator_type, raw_value)
    if normalized is None:
        return
    normalized_type, value = normalized
    key = (normalized_type, value)
    bucket = buckets.setdefault(key, {"original": set(), "observations": []})
    bucket["original"].add(raw_value)
    observation = IndicatorObservation(
        source=source,
        relationship=relationship,
        evidence=evidence,
        observed_at=observed_at,
    )
    if observation not in bucket["observations"]:
        bucket["observations"].append(observation)


def _normalize_value(indicator_type: str, raw_value: str) -> tuple[str, str] | None:
    value = raw_value.strip()
    if indicator_type in {"sha256", "sha1", "md5"}:
        lengths = {"sha256": 64, "sha1": 40, "md5": 32}
        if len(value) != lengths[indicator_type] or not all(char in "0123456789abcdefABCDEF" for char in value):
            return None
        return indicator_type, value.lower()
    if indicator_type in {"ipv4", "ipv6"}:
        try:
            parsed = ipaddress.ip_address(value)
        except ValueError:
            return None
        actual_type = "ipv4" if parsed.version == 4 else "ipv6"
        return actual_type, parsed.compressed
    if indicator_type == "domain":
        domain = value.rstrip(".").lower()
        return ("domain", domain) if DOMAIN_PATTERN.fullmatch(domain) else None
    if indicator_type == "url":
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        host = parsed.hostname.lower()
        if not (DOMAIN_PATTERN.fullmatch(host) or _is_ip(host)):
            return None
        host_for_netloc = f"[{host}]" if ":" in host and _is_ip(host) else host
        try:
            port = parsed.port
        except ValueError:
            return None
        netloc = f"{host_for_netloc}:{port}" if port else host_for_netloc
        normalized_url = urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))
        return "url", normalized_url
    if indicator_type == "file_name":
        return ("file_name", value) if value and len(value) <= 255 else None
    return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _build_indicator(key: tuple[str, str], bucket: dict) -> NormalizedIndicator:
    independent_sources = {item.source for item in bucket["observations"]}
    confidence: Confidence = "high" if len(independent_sources) >= 2 else "medium"
    return NormalizedIndicator(
        type=key[0],
        value=key[1],
        original_values=sorted(bucket["original"]),
        relationship_confidence=confidence,
        observations=bucket["observations"],
    )


def _intelligence_gaps(indicators: list[NormalizedIndicator], labels: dict[str, list[str]]) -> list[str]:
    types = {indicator.type for indicator in indicators}
    gaps = []
    if not ({"ipv4", "ipv6", "domain", "url"} & types):
        gaps.append("As fontes não forneceram relações de infraestrutura de rede.")
    if not labels:
        gaps.append("Não há rótulos de malware de terceiros para comparação.")
    gaps.extend(
        [
            "Não há comportamento dinâmico validado localmente.",
            "Nenhuma evidência confirma um servidor de comando e controle.",
            "O mapeamento ATT&CK depende das evidências comportamentais e das avaliações das fontes.",
            "A atribuição de família depende de evidências corroboradas.",
        ]
    )
    return gaps
