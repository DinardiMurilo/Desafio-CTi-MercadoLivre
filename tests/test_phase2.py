from __future__ import annotations

from meli_cti.analysis import analyze
from meli_cti.clients.virus_total import _parse_relationships
from meli_cti.models import FileFacts, HashInvestigation, RelatedArtifact, SourceResult
from meli_cti.normalization import normalize_investigation
from meli_cti.reporting import build_report

HASH = "7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e"


def _investigation() -> HashInvestigation:
    common = dict(
        sha256=HASH,
        sha1="A" * 40,
        md5="B" * 32,
        file_name=" sample.exe ",
        detection_names=["Vendor.Generic", "PossibleFamily"],
    )
    return HashInvestigation(
        sha256=HASH,
        status="complete",
        sources=[
            SourceResult(
                source="virustotal",
                status="ok",
                facts=FileFacts(**common),
                related_artifacts=[
                    RelatedArtifact(type="ipv4", value="203.0.113.10", relationship="contacted"),
                    RelatedArtifact(
                        type="url",
                        value="HTTPS://Example.COM/path#fragment",
                        relationship="contacted",
                    ),
                ],
            ),
            SourceResult(
                source="malwarebazaar",
                status="ok",
                facts=FileFacts(**common),
                related_artifacts=[
                    RelatedArtifact(type="ipv4", value="203.0.113.10", relationship="contacted")
                ],
            ),
        ],
    )


def test_normalization_deduplicates_and_preserves_provenance():
    normalized = normalize_investigation(_investigation())
    ip = next(item for item in normalized.indicators if item.type == "ipv4")
    url = next(item for item in normalized.indicators if item.type == "url")

    assert ip.value == "203.0.113.10"
    assert ip.relationship_confidence == "high"
    assert {item.source for item in ip.observations} == {"virustotal", "malwarebazaar"}
    assert ip.classification == "unknown"
    assert url.value == "https://example.com/path"
    assert any("função C2 não confirmadas" in item.statement for item in normalized.evidence)


def test_analysis_does_not_promote_labels_or_network_relations():
    normalized = normalize_investigation(_investigation())
    analysis = analyze(normalized)
    report = build_report(normalized, analysis)

    assert analysis.family is None
    assert analysis.family_confidence == "unknown"
    assert analysis.mitre_attack == []
    assert report.classification.status == "inconclusive"
    assert "sem confirmação de infraestrutura maliciosa ou C2" in report.infrastructure_assessment
    assert report.confidence == "medium"


def test_failed_source_is_explicit_in_report():
    investigation = HashInvestigation(
        sha256=HASH,
        status="partial",
        sources=[
            SourceResult(source="virustotal", status="error", error_code="rate_limit"),
            SourceResult(source="malwarebazaar", status="ok", facts=FileFacts(sha256=HASH)),
            SourceResult(source="triage", status="error", error_code="access_denied"),
        ],
    )
    normalized = normalize_investigation(investigation)
    report = build_report(normalized, analyze(normalized))

    assert report.source_failures == {"virustotal": "rate_limit", "triage": "access_denied"}
    assert report.sources_consulted == ["malwarebazaar", "triage", "virustotal"]
    assert report.confidence == "low"


def test_vt_relationship_descriptors_are_strictly_parsed():
    import base64

    encoded_url = base64.urlsafe_b64encode(b"https://Example.com/path").decode().rstrip("=")
    related, warnings = _parse_relationships(
        {
            "contacted_ips": {"data": [{"id": "203.0.113.9"}, {"id": "not-an-ip"}]},
            "contacted_domains": {"data": [{"id": "Example.COM"}]},
            "contacted_urls": {"data": [{"id": encoded_url}]},
        }
    )

    assert {(item.type, item.value) for item in related} == {
        ("ipv4", "203.0.113.9"),
        ("domain", "example.com"),
        ("url", "https://Example.com/path"),
    }
    assert warnings == ["Item inválido em contacted_ips ignorado"]
