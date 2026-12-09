import html

from meli_cti.html_report import render_executive_html, render_html_report
from meli_cti.reporting import ThreatIntelligenceReport
from test_phase4 import _report


def test_html_preserves_evidence_and_escapes_untrusted_content():
    report = _report()
    report.executive_summary = '<script>alert("untrusted")</script>'
    rendered = render_html_report(report)
    assert '<script>alert(' not in rendered
    assert '&lt;script&gt;' in rendered
    assert report.sample_sha256 in rendered
    assert report.evidence_ledger[0].id in rendered
    assert '203.0.113.15' in rendered


def test_executive_html_escapes_untrusted_summary():
    report = _report()
    report.executive_summary = '<script>alert("untrusted")</script>'
    rendered = render_executive_html(report, 12)
    assert '<script>alert(' not in rendered
    assert '&lt;script&gt;' in rendered
    assert 'Análise #12' in rendered


def _agent_payload():
    payload = _report().model_dump(mode="json")
    payload["agentic_analysis"] = {
        "model_provider": "test", "model_name": "test-model",
        "prepared_data": {
            "sha256": payload["sample_sha256"], "evidence_ids": ["E001"],
            "indicator_values": [], "detection_labels": {}, "missing_fields": [],
        },
        "threat_assessment": {},
        "mitre_assessment": {
            "rationale": "Mapeamento de terceiros.",
            "techniques": [{"technique_id": "T1059", "name": "Command and Scripting Interpreter",
                            "evidence_ids": ["E001"], "confidence": "medium"}],
        },
        "classification": {"family": None, "confidence": "unknown", "rationale": "Sem atribuição."},
        "narrative": {
            "executive_summary": "Resumo de triagem.",
            "technical_analysis": 'Primeiro parágrafo técnico.\n\nDetalhe final <script>alert("fonte")</script>',
            "recommendations": ["Pesquisar os hashes na telemetria."], "conclusion": "Revisar evidências.",
        },
    }
    payload["mitre_attack"] = payload["agentic_analysis"]["mitre_assessment"]["techniques"]
    return payload


def test_html_shows_complete_technical_narrative_and_escapes_it():
    report = ThreatIntelligenceReport.model_validate(_agent_payload())
    rendered = render_html_report(report)

    assert "Análise técnica completa" in rendered
    assert html.escape(report.agentic_analysis.narrative.technical_analysis, quote=True) in rendered
    assert '<script>alert("fonte")</script>' not in rendered


def test_html_links_attack_evidence_and_marks_missing_references():
    payload = _agent_payload()
    payload["mitre_attack"][0]["evidence_ids"].append("E999")
    rendered = render_html_report(ThreatIntelligenceReport.model_validate(payload))
    mitre = rendered.split('Avaliação MITRE ATT&amp;CK', 1)[1].split('</section>', 1)[0]

    assert "T1059" in mitre
    assert 'href="#evidence-0">E001</a>' in mitre
    assert 'id="evidence-0"' in rendered
    assert "E999 (referência ausente)" in mitre
    assert 'href="#evidence-' not in mitre.split("E999", 1)[1]
