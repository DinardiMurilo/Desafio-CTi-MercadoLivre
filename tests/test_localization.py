from meli_cti.localization import label
from meli_cti.html_report import render_html_report
from meli_cti.reporting import ThreatIntelligenceReport
from test_phase4 import _report


def test_legacy_report_is_translated_without_recollection():
    report = _report()
    report.title = 'Malware Triage Threat Intelligence Report'
    report.defensive_recommendations = ['Hunt for the SHA-256, SHA-1, MD5 and observed file names across EDR, email and proxy telemetry.']
    report.executive_summary = f'The collection identified metadata for SHA-256 {report.sample_sha256} from 2 source(s). Current evidence is sufficient for IOC-led hunting, but not for definitive malware-family, C2, or TTP attribution.'
    rendered = render_html_report(report)
    assert 'Hunt for the SHA-256' not in rendered
    assert 'The collection identified' not in rendered
    assert 'Relatório de inteligência' in rendered
    assert report.sample_sha256 in rendered
    assert label('virustotal: behaviour_summary: collected 37 evidence record(s)').endswith('coletados 37 registros de evidência')


def test_cached_ai_narrative_is_localized():
    from meli_cti.localization import localize_report_values
    payload = {'agentic_analysis': {'narrative': {'executive_summary': 'An analysis of the sample identified by SHA-256 abc reveals source metadata and third-party sandbox telemetry indicating a FAT Mach-O binary containing multiple architectures. Multi-engine detection labels and sandbox reports classify the sample as a potential trojan or dropper, though family attribution remains unconfirmed.'}}}
    result = localize_report_values(payload)
    text = result['agentic_analysis']['narrative']['executive_summary']
    assert text.startswith('A análise da amostra')
    assert 'An analysis' not in text
    assert 'abc' in text
