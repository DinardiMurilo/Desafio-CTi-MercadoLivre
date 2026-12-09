from meli_cti.clients.virus_total import _behavior_evidence
from meli_cti.models import FileFacts, HashInvestigation, SourceResult
from meli_cti.normalization import normalize_investigation
from meli_cti.agent import _validate_mitre
from meli_cti.agent_models import MitreAssessment


def test_vendor_attack_label_alone_does_not_become_sample_behavior():
    statements = _behavior_evidence('behaviour_mitre_trees', {'Sandbox A': {'tactics': [
        {'id': 'TA0007', 'techniques': [{'id': 'T1082', 'name': 'System Information Discovery',
         'signatures': [{'description': 'Reads software policies'}]}]}]}})
    normalized = normalize_investigation(HashInvestigation(sha256='a'*64, status='complete', sources=[
        SourceResult(source='virustotal', status='ok', facts=FileFacts(sha256='a'*64), behavioral_evidence=statements)]))
    result, _ = _validate_mitre(MitreAssessment(techniques=[], rationale=''), normalized)
    assert result.techniques == []
    assert 'Sandbox A' in normalized.evidence[0].statement


def test_mac_behavior_produces_only_directly_supported_techniques():
    records = _behavior_evidence('behaviour_summary', {'attributes': {
        'command_executions': ['sh -c launchctl load ~/Library/LaunchAgents/com.test.plist'],
        'mitre_attack_techniques': [{'id': 'T1082', 'signature_description': 'Generic tag'}],
    }})
    normalized = normalize_investigation(HashInvestigation(sha256='a'*64, status='complete', sources=[
        SourceResult(source='virustotal', status='ok', facts=FileFacts(sha256='a'*64), behavioral_evidence=records)]))
    result, _ = _validate_mitre(MitreAssessment(techniques=[], rationale=''), normalized)
    assert {item.technique_id for item in result.techniques} == {'T1543.001', 'T1059.004'}
    assert all(item.evidence_ids and item.confidence == 'low' for item in result.techniques)


def test_malformed_technique_is_not_imported():
    assert _behavior_evidence('behaviour_mitre_trees', {'sandbox': {'tactics': [
        {'techniques': [{'id':'invented','name':'fake'}]}]}}) == []


def test_summary_attributes_wrapper_and_technique_signatures():
    records = _behavior_evidence('behaviour_summary', {'attributes': {
        'mitre_attack_techniques': [{'id': 'T1082', 'signature_description': 'Queries OS version'}],
        'command_executions': ['sw_vers'],
    }})
    assert any('reports ATT&CK T1082' in item for item in records)
    assert any('sw_vers' in item for item in records)
