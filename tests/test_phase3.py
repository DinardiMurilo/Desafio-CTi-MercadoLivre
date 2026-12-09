from __future__ import annotations

import sys
import types

import pytest

from meli_cti.agent import (
    _fallback_narrative,
    _validate_classification,
    _validate_mitre,
    _validate_narrative,
    _validate_threat,
    run_analysis_graph,
)
from meli_cti.agent_models import (
    EvidenceClaim,
    FamilyCandidate,
    GeneratedNarrative,
    MalwareClassification,
    MitreAssessment,
    MitreTechnique,
    PreparedData,
    ThreatAssessment,
    TriageDraft,
)
from meli_cti.models import FileFacts, HashInvestigation, SourceResult
from meli_cti.llm import LLMConfigurationError, create_llm
from meli_cti.normalization import normalize_investigation

HASH = "7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e"


def test_missing_openai_configuration_fails_without_leaking_secret():
    with pytest.raises(LLMConfigurationError, match="OPENAI_API_KEY"):
        create_llm("openai", None, None)


def _normalized():
    investigation = HashInvestigation(
        sha256=HASH,
        status="complete",
        sources=[
            SourceResult(
                source="virustotal",
                status="ok",
                facts=FileFacts(sha256=HASH, detection_names=["CandidateFamily"]),
            ),
            SourceResult(
                source="malwarebazaar",
                status="ok",
                facts=FileFacts(sha256=HASH, detection_names=["CandidateFamily"]),
            ),
        ],
    )
    return normalize_investigation(investigation)


def test_family_must_exist_in_source_labels_and_confidence_is_capped():
    normalized = _normalized()
    evidence_ids = [normalized.evidence[1].id, normalized.evidence[3].id]
    raw = ThreatAssessment(
        family_candidates=[
            FamilyCandidate(name="CandidateFamily", evidence_ids=evidence_ids, confidence="high"),
            FamilyCandidate(name="InventedFamily", evidence_ids=evidence_ids, confidence="high"),
        ]
    )

    validated, warnings = _validate_threat(raw, normalized)

    assert [item.name for item in validated.family_candidates] == ["CandidateFamily"]
    assert validated.family_candidates[0].confidence == "medium"
    assert any("InventedFamily" in warning for warning in warnings)


def test_family_token_in_one_vendor_label_is_only_a_low_confidence_candidate():
    investigation = HashInvestigation(sha256=HASH, status="complete", sources=[
        SourceResult(source="virustotal", status="ok",
                     facts=FileFacts(sha256=HASH, detection_names=["Trojan-Spy.OSX.Phexia"]))])
    normalized = normalize_investigation(investigation)
    label_id = next(item.id for item in normalized.evidence if "rótulos de detecção" in item.statement)
    raw = ThreatAssessment(family_candidates=[
        FamilyCandidate(name="Phexia", evidence_ids=[label_id], confidence="high"),
        FamilyCandidate(name="Trojan", evidence_ids=[label_id], confidence="high"),
    ])
    validated, _ = _validate_threat(raw, normalized)
    assert [(item.name, item.confidence) for item in validated.family_candidates] == [("Phexia", "low")]


def test_triage_and_vt_preserve_phexia_when_model_proposes_phebot():
    investigation = HashInvestigation(sha256=HASH, status="complete", sources=[
        SourceResult(source="virustotal", status="ok",
                     facts=FileFacts(sha256=HASH, detection_names=[
                         "Trojan-Spy.OSX.Phexia", "OSX/Phebot-A"])),
        SourceResult(source="triage", status="ok",
                     facts=FileFacts(sha256=HASH, detection_names=["phexia"]),
                     behavioral_evidence=["Assinatura de sandbox Family: Phexia"]),
    ])
    normalized = normalize_investigation(investigation)
    vt_label = next(item.id for item in normalized.evidence
                    if item.source == "virustotal" and "rótulos de detecção" in item.statement)
    threat, warnings = _validate_threat(ThreatAssessment(family_candidates=[
        FamilyCandidate(name="phebot", evidence_ids=[vt_label], confidence="high")
    ]), normalized)
    assert [(item.name, item.confidence) for item in threat.family_candidates] == [
        ("phebot", "low"), ("Phexia", "low")]
    phexia = threat.family_candidates[1]
    assert len(phexia.evidence_ids) == 2
    classification, family_warnings = _validate_classification(
        MalwareClassification(family="phebot", confidence="high", rationale="Sugestão do modelo",
                              evidence_ids=[vt_label]),
        threat, normalized,
    )
    assert classification.family == "Phexia"
    assert classification.confidence == "low"
    assert classification.evidence_ids == phexia.evidence_ids
    assert "não confirmada" in classification.rationale
    assert warnings and family_warnings


def test_unsupported_mitre_and_classification_are_rejected():
    normalized = _normalized()
    evidence_id = normalized.evidence[0].id
    mitre, mitre_warnings = _validate_mitre(
        MitreAssessment(
            techniques=[
                MitreTechnique(
                    technique_id="T1059.001",
                    name="PowerShell",
                    evidence_ids=[evidence_id],
                    confidence="high",
                )
            ],
            rationale="Suggested by the model.",
        ),
        normalized,
    )
    classification, classification_warnings = _validate_classification(
        MalwareClassification(
            family="InventedFamily",
            confidence="high",
            rationale="Unsupported.",
            evidence_ids=[evidence_id],
            confirmed_facts=[
                EvidenceClaim(statement="Known hash.", evidence_ids=[evidence_id], confidence="high")
            ],
        ),
        ThreatAssessment(),
        normalized,
    )

    assert mitre.techniques == []
    assert mitre_warnings
    assert classification.family is None
    assert classification.confidence == "unknown"
    assert classification_warnings


def test_valid_evidence_id_does_not_make_c2_or_behavior_claim_true():
    normalized = _normalized()
    evidence_id = normalized.evidence[0].id
    raw = ThreatAssessment(
        claims=[
            EvidenceClaim(
                statement="The sample executes PowerShell for persistence.",
                evidence_ids=[evidence_id],
                confidence="high",
            ),
            EvidenceClaim(
                statement="The related IP is a confirmed C2 server.",
                evidence_ids=[evidence_id],
                confidence="high",
            ),
        ]
    )

    validated, warnings = _validate_threat(raw, normalized)

    assert validated.claims == []
    assert len(warnings) == 2


def test_narrative_with_unknown_indicator_is_replaced():
    normalized = _normalized()
    classification = MalwareClassification(
        family=None,
        confidence="unknown",
        rationale="Insufficient evidence.",
    )
    state = {
        "normalized": normalized,
        "mitre": MitreAssessment(techniques=[], rationale="No support."),
        "classification": classification,
    }
    raw = GeneratedNarrative(
        executive_summary="Connects to 198.51.100.99.",
        technical_analysis="Unsupported network claim.",
        recommendations=[],
        conclusion="Done.",
    )

    validated, warnings = _validate_narrative(raw, state)

    assert validated == _fallback_narrative(normalized, classification)
    assert warnings


def test_compiled_langgraph_with_fake_structured_model(monkeypatch):
    class FakeCompiledGraph:
        def __init__(self, nodes, edges):
            self.nodes = nodes
            self.edges = dict(edges)

        async def ainvoke(self, state):
            state = dict(state)
            current = self.edges["__start__"]
            while current != "__end__":
                state.update(await self.nodes[current](state))
                current = self.edges[current]
            return state

    class FakeStateGraph:
        def __init__(self, _state_type):
            self.nodes = {}
            self.edges = []

        def add_node(self, name, function):
            self.nodes[name] = function

        def add_edge(self, source, target):
            self.edges.append((source, target))

        def compile(self):
            return FakeCompiledGraph(self.nodes, self.edges)

    package = types.ModuleType("langgraph")
    graph_module = types.ModuleType("langgraph.graph")
    graph_module.START = "__start__"
    graph_module.END = "__end__"
    graph_module.StateGraph = FakeStateGraph
    monkeypatch.setitem(sys.modules, "langgraph", package)
    monkeypatch.setitem(sys.modules, "langgraph.graph", graph_module)
    normalized = _normalized()
    evidence_ids = [normalized.evidence[1].id, normalized.evidence[3].id]

    class FakeLLM:
        provider = "fake"
        model_name = "structured-test"
        calls = 0

        async def generate(self, schema, system_prompt, payload):
            self.calls += 1
            assert schema is TriageDraft
            return TriageDraft(
                threat_assessment=ThreatAssessment(
                    family_candidates=[
                        FamilyCandidate(
                            name="CandidateFamily",
                            evidence_ids=evidence_ids,
                            confidence="high",
                        )
                    ]
                ),
                mitre_assessment=MitreAssessment(techniques=[], rationale="Sem comportamento suficiente."),
                classification=MalwareClassification(
                    family="CandidateFamily",
                    confidence="high",
                    rationale="Duas fontes reportaram o rótulo.",
                    evidence_ids=evidence_ids,
                ),
                narrative=GeneratedNarrative(
                    executive_summary=f"Triagem realizada para {HASH}.",
                    technical_analysis="A família permanece um rótulo de terceiros.",
                    recommendations=["Validar comportamento em sandbox isolada."],
                    conclusion="A atribuição permanece limitada.",
                ),
            )

    fake_llm = FakeLLM()
    coroutine = run_analysis_graph(normalized, fake_llm)
    try:
        coroutine.send(None)
    except StopIteration as completed:
        result = completed.value
    else:
        pytest.fail("fake graph unexpectedly yielded control")

    assert isinstance(result.prepared_data, PreparedData)
    assert result.classification.family == "CandidateFamily"
    assert result.classification.confidence == "medium"
    assert fake_llm.calls == 1
    from meli_cti.analysis import analyze
    from meli_cti.reporting import build_report
    report = build_report(normalized, analyze(normalized), result)
    assert report.classification.status == "candidate"
    assert report.classification.family == result.classification.family
    assert report.classification.confidence == result.classification.confidence
