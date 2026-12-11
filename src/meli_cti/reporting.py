from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal, Any

from pydantic import BaseModel, Field, model_validator
from meli_cti.localization import localize_report_values

from meli_cti.agent_models import AgenticAnalysisResult
from meli_cti.analysis import Finding, TechnicalAnalysis
from meli_cti.normalization import EvidenceRecord, NormalizedIndicator, NormalizedInvestigation
from meli_cti.recommendations import RecommendationReview, review_recommendations


class ClassificationAssessment(BaseModel):
    status: Literal["attributed", "candidate", "inconclusive"]
    family: str | None
    confidence: str
    rationale: str


class ThreatIntelligenceReport(BaseModel):
    @model_validator(mode="before")
    @classmethod
    def translate_generated_prose(cls, values):
        return localize_report_values(values)

    title: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    scope: str
    executive_summary: str
    sample_sha256: str
    methodology: list[str]
    sources_consulted: list[str]
    source_failures: dict[str, str]
    source_warnings: dict[str, list[str]]
    evidence_ledger: list[EvidenceRecord]
    key_findings: list[Finding]
    third_party_detection_labels: dict[str, list[str]]
    detection_statistics: dict[str, dict[str, int]]
    classification: ClassificationAssessment
    indicators: list[NormalizedIndicator]
    infrastructure_assessment: str
    mitre_attack: list[dict[str, Any]]
    defensive_recommendations: list[str]
    threat_hunting_opportunities: list[str]
    confidence: str
    limitations: list[str]
    conclusion: str
    agentic_analysis: AgenticAnalysisResult | None = None
    recommendation_reviews: list[RecommendationReview] = Field(default_factory=list)

    @model_validator(mode="after")
    def review_network_containment(self) -> "ThreatIntelligenceReport":
        self.defensive_recommendations, reviews = review_recommendations(self.defensive_recommendations, self.indicators)
        if self.agentic_analysis:
            agent = self.agentic_analysis
            recommendations, nested_reviews = review_recommendations(agent.narrative.recommendations, self.indicators)
            reviews.extend(nested_reviews)
            warnings = list(dict.fromkeys([*agent.validation_warnings, *(item.reason for item in reviews)]))
            self.agentic_analysis = agent.model_copy(update={
                "narrative": agent.narrative.model_copy(update={"recommendations": recommendations}),
                "validation_warnings": warnings,
            })
        seen = {item.original for item in self.recommendation_reviews}
        for review in reviews:
            if review.original not in seen:
                self.recommendation_reviews.append(review)
                seen.add(review.original)
        self.limitations = list(dict.fromkeys([*self.limitations, *(item.reason for item in self.recommendation_reviews)]))
        return self


def build_report(
    normalized: NormalizedInvestigation,
    analysis: TechnicalAnalysis,
    agentic_analysis: AgenticAnalysisResult | None = None,
) -> ThreatIntelligenceReport:
    family_assessment = agentic_analysis.classification if agentic_analysis else None
    return ThreatIntelligenceReport(
        title="Relatório de inteligência de ameaças — triagem de malware",
        scope="Triagem passiva de metadados por SHA-256, sem download ou execução da amostra.",
        executive_summary=(agentic_analysis.narrative.executive_summary if agentic_analysis else
                           f"Triagem do SHA-256 {normalized.sha256}. Foram consultadas {len(normalized.sources_ok)} fontes com retorno utilizável. Atribuição de família depende de evidências adicionais."),
        sample_sha256=normalized.sha256,
        methodology=[
            "Coletar metadados e relações das fontes de inteligência configuradas.",
            "Normalizar e deduplicar indicadores, preservando valores originais e proveniência.",
            "Distinguir fatos confirmados, avaliações de terceiros e hipóteses analíticas.",
            "Aplicar confiança conservadora e documentar lacunas de inteligência.",
        ],
        sources_consulted=sorted({*normalized.sources_ok, *normalized.sources_failed}),
        source_failures=normalized.sources_failed,
        source_warnings=normalized.source_warnings,
        evidence_ledger=normalized.evidence,
        key_findings=analysis.findings,
        third_party_detection_labels=normalized.detection_labels,
        detection_statistics=normalized.detection_statistics,
        classification=ClassificationAssessment(
            status="candidate" if family_assessment and family_assessment.family else "inconclusive",
            family=family_assessment.family if family_assessment else analysis.family,
            confidence=family_assessment.confidence if family_assessment else analysis.family_confidence,
            rationale=family_assessment.rationale if family_assessment else analysis.family_rationale,
        ),
        indicators=normalized.indicators,
        infrastructure_assessment=analysis.infrastructure_assessment,
        mitre_attack=([item.model_dump(mode="json") for item in agentic_analysis.mitre_assessment.techniques]
                      if agentic_analysis else analysis.mitre_attack),
        defensive_recommendations=(agentic_analysis.narrative.recommendations if agentic_analysis else [
            "Pesquisar hashes e nomes de arquivos na telemetria do EDR, correio e proxy.",
            "Preservar evidências antes de tomar decisões de contenção.",
            "Correlacionar conexões com processos e horários antes de bloquear infraestrutura."]),
        threat_hunting_opportunities=["Pesquisar criação e execução de arquivos pelos hashes observados.",
            "Correlacionar domínios, IPs e URLs com o processo responsável pela conexão.",
            "Revisar DNS, proxy, firewall, processo pai, linha de comando e alterações de persistência."],
        confidence=analysis.overall_confidence,
        limitations=analysis.intelligence_gaps,
        conclusion=(agentic_analysis.narrative.conclusion if agentic_analysis else
                    "A triagem permite orientar a busca defensiva. Família e função C2 exigem corroboração específica."),
        agentic_analysis=agentic_analysis,
    )
