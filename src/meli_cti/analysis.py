from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from meli_cti.normalization import NormalizedInvestigation


class Finding(BaseModel):
    statement: str
    category: Literal["fact", "third_party_assessment", "analytic_judgment"]
    confidence: Literal["high", "medium", "low", "unknown"]
    evidence_ids: list[str] = Field(default_factory=list)


class TechnicalAnalysis(BaseModel):
    executive_summary: str
    findings: list[Finding]
    family: str | None = None
    family_confidence: Literal["high", "medium", "low", "unknown"] = "unknown"
    family_rationale: str
    infrastructure_assessment: str
    mitre_attack: list[dict[str, str]] = Field(default_factory=list)
    recommendations: list[str]
    hunting_opportunities: list[str]
    intelligence_gaps: list[str]
    overall_confidence: Literal["high", "medium", "low", "unknown"]


def analyze(normalized: NormalizedInvestigation) -> TechnicalAnalysis:
    findings: list[Finding] = []
    fact_ids = [item.id for item in normalized.evidence if item.evidence_type == "confirmed_fact"]
    assessment_ids = [
        item.id for item in normalized.evidence if item.evidence_type == "third_party_assessment"
    ]
    if normalized.sources_ok:
        findings.append(
            Finding(
                statement=f"{len(normalized.sources_ok)} fontes retornaram metadados da amostra: "
                + ", ".join(normalized.sources_ok)
                + ".",
                category="fact",
                confidence="high",
                evidence_ids=fact_ids,
            )
        )
    if normalized.detection_statistics or normalized.detection_labels:
        findings.append(
            Finding(
                statement=(
                    "Fornecedores reportaram rótulos de detecção. Eles ajudam na priorização, "
                    "mas não comprovam comportamento nem família de malware."
                ),
                category="third_party_assessment",
                confidence="medium",
                evidence_ids=assessment_ids,
            )
        )
    network = [
        item for item in normalized.indicators if item.type in {"ipv4", "ipv6", "domain", "url"}
    ]
    if network:
        findings.append(
            Finding(
                statement=(
                    f"{len(network)} indicadores de rede foram associados à amostra pelas fontes. "
                    "Sua maliciosidade e função permanecem sem confirmação."
                ),
                category="third_party_assessment",
                confidence="medium",
                evidence_ids=assessment_ids,
            )
        )

    confidence = _overall_confidence(normalized)
    if normalized.sources_ok:
        summary = (
            f"Foram coletados metadados do SHA-256 {normalized.sha256} em "
            f"{len(normalized.sources_ok)} fontes. Os dados orientam a busca defensiva; "
            "família, C2 e técnicas exigem evidências específicas."
        )
    else:
        summary = (
            f"Nenhuma fonte retornou metadados utilizáveis para o SHA-256 {normalized.sha256}. "
            "A investigação permanece inconclusiva."
        )

    return TechnicalAnalysis(
        executive_summary=summary,
        findings=findings,
        family=None,
        family_confidence="unknown",
        family_rationale=(
            "Não há evidência comportamental corroborada para atribuir uma família. "
            "Os nomes de detecção permanecem rótulos de terceiros."
        ),
        infrastructure_assessment=(
            "Artefatos de rede são relações reportadas, sem confirmação de infraestrutura maliciosa ou C2."
            if network
            else "Não há relação de rede disponível para avaliação."
        ),
        mitre_attack=[],
        recommendations=[
            "Pesquisar hashes e nomes de arquivo observados no EDR e inventário de endpoints.",
            "Se a amostra for encontrada, preservar arquivo e telemetria antes de decidir a contenção.",
            "Correlacionar relações de rede com processo e horário antes de propor bloqueio.",
            "Obter comportamento em análise dinâmica autorizada e isolada quando necessário.",
        ],
        hunting_opportunities=[
            "Buscar criação e execução do arquivo pelo hash nos endpoints.",
            "Correlacionar domínios e IPs reportados com o processo que iniciou cada conexão.",
            "Revisar DNS, proxy e firewall ao redor da primeira observação interna.",
            "Inspecionar processo pai, linha de comando e alterações de persistência se houver execução.",
        ],
        intelligence_gaps=normalized.intelligence_gaps,
        overall_confidence=confidence,
    )


def _overall_confidence(normalized: NormalizedInvestigation) -> Literal["high", "medium", "low", "unknown"]:
    if len(normalized.sources_ok) >= 2:
        return "medium"
    if len(normalized.sources_ok) == 1:
        return "low"
    return "unknown"
