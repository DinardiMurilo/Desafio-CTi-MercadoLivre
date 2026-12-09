from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

Confidence = Literal["high", "medium", "low", "unknown"]


class PreparedData(BaseModel):
    sha256: str
    evidence_ids: list[str]
    indicator_values: list[str]
    detection_labels: dict[str, list[str]]
    missing_fields: list[str]


class EvidenceClaim(BaseModel):
    statement: str
    evidence_ids: list[str] = Field(min_length=1)
    confidence: Confidence


class FamilyCandidate(BaseModel):
    name: str
    evidence_ids: list[str] = Field(min_length=1)
    confidence: Confidence


class ThreatAssessment(BaseModel):
    claims: list[EvidenceClaim] = Field(default_factory=list)
    family_candidates: list[FamilyCandidate] = Field(default_factory=list)
    gaps: list[str] = Field(default_factory=list)


class MitreTechnique(BaseModel):
    technique_id: str
    name: str
    evidence_ids: list[str] = Field(min_length=1)
    confidence: Confidence

    @field_validator("technique_id")
    @classmethod
    def valid_attack_id(cls, value: str) -> str:
        import re

        normalized = value.upper()
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", normalized):
            raise ValueError("must be a MITRE ATT&CK technique or sub-technique ID")
        return normalized


class MitreAssessment(BaseModel):
    techniques: list[MitreTechnique] = Field(default_factory=list)
    rationale: str


class MalwareClassification(BaseModel):
    family: str | None = None
    confidence: Confidence
    rationale: str
    evidence_ids: list[str] = Field(default_factory=list)
    confirmed_facts: list[EvidenceClaim] = Field(default_factory=list)
    hypotheses: list[EvidenceClaim] = Field(default_factory=list)


class GeneratedNarrative(BaseModel):
    executive_summary: str
    technical_analysis: str
    recommendations: list[str]
    conclusion: str


class TriageDraft(BaseModel):
    """One model response; deterministic review decides what may be published."""

    threat_assessment: ThreatAssessment
    mitre_assessment: MitreAssessment
    classification: MalwareClassification
    narrative: GeneratedNarrative


class AgenticAnalysisResult(BaseModel):
    model_provider: str
    model_name: str
    prepared_data: PreparedData
    threat_assessment: ThreatAssessment
    mitre_assessment: MitreAssessment
    classification: MalwareClassification
    narrative: GeneratedNarrative
    validation_warnings: list[str] = Field(default_factory=list)
