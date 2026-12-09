from __future__ import annotations

from typing import Any

from pydantic import BaseModel, field_validator

from meli_cti.models import SHA256_PATTERN
from meli_cti.reporting import ThreatIntelligenceReport


class AnalyzeRequest(BaseModel):
    sha256: str
    force: bool = False

    @field_validator("sha256")
    @classmethod
    def validate_sha256(cls, value: str) -> str:
        if not SHA256_PATTERN.fullmatch(value):
            raise ValueError("must be a 64-character hexadecimal SHA-256")
        return value.lower()


class AnalyzeResponse(BaseModel):
    scan_id: int
    cached: bool
    status: str
    report: ThreatIntelligenceReport


class HistoryResponse(BaseModel):
    items: list[dict[str, Any]]
    limit: int
    offset: int


class IndicatorSearchResponse(BaseModel):
    items: list[dict[str, Any]]
    limit: int
    offset: int
