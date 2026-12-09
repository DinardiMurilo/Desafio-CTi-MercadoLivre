from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")


class DetectionStats(BaseModel):
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    timeout: int = 0


class FileFacts(BaseModel):
    sha256: str
    sha1: str | None = None
    md5: str | None = None
    file_name: str | None = None
    file_type: str | None = None
    size: int | None = None
    first_seen: datetime | None = None
    last_analysis: datetime | None = None
    detection_stats: DetectionStats | None = None
    detection_names: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)

    @field_validator("sha256")
    @classmethod
    def valid_sha256(cls, value: str) -> str:
        if not SHA256_PATTERN.fullmatch(value):
            raise ValueError("must be a 64-character hexadecimal SHA-256")
        return value.lower()


class RelatedArtifact(BaseModel):
    type: Literal["ipv4", "ipv6", "domain", "url"]
    value: str
    relationship: Literal["contacted", "embedded", "downloaded_from", "related"]
    observed_at: datetime | None = None


class SourceResult(BaseModel):
    source: str
    status: Literal["ok", "not_found", "error", "skipped"]
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    facts: FileFacts | None = None
    error_code: str | None = None
    message: str | None = None
    related_artifacts: list[RelatedArtifact] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    behavioral_evidence: list[str] = Field(default_factory=list)
    raw: dict[str, Any] | None = Field(default=None, exclude=True)


class HashInvestigation(BaseModel):
    sha256: str
    status: Literal["complete", "partial", "failed"]
    sources: list[SourceResult]

    @field_validator("sha256")
    @classmethod
    def valid_sha256(cls, value: str) -> str:
        if not SHA256_PATTERN.fullmatch(value):
            raise ValueError("must be a 64-character hexadecimal SHA-256")
        return value.lower()


def utc_from_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, (int, float)):
        return None
    return datetime.fromtimestamp(value, tz=timezone.utc)
