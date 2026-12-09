from __future__ import annotations

import os
from dataclasses import dataclass

DEFAULT_VT_BASE_URL = "https://www.virustotal.com/api/v3"
DEFAULT_MALWAREBAZAAR_BASE_URL = "https://mb-api.abuse.ch/api/v1/"
DEFAULT_TRIAGE_BASE_URL = "https://tria.ge/api/v0/"


@dataclass(frozen=True, slots=True)
class Settings:
    vt_api_key: str | None
    malwarebazaar_auth_key: str | None
    openai_api_key: str | None
    genai_model: str | None
    genai_provider: str = "openai"
    vt_base_url: str = DEFAULT_VT_BASE_URL
    malwarebazaar_base_url: str = DEFAULT_MALWAREBAZAAR_BASE_URL
    timeout_seconds: float = 20.0
    database_path: str = "data/meli_cti.db"
    google_api_key: str | None = None
    triage_api_key: str | None = None
    triage_base_url: str = DEFAULT_TRIAGE_BASE_URL

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            vt_api_key=_optional("VT_API_KEY"),
            malwarebazaar_auth_key=_optional("MALWAREBAZAAR_AUTH_KEY"),
            openai_api_key=_optional("OPENAI_API_KEY"),
            google_api_key=_optional("GOOGLE_API_KEY"),
            triage_api_key=_optional("TRIAGE_API_KEY"),
            triage_base_url=os.getenv("TRIAGE_BASE_URL", DEFAULT_TRIAGE_BASE_URL).strip(),
            genai_model=_optional("GENAI_MODEL"),
            genai_provider=os.getenv("GENAI_PROVIDER", "openai").strip().lower(),
            vt_base_url=os.getenv("VT_BASE_URL", DEFAULT_VT_BASE_URL).rstrip("/"),
            malwarebazaar_base_url=os.getenv(
                "MALWAREBAZAAR_BASE_URL", DEFAULT_MALWAREBAZAAR_BASE_URL
            ),
            timeout_seconds=float(os.getenv("HTTP_TIMEOUT_SECONDS", "20")),
            database_path=os.getenv("DATABASE_PATH", "data/meli_cti.db"),
        )


def _optional(name: str) -> str | None:
    value = os.getenv(name, "").strip()
    return value or None
