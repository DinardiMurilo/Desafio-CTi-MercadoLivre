from __future__ import annotations

from dataclasses import dataclass

import httpx


@dataclass(slots=True)
class SourceError(Exception):
    source: str
    code: str
    message: str
    retryable: bool = False
    status_code: int | None = None

    def __str__(self) -> str:
        return f"{self.source}: {self.message}"


def map_http_error(source: str, exc: httpx.HTTPError) -> SourceError:
    if isinstance(exc, httpx.TimeoutException):
        return SourceError(source, "timeout", "Tempo de consulta esgotado", True)
    if isinstance(exc, httpx.RequestError):
        return SourceError(source, "unavailable", "Fonte inacessível", True)

    status = exc.response.status_code
    if status in (401, 403):
        return SourceError(source, "authentication", "Chave de API inválida ou sem autorização", False, status)
    if status == 404:
        return SourceError(source, "not_found", "Artefato não encontrado", False, status)
    if status == 429:
        return SourceError(source, "rate_limit", "Limite de consultas da fonte atingido", True, status)
    if status >= 500:
        return SourceError(source, "unavailable", "A fonte retornou erro de servidor", True, status)
    return SourceError(source, "upstream_error", f"Status HTTP inesperado: {status}", False, status)
