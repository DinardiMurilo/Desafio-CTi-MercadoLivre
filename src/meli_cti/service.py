from __future__ import annotations

import asyncio

from meli_cti.errors import SourceError
from meli_cti.models import HashInvestigation, SourceResult


class HashInvestigationService:
    def __init__(self, *clients):
        self._clients = clients

    async def investigate(self, sha256: str) -> HashInvestigation:
        candidate = HashInvestigation(sha256=sha256, status="failed", sources=[])
        results = await asyncio.gather(
            *(client.get_file(candidate.sha256) for client in self._clients),
            return_exceptions=True,
        )
        sources = [self._to_result(client.source, result) for client, result in zip(self._clients, results)]
        ok_count = sum(result.status == "ok" for result in sources)
        if ok_count == len(sources):
            status = "complete"
        elif ok_count:
            status = "partial"
        else:
            status = "failed"
        return HashInvestigation(sha256=candidate.sha256, status=status, sources=sources)

    @staticmethod
    def _to_result(source: str, result) -> SourceResult:
        if isinstance(result, SourceResult):
            return result
        if isinstance(result, SourceError):
            return SourceResult(
                source=source,
                status="not_found" if result.code == "not_found" else "error",
                error_code=result.code,
                message=result.message,
            )
        return SourceResult(source=source, status="error", error_code="internal", message="Erro inesperado no cliente da fonte")


async def close_clients(*clients) -> None:
    await asyncio.gather(*(client.aclose() for client in clients))
