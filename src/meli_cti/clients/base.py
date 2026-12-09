from __future__ import annotations

import httpx

from meli_cti.errors import SourceError, map_http_error


class BaseClient:
    source: str

    def __init__(self, base_url: str, timeout: float, transport: httpx.AsyncBaseTransport | None = None):
        self._client = httpx.AsyncClient(
            base_url=base_url,
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    def _raise_mapped(self, exc: httpx.HTTPError) -> None:
        raise map_http_error(self.source, exc) from exc

    @staticmethod
    def require_key(source: str, key: str | None) -> str:
        if not key:
            raise SourceError(source, "configuration", "Chave de API não configurada")
        return key
