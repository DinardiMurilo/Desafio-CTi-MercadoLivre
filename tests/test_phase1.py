from __future__ import annotations

import asyncio
import base64
import sys

import httpx
import pytest
from pydantic import ValidationError

from meli_cti.clients import MalwareBazaarClient, VirusTotalClient
from meli_cti.models import FileFacts
from meli_cti.service import HashInvestigationService, close_clients

HASH = "7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e"

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())


def test_rejects_invalid_sha256():
    with pytest.raises(ValidationError):
        FileFacts(sha256="not-a-hash")


@pytest.mark.asyncio
async def test_queries_and_normalizes_both_hash_sources():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "vt.test":
            assert request.headers["x-apikey"] == "vt-key"
            return httpx.Response(
                200,
                json={"data": {
                    "id": HASH,
                    "attributes": {
                        "sha256": HASH, "md5": "a" * 32, "size": 123,
                        "last_analysis_stats": {"malicious": 5, "undetected": 2},
                        "last_analysis_results": {"A": {"result": "Example.Family"}},
                    },
                    "relationships": {
                        "contacted_ips": {"data": [{"type": "ip_address", "id": "203.0.113.10"}]},
                        "contacted_domains": {"data": [{"type": "domain", "id": "Example.COM"}]},
                        "contacted_urls": {"data": [{
                            "type": "url",
                            "id": base64.urlsafe_b64encode(b"https://example.com/a").decode().rstrip("="),
                        }]},
                    },
                }},
            )
        assert request.headers["Auth-Key"] == "mb-key"
        return httpx.Response(200, json={"query_status": "ok", "data": [{
            "sha256_hash": HASH, "file_name": "sample.exe", "file_size": 123,
            "signature": "ExampleFamily", "tags": ["exe"],
        }]})

    transport = httpx.MockTransport(handler)
    clients = (
        VirusTotalClient("vt-key", "https://vt.test", 1, transport),
        MalwareBazaarClient("mb-key", "https://mb.test", 1, transport),
    )
    try:
        result = await HashInvestigationService(*clients).investigate(HASH.upper())
    finally:
        await close_clients(*clients)

    assert result.status == "complete"
    assert result.sha256 == HASH
    assert result.sources[0].facts.detection_stats.malicious == 5
    assert {item.type for item in result.sources[0].related_artifacts} == {"ipv4", "domain", "url"}
    assert result.sources[1].facts.file_name == "sample.exe"


@pytest.mark.asyncio
async def test_partial_result_does_not_hide_rate_limit():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "vt.test":
            return httpx.Response(429, json={"error": "quota"})
        return httpx.Response(200, json={"query_status": "hash_not_found"})

    transport = httpx.MockTransport(handler)
    clients = (
        VirusTotalClient("vt-key", "https://vt.test", 1, transport),
        MalwareBazaarClient("mb-key", "https://mb.test", 1, transport),
    )
    try:
        result = await HashInvestigationService(*clients).investigate(HASH)
    finally:
        await close_clients(*clients)

    assert result.status == "failed"
    assert result.sources[0].error_code == "rate_limit"
    assert result.sources[1].status == "not_found"
