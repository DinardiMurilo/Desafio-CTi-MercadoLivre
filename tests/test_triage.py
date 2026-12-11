from __future__ import annotations

import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

from meli_cti.clients.triage import TriageClient
from meli_cti.normalization import normalize_investigation
from meli_cti.models import HashInvestigation
from meli_cti.config import Settings
from meli_cti.database import Database
from meli_cti.main import create_app

HASH = "7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e"


def _run(coroutine):
    return asyncio.run(coroutine)


def test_triage_search_and_overview_enrich_without_downloading_sample():
    requests = []

    def handler(request):
        requests.append(request)
        assert request.headers["Authorization"] == "Bearer test-key"
        if request.url.path == "/api/v0/search":
            assert request.url.params["query"] == f"sha256:{HASH}"
            return httpx.Response(200, json={"data": [{"id": "241209-abc123", "status": "reported"}]})
        assert request.url.path == "/api/v0/samples/241209-abc123/overview.json"
        return httpx.Response(200, json={
            "sample": {"sha256": HASH, "target": "sample.exe", "iocs": {
                "ips": ["203.0.113.10"], "domains": ["Example.COM"],
            }},
            "analysis": {"family": ["ExampleFamily"], "tags": ["trojan"], "score": 8},
            "signatures": [{"name": "Observed behavior", "ttp": ["T1059.004"]}],
            "extracted": [{"config": {"c2": ["203.0.113.10:443"]}}],
        })

    async def scenario():
        client = TriageClient("test-key", "https://tria.ge/api/v0/", 1, httpx.MockTransport(handler))
        try:
            return await client.get_file(HASH)
        finally:
            await client.aclose()

    result = _run(scenario())
    assert result.status == "ok"
    assert result.facts.detection_names == ["ExampleFamily"]
    assert {(item.type, item.relationship) for item in result.related_artifacts} == {
        ("ipv4", "related"), ("domain", "related"),
    }
    assert any("T1059.004" in item for item in result.behavioral_evidence)
    assert any("possíveis endpoints C2" in item for item in result.behavioral_evidence)
    normalized = normalize_investigation(HashInvestigation(sha256=HASH, status="complete", sources=[result]))
    assert all(item.classification == "unknown" for item in normalized.indicators)
    assert any(item.source == "triage" and item.evidence_type == "third_party_assessment"
               for item in normalized.evidence)
    assert len(requests) == 2


def test_triage_rejects_unrelated_overview_and_returns_not_found():
    def handler(request):
        if request.url.path.endswith("search"):
            return httpx.Response(200, json={"data": [{"id": "241209-abc123", "status": "reported"}]})
        return httpx.Response(200, json={"sample": {"sha256": "a" * 64}})

    async def scenario():
        client = TriageClient("test-key", "https://tria.ge/api/v0/", 1, httpx.MockTransport(handler))
        try:
            return await client.get_file(HASH)
        finally:
            await client.aclose()

    assert _run(scenario()).status == "not_found"


@pytest.mark.parametrize("triage_key", ["", "test-key"])
def test_api_starts_with_or_without_triage_key(tmp_path, monkeypatch, triage_key):
    monkeypatch.setattr(Settings, "from_env", classmethod(lambda cls: cls(
        vt_api_key=None, malwarebazaar_auth_key=None, openai_api_key=None,
        genai_model=None, triage_api_key=triage_key or None,
    )))
    app = create_app(Database(tmp_path / "cti.db"))
    expected_sources = ["virustotal", "malwarebazaar"]
    if triage_key:
        expected_sources.append("triage")

    with TestClient(app) as client:
        assert client.get("/health").json() == {"status": "ok", "database": "ok"}
        configured = app.state.analysis_application._hash_clients
        assert [source.source for source in configured] == expected_sources
