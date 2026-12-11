from __future__ import annotations

import json
import sqlite3
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from meli_cti.analysis import analyze
from meli_cti.application import AnalysisApplication, AnalysisUnavailable
from meli_cti.llm import create_llm
from meli_cti.database import Database
from meli_cti.models import FileFacts, HashInvestigation, RelatedArtifact, SourceResult
from meli_cti.normalization import normalize_investigation
from meli_cti.reporting import build_report

HASH = "7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e"


def _report():
    collection = HashInvestigation(
        sha256=HASH,
        status="complete",
        sources=[
            SourceResult(
                source="virustotal",
                status="ok",
                facts=FileFacts(
                    sha256=HASH,
                    sha1="a" * 40,
                    md5="b" * 32,
                    file_name="sample.exe",
                ),
                related_artifacts=[
                    RelatedArtifact(
                        type="ipv4", value="203.0.113.15", relationship="contacted"
                    ),
                    RelatedArtifact(
                        type="domain", value="example.test", relationship="contacted"
                    ),
                ],
            )
        ],
    )
    normalized = normalize_investigation(collection)
    return build_report(normalized, analyze(normalized))


def test_database_initialization_is_idempotent_and_report_is_atomic(tmp_path):
    path = tmp_path / "cti.db"
    database = Database(path)
    database.initialize()
    database.initialize()

    scan_id = database.save_report(_report(), "complete")
    stored = database.get_latest(HASH.upper())

    assert database.healthcheck()
    assert stored is not None
    assert stored.id == scan_id
    assert stored.report.sample_sha256 == HASH
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT count(*) FROM scans").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM analysis").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM indicators").fetchone()[0] == 6


def test_history_latest_cache_and_indicator_filters(tmp_path):
    database = Database(tmp_path / "cti.db")
    database.initialize()
    first = database.save_report(_report(), "complete")
    second = database.save_report(_report(), "partial")

    latest = database.get_latest(HASH)
    history = database.list_history(limit=10)
    ips = database.search_indicators(indicator_type="ipv4", value="203.0.113", sha256=HASH)
    literal_wildcard = database.search_indicators(value="%")

    assert latest and latest.id == second
    assert [item["id"] for item in history] == [second, first]
    assert len(ips) == 2
    assert all(item["value"] == "203.0.113.15" for item in ips)
    assert literal_wildcard == []


def test_application_returns_cache_without_calling_sources_or_llm(tmp_path):
    database = Database(tmp_path / "cti.db")
    database.initialize()
    report = _report()
    scan_id = database.save_report(report, "complete")

    def forbidden_llm():
        raise AssertionError("LLM must not be created for a cache hit")

    application = AnalysisApplication(database, (), forbidden_llm)
    coroutine = application.analyze(HASH)
    try:
        coroutine.send(None)
    except StopIteration as completed:
        result = completed.value
    else:
        pytest.fail("cached analysis unexpectedly yielded control")

    assert result.cached is True
    assert result.scan_id == scan_id


def test_pre_triage_cache_is_refreshed_instead_of_returned(tmp_path):
    database = Database(tmp_path / "cti.db")
    database.initialize()
    database.save_report(_report(), "complete")

    triage = SimpleNamespace(source="triage")
    application = AnalysisApplication(database, (triage,), lambda: create_llm("openai", None, "test-model"))
    coroutine = application.analyze(HASH)
    try:
        with pytest.raises(AnalysisUnavailable) as caught:
            coroutine.send(None)
    finally:
        coroutine.close()

    assert caught.value.code == "ai_configuration"
    assert len(database.list_history()) == 1


def test_invalid_google_model_produces_actionable_error_before_collection(tmp_path):
    database = Database(tmp_path / "cti.db")
    database.initialize()
    application = AnalysisApplication(
        database, (),
        lambda: create_llm("google", None, "Gemini 4 Hydrogen", google_api_key="private-test-key"),
    )
    coroutine = application.analyze(HASH, force=True)
    try:
        with pytest.raises(AnalysisUnavailable) as caught:
            coroutine.send(None)
    finally:
        coroutine.close()

    assert caught.value.code == "ai_model_identifier"
    assert "identificador da API" in str(caught.value)
    assert "private-test-key" not in str(caught.value)
    assert database.list_history() == []


def test_fastapi_read_endpoints_with_injected_application(tmp_path):
    from meli_cti.main import create_app

    database = Database(tmp_path / "cti.db")
    database.initialize()
    database.save_report(_report(), "complete")
    application = AnalysisApplication(database, (), lambda: None)
    app = create_app(database, application)

    with TestClient(app) as client:
        health_response = client.get("/health")
        assert health_response.status_code == 200
        assert health_response.json() == {"status": "ok", "database": "ok"}
        analysis_response = client.get(f"/api/v1/analyze/{HASH}")
        report_response = client.get(f"/api/v1/report/{HASH}")
        html_response = client.get(f"/api/v1/report/{HASH}/html")
        history_response = client.get("/api/v1/history")
        indicator_response = client.get("/api/v1/indicators", params={"type": "ipv4"})
        invalid_response = client.get("/api/v1/analyze/not-a-hash")

    assert analysis_response.status_code == 200
    assert analysis_response.json()["cached"] is True
    assert report_response.status_code == 200
    assert html_response.status_code == 200
    assert "Relatório" in html_response.text
    assert "application/pdf" not in html_response.headers["content-type"]
    assert html_response.headers["content-security-policy"]
    assert history_response.json()["items"]
    assert indicator_response.json()["items"][0]["value"] == "203.0.113.15"
    assert invalid_response.status_code == 422


def test_each_saved_scan_has_its_own_executive_and_technical_html(tmp_path):
    from meli_cti.main import create_app

    database = Database(tmp_path / "cti.db")
    database.initialize()
    first_report = _report()
    first_report.executive_summary = "Resumo do primeiro scan."
    first = database.save_report(first_report, "complete")
    second_report = _report()
    second_report.executive_summary = "Resumo do segundo scan."
    second = database.save_report(second_report, "partial")
    application = AnalysisApplication(database, (), lambda: None)

    with TestClient(create_app(database, application)) as client:
        first_json = client.get(f"/api/v1/scans/{first}")
        first_executive = client.get(f"/api/v1/scans/{first}/executive/html")
        second_executive = client.get(f"/api/v1/scans/{second}/executive/html")
        first_technical = client.get(f"/api/v1/scans/{first}/technical/html")
        missing = client.get("/api/v1/scans/999999/executive/html")

    assert first_json.json()["scan_id"] == first
    assert first_json.json()["report"]["executive_summary"] == "Resumo do primeiro scan."
    assert "Resumo do primeiro scan." in first_executive.text
    assert "Resumo do segundo scan." not in first_executive.text
    assert "Resumo do segundo scan." in second_executive.text
    assert "Relatório de triagem" in first_technical.text
    assert first_executive.headers["cache-control"] == "no-store"
    assert missing.status_code == 404


@pytest.mark.parametrize("available", [True, False])
def test_health_http_status_tracks_database_availability(tmp_path, available):
    from meli_cti.api import health

    database = Database(tmp_path / "data" / "cti.db")
    if available:
        database.initialize()
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(database=database)))

    response = health(request)

    assert response.status_code == (200 if available else 503)
    assert json.loads(response.body) == {
        "status": "ok" if available else "degraded",
        "database": "ok" if available else "unavailable",
    }
