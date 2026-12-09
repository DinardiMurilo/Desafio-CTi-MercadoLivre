from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, Response
from meli_cti.exports import export_indicators

from meli_cti.api_models import (
    AnalyzeRequest,
    AnalyzeResponse,
    HistoryResponse,
    IndicatorSearchResponse,
)
from meli_cti.application import (
    AnalysisApplication,
    AnalysisUnavailable,
    ArtifactNotFound,
)
from meli_cti.models import SHA256_PATTERN
from meli_cti.html_report import render_executive_html, render_html_report
from meli_cti.reporting import ThreatIntelligenceReport

router = APIRouter()
REPORT_HEADERS = {"Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"}
Sha256Path = Annotated[str, Path(pattern=SHA256_PATTERN.pattern)]
ScanIdPath = Annotated[int, Path(ge=1)]
IndicatorType = Literal["sha256", "sha1", "md5", "ipv4", "ipv6", "domain", "url", "file_name"]


def get_application(request: Request) -> AnalysisApplication:
    return request.app.state.analysis_application


ApplicationDependency = Annotated[AnalysisApplication, Depends(get_application)]


@router.get("/api/v1/indicators/duplicates", tags=["indicators"])
def duplicates(application: ApplicationDependency,
               limit: Annotated[int, Query(ge=1, le=500)] = 100,
               offset: Annotated[int, Query(ge=0)] = 0) -> dict:
    return {"items": application.database.duplicate_indicators(limit, offset), "limit": limit, "offset": offset}


@router.get("/api/v1/report/{sha256}/indicators", tags=["reports"])
def download_indicators(sha256: Sha256Path, application: ApplicationDependency,
                        format: Literal["json", "csv"] = "json") -> Response:
    result = application.get_latest(sha256)
    if result is None:
        raise HTTPException(404, detail="Relatório não encontrado")
    return Response(export_indicators(result.report, format),
                    media_type="application/json" if format == "json" else "text/csv",
                    headers={"Content-Disposition": f'attachment; filename="indicators-{result.report.sample_sha256}.{format}"'})


@router.get("/health", tags=["system"])
def health(request: Request) -> JSONResponse:
    database_ok = request.app.state.database.healthcheck()
    return JSONResponse(
        status_code=200 if database_ok else 503,
        content={
            "status": "ok" if database_ok else "degraded",
            "database": "ok" if database_ok else "unavailable",
        },
    )


@router.post(
    "/api/v1/analyze",
    response_model=AnalyzeResponse,
    tags=["analysis"],
    summary="Investigar um SHA-256",
)
async def analyze_hash(payload: AnalyzeRequest, application: ApplicationDependency) -> AnalyzeResponse:
    try:
        result = await application.analyze(payload.sha256, payload.force)
    except ArtifactNotFound as exc:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            detail={"message": str(exc), "scan_id": exc.scan_id},
        ) from exc
    except AnalysisUnavailable as exc:
        status_code = (
            status.HTTP_503_SERVICE_UNAVAILABLE
            if exc.code in {"ai_configuration", "ai_model_identifier", "source_unavailable", "ai_rate_limit", "ai_access_denied", "ai_model_unavailable", "ai_service_unavailable"}
            else status.HTTP_502_BAD_GATEWAY
        )
        raise HTTPException(
            status_code,
            detail={"message": str(exc), "code": exc.code, "scan_id": exc.scan_id},
        ) from exc
    return AnalyzeResponse(
        scan_id=result.scan_id,
        cached=result.cached,
        status=result.status,
        report=result.report,
    )


@router.get(
    "/api/v1/analyze/{sha256}",
    response_model=AnalyzeResponse,
    tags=["analysis"],
)
def get_analysis(sha256: Sha256Path, application: ApplicationDependency) -> AnalyzeResponse:
    result = application.get_latest(sha256)
    if result is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Análise não encontrada")
    return AnalyzeResponse(
        scan_id=result.scan_id,
        cached=True,
        status=result.status,
        report=result.report,
    )


@router.get("/api/v1/scans/{scan_id}", response_model=AnalyzeResponse, tags=["analysis"])
def get_scan(scan_id: ScanIdPath, application: ApplicationDependency) -> AnalyzeResponse:
    result = application.get_by_id(scan_id)
    if result is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Análise não encontrada")
    return AnalyzeResponse(scan_id=scan_id, cached=True, status=result.status, report=result.report)


@router.get("/api/v1/scans/{scan_id}/executive/html", response_class=HTMLResponse, tags=["reports"])
def get_scan_executive(scan_id: ScanIdPath, application: ApplicationDependency) -> HTMLResponse:
    result = application.get_by_id(scan_id)
    if result is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Análise não encontrada")
    return HTMLResponse(content=render_executive_html(result.report, scan_id), headers=REPORT_HEADERS)


@router.get("/api/v1/scans/{scan_id}/technical/html", response_class=HTMLResponse, tags=["reports"])
def get_scan_technical(scan_id: ScanIdPath, application: ApplicationDependency) -> HTMLResponse:
    result = application.get_by_id(scan_id)
    if result is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Análise não encontrada")
    return HTMLResponse(content=render_html_report(result.report), headers=REPORT_HEADERS)


@router.get("/api/v1/history", response_model=HistoryResponse, tags=["analysis"])
def get_history(
    application: ApplicationDependency,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> HistoryResponse:
    return HistoryResponse(
        items=application.history(limit, offset), limit=limit, offset=offset
    )


@router.get(
    "/api/v1/indicators",
    response_model=IndicatorSearchResponse,
    tags=["indicators"],
)
def search_indicators(
    application: ApplicationDependency,
    indicator_type: Annotated[IndicatorType | None, Query(alias="type")] = None,
    value: Annotated[str | None, Query(min_length=1, max_length=2048)] = None,
    sha256: Annotated[str | None, Query(pattern=SHA256_PATTERN.pattern)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> IndicatorSearchResponse:
    items = application.indicators(indicator_type, value, sha256, limit, offset)
    return IndicatorSearchResponse(items=items, limit=limit, offset=offset)


@router.get(
    "/api/v1/report/{sha256}",
    response_model=ThreatIntelligenceReport,
    tags=["reports"],
)
def get_report(sha256: Sha256Path, application: ApplicationDependency) -> ThreatIntelligenceReport:
    result = application.get_latest(sha256)
    if result is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Relatório não encontrado")
    return result.report


@router.get(
    "/api/v1/report/{sha256}/html",
    response_class=HTMLResponse,
    tags=["reports"],
    summary="Exibir relatório técnico HTML para impressão",
)
def get_html_report(sha256: Sha256Path, application: ApplicationDependency) -> HTMLResponse:
    result = application.get_latest(sha256)
    if result is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Relatório não encontrado")
    return HTMLResponse(
        content=render_html_report(result.report),
        headers=REPORT_HEADERS,
    )
