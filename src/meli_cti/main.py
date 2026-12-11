from __future__ import annotations

import logging
from pathlib import Path
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from meli_cti.api import router
from meli_cti.application import AnalysisApplication
from meli_cti.clients import MalwareBazaarClient, VirusTotalClient, TriageClient
from meli_cti.config import Settings
from meli_cti.database import Database
from meli_cti.llm import create_llm

logger = logging.getLogger(__name__)


def create_app(
    database: Database | None = None,
    analysis_application: AnalysisApplication | None = None,
) -> FastAPI:
    settings = Settings.from_env()
    repository = database or (
        analysis_application.database if analysis_application else Database(settings.database_path)
    )
    owns_application = analysis_application is None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        repository.initialize()
        application = analysis_application or _default_application(settings, repository)
        app.state.database = repository
        app.state.analysis_application = application
        try:
            yield
        finally:
            if owns_application:
                await application.close()

    app = FastAPI(
        title="API de Inteligência de Ameaças MELI",
        version="0.5.0",
        description="Triagem de malware com proveniência. Nenhuma amostra é baixada.",
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(Exception)
    async def unexpected_error(_request: Request, _exc: Exception):
        logger.exception("Unhandled API error")
        return JSONResponse(status_code=500, content={"error": "Erro interno"})

    app.include_router(router)
    frontend = Path(__file__).with_name("web")
    if frontend.joinpath("index.html").is_file():
        app.mount("/", StaticFiles(directory=frontend, html=True), name="frontend")
    return app


def _default_application(settings: Settings, database: Database) -> AnalysisApplication:
    clients = [
        VirusTotalClient(settings.vt_api_key, settings.vt_base_url, settings.timeout_seconds),
        MalwareBazaarClient(
            settings.malwarebazaar_auth_key,
            settings.malwarebazaar_base_url,
            settings.timeout_seconds,
        ),
    ]
    if settings.triage_api_key:
        clients.append(
            TriageClient(settings.triage_api_key, settings.triage_base_url, settings.timeout_seconds)
        )
    return AnalysisApplication(
        database,
        tuple(clients),
        lambda: create_llm(
            settings.genai_provider, settings.openai_api_key, settings.genai_model,
            google_api_key=settings.google_api_key,
        ),
    )


app = create_app()


def run() -> None:
    import uvicorn

    uvicorn.run("meli_cti.main:app", host="127.0.0.1", port=8000, reload=False)


if __name__ == "__main__":
    run()
