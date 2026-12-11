from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from meli_cti.agent import AgentExecutionError, run_analysis_graph
from meli_cti.analysis import analyze as deterministic_analyze
from meli_cti.database import Database, StoredScan
from meli_cti.llm import LLMConfigurationError, StructuredLLM
from meli_cti.normalization import normalize_investigation
from meli_cti.reporting import ThreatIntelligenceReport, build_report
from meli_cti.service import HashInvestigationService, close_clients


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    scan_id: int
    cached: bool
    status: str
    report: ThreatIntelligenceReport


class ArtifactNotFound(RuntimeError):
    def __init__(self, scan_id: int):
        super().__init__("Hash não encontrado nas fontes de inteligência configuradas")
        self.scan_id = scan_id


class AnalysisUnavailable(RuntimeError):
    def __init__(self, code: str, scan_id: int | None = None):
        messages = {
            "source_unavailable": "Nenhuma fonte de inteligência retornou metadados utilizáveis",
            "ai_configuration": "A GenAI não está configurada; confira provedor, modelo e chave",
            "ai_model_identifier": (
                "GENAI_MODEL inválido: use o identificador da API Gemini, sem espaços, "
                "em vez do nome de apresentação. Corrija o .env e recrie o container."
            ),
            "ai_unavailable": "Falha na análise GenAI; verifique modelo, cota e conexão",
            "ai_rate_limit": "Limite de requisições ou cota da IA atingido; confira o plano e tente novamente mais tarde",
            "ai_access_denied": "A chave da IA foi recusada; confira as permissões e o projeto da API",
            "ai_model_unavailable": "Modelo indisponível para esta chave; confira GENAI_MODEL e os modelos habilitados na API",
            "ai_invalid_request": "A API da IA rejeitou a solicitação; confira o modelo e o formato estruturado",
            "ai_service_unavailable": "O serviço do modelo está temporariamente indisponível (HTTP 503); tente novamente mais tarde",
        }
        super().__init__(messages.get(code, "Análise indisponível"))
        self.code = code
        self.scan_id = scan_id


class AnalysisApplication:
    def __init__(
        self,
        database: Database,
        hash_clients: tuple,
        llm_factory: Callable[[], StructuredLLM],
    ):
        self.database = database
        self._hash_clients = hash_clients
        self._llm_factory = llm_factory

    async def analyze(self, sha256: str, force: bool = False) -> AnalysisResult:
        normalized_hash = sha256.lower()
        if not force:
            cached = self.database.get_latest(normalized_hash)
            if cached and cached.status in {"complete", "partial"}:
                triage_enabled = any(client.source == "triage" for client in self._hash_clients)
                triage_attempted = (
                    "triage" in cached.report.sources_consulted or "triage" in cached.report.source_failures
                )
                if not triage_enabled or triage_attempted:
                    return self._cached_result(cached)

        try:
            llm = self._llm_factory()
        except LLMConfigurationError as exc:
            raise AnalysisUnavailable(exc.code) from exc

        collection = await HashInvestigationService(*self._hash_clients).investigate(normalized_hash)
        normalized = normalize_investigation(collection)
        deterministic = deterministic_analyze(normalized)

        if collection.status == "failed":
            report = build_report(normalized, deterministic)
            scan_id = self.database.save_report(report, "failed")
            if collection.sources and all(item.status == "not_found" for item in collection.sources):
                raise ArtifactNotFound(scan_id)
            raise AnalysisUnavailable("source_unavailable", scan_id)

        try:
            agentic = await run_analysis_graph(normalized, llm)
        except AgentExecutionError as exc:
            report = build_report(normalized, deterministic)
            scan_id = self.database.save_report(report, "ai_failed")
            raise AnalysisUnavailable(exc.code, scan_id) from exc

        report = build_report(normalized, deterministic, agentic)
        scan_id = self.database.save_report(report, collection.status)
        return AnalysisResult(scan_id, False, collection.status, report)

    def get_latest(self, sha256: str) -> AnalysisResult | None:
        stored = self.database.get_latest(sha256.lower())
        return self._cached_result(stored) if stored else None

    def get_by_id(self, scan_id: int) -> AnalysisResult | None:
        stored = self.database.get_by_id(scan_id)
        return self._cached_result(stored) if stored else None

    def history(self, limit: int, offset: int) -> list[dict]:
        return self.database.list_history(limit, offset)

    def indicators(
        self,
        indicator_type: str | None,
        value: str | None,
        sha256: str | None,
        limit: int,
        offset: int,
    ) -> list[dict]:
        return self.database.search_indicators(
            indicator_type, value, sha256, limit, offset
        )

    async def close(self) -> None:
        await close_clients(*self._hash_clients)

    @staticmethod
    def _cached_result(stored: StoredScan) -> AnalysisResult:
        return AnalysisResult(stored.id, True, stored.status, stored.report)
