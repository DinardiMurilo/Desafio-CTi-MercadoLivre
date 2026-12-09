from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

import httpx

from meli_cti.clients.base import BaseClient
from meli_cti.errors import SourceError
from meli_cti.models import FileFacts, RelatedArtifact, SourceResult

SAMPLE_ID = re.compile(r"^[a-zA-Z0-9_-]{6,80}$")
ATTACK_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.I)


class TriageClient(BaseClient):
    """Read existing public/account-visible analyses; never submit or download files."""

    source = "triage"

    def __init__(self, api_key: str, base_url: str, timeout: float, transport=None):
        super().__init__(base_url.rstrip("/") + "/", timeout, transport)
        self._api_key = api_key

    async def get_file(self, sha256: str) -> SourceResult:
        headers = {"Authorization": f"Bearer {self._api_key}"}
        try:
            response = await self._client.get("search", params={"query": f"sha256:{sha256}", "limit": 10}, headers=headers)
            response.raise_for_status()
            search = response.json()
            if not isinstance(search, dict) or not isinstance(search.get("data"), list):
                raise SourceError(self.source, "invalid_response", "Resposta de busca inválida")
            candidates = search["data"]
            for candidate in candidates:
                if not isinstance(candidate, dict) or candidate.get("status") != "reported":
                    continue
                sample_id = candidate.get("id")
                if not isinstance(sample_id, str) or not SAMPLE_ID.fullmatch(sample_id):
                    continue
                detail = await self._client.get(f"samples/{sample_id}/overview.json", headers=headers)
                if detail.status_code == 404:
                    continue
                detail.raise_for_status()
                overview = detail.json()
                if not isinstance(overview, dict) or not isinstance(overview.get("sample"), dict):
                    raise SourceError(self.source, "invalid_response", "Resumo de análise inválido")
                if str(overview["sample"].get("sha256", "")).lower() != sha256.lower():
                    continue
                return _parse_overview(overview, sha256, sample_id)
        except httpx.HTTPError as exc:
            self._raise_mapped(exc)
        except ValueError as exc:
            raise SourceError(self.source, "invalid_response", "A fonte retornou JSON inválido") from exc
        return SourceResult(source=self.source, status="not_found", message="Nenhuma análise concluída para o hash")


def _parse_overview(overview: dict[str, Any], sha256: str, sample_id: str) -> SourceResult:
    sample = overview["sample"]
    analysis = overview.get("analysis") if isinstance(overview.get("analysis"), dict) else {}
    labels = _strings(analysis.get("family"))
    tags = _strings(analysis.get("tags"))
    evidence = [f"Triage análise {sample_id}: pontuação reportada {analysis['score']}; avaliação de terceiros. "] if isinstance(analysis.get("score"), int) else []
    related: list[RelatedArtifact] = []
    for container in [sample, *(item for item in overview.get("targets", []) if isinstance(item, dict))] if isinstance(overview.get("targets", []), list) else [sample]:
        iocs = container.get("iocs") if isinstance(container.get("iocs"), dict) else {}
        for field, kind in (("ips", "ip"), ("domains", "domain"), ("urls", "url")):
            for value in _strings(iocs.get(field))[:100]:
                artifact = _artifact(kind, value)
                if artifact and artifact not in related:
                    related.append(artifact)
    signatures = overview.get("signatures")
    for signature in (signatures[:100] if isinstance(signatures, list) else []):
        if not isinstance(signature, dict):
            continue
        name = str(signature.get("name", ""))[:160]
        if name:
            evidence.append(f"Triage análise {sample_id}: assinatura de sandbox {name!r}; avaliação de terceiros.")
        for technique in _strings(signature.get("ttp")):
            if ATTACK_ID.fullmatch(technique):
                evidence.append(f"Triage análise {sample_id}: assinatura {name!r} reporta ATT&CK {technique}; mapeamento de terceiros, não confirmação analítica.")
    tasks = overview.get("tasks") or []
    if isinstance(tasks, dict):
        tasks = list(tasks.values())
    for task in (tasks[:30] if isinstance(tasks, list) else []):
        if not isinstance(task, dict):
            continue
        for technique in _strings(task.get("ttp")):
            if ATTACK_ID.fullmatch(technique):
                evidence.append(f"Triage análise {sample_id}: tarefa de sandbox reporta ATT&CK {technique}; mapeamento de terceiros, não confirmação analítica.")
    extracted = overview.get("extracted")
    for item in (extracted[:30] if isinstance(extracted, list) else []):
        if not isinstance(item, dict) or not isinstance(item.get("config"), dict):
            continue
        config = item["config"]
        family = config.get("family")
        if isinstance(family, str) and family.strip():
            labels.append(family.strip())
            evidence.append(f"Triage análise {sample_id}: configuração extraída classificada como {family[:100]!r}; avaliação de terceiros.")
        c2 = _strings(config.get("c2"))[:50]
        if c2:
            evidence.append(f"Triage análise {sample_id}: configuração extraída lista possíveis endpoints C2: {c2!r}; correlacionar com tráfego antes de confirmar comunicação.")
    facts = FileFacts(
        sha256=sha256,
        sha1=sample.get("sha1"), md5=sample.get("md5"),
        file_name=sample.get("target") if isinstance(sample.get("target"), str) else None,
        file_type=sample.get("filetype"), size=sample.get("size"),
        detection_names=sorted(set(labels)), tags=tags,
    )
    return SourceResult(source="triage", status="ok", facts=facts,
                        related_artifacts=related, behavioral_evidence=evidence,
                        warnings=["Resultado de sandbox externo; indicadores de rede e família exigem corroboração."],
                        raw=overview)


def _strings(values: Any) -> list[str]:
    return [item.strip()[:500] for item in values[:100] if isinstance(item, str) and item.strip()] if isinstance(values, list) else []


def _artifact(kind: str, value: str) -> RelatedArtifact | None:
    if kind == "ip":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None
        return RelatedArtifact(type="ipv4" if ip.version == 4 else "ipv6", value=str(ip), relationship="related")
    if kind == "domain" and "." in value and len(value) <= 253:
        return RelatedArtifact(type="domain", value=value, relationship="related")
    if kind == "url":
        parsed = urlsplit(value)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            return RelatedArtifact(type="url", value=value, relationship="related")
    return None
