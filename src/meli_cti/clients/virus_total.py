from __future__ import annotations

import base64
import ipaddress
import re
import json
from typing import Any
from urllib.parse import urlsplit

import httpx

from meli_cti.clients.base import BaseClient
from meli_cti.errors import SourceError
from meli_cti.models import (
    DetectionStats,
    FileFacts,
    RelatedArtifact,
    SourceResult,
    utc_from_timestamp,
)


class VirusTotalClient(BaseClient):
    source = "virustotal"

    def __init__(self, api_key: str | None, base_url: str, timeout: float, transport=None):
        super().__init__(base_url, timeout, transport)
        self._api_key = api_key

    async def get_file(self, sha256: str) -> SourceResult:
        key = self.require_key(self.source, self._api_key)
        try:
            response = await self._client.get(
                f"/files/{sha256}",
                params={"relationships": "contacted_ips,contacted_domains,contacted_urls"},
                headers={"x-apikey": key},
            )
            response.raise_for_status()
            payload = response.json()
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return SourceResult(source=self.source, status="not_found", message="Hash não encontrado")
            self._raise_mapped(exc)
        except httpx.HTTPError as exc:
            self._raise_mapped(exc)
        except ValueError as exc:
            raise SourceError(self.source, "invalid_response", "A fonte retornou JSON inválido") from exc

        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            raise SourceError(self.source, "invalid_response", "Resposta sem objeto de dados válido")
        data = payload["data"]
        attributes = data.get("attributes", {})
        if not isinstance(attributes, dict):
            raise SourceError(self.source, "invalid_response", "Resposta com atributos inválidos")
        stats = attributes.get("last_analysis_stats") or {}
        results = attributes.get("last_analysis_results") or {}
        warnings: list[str] = []
        if not isinstance(stats, dict):
            stats = {}
            warnings.append("Estatísticas de detecção malformadas ignoradas")
        if not isinstance(results, dict):
            results = {}
            warnings.append("Resultados de detecção malformados ignorados")
        names = sorted(
            {
                item.get("result")
                for item in results.values()
                if isinstance(item, dict) and item.get("result")
            }
        )
        facts = FileFacts(
            sha256=attributes.get("sha256") or data.get("id") or sha256,
            sha1=attributes.get("sha1"),
            md5=attributes.get("md5"),
            file_name=_first_name(attributes),
            file_type=attributes.get("type_description") or attributes.get("type_tag"),
            size=attributes.get("size"),
            first_seen=utc_from_timestamp(attributes.get("first_submission_date")),
            last_analysis=utc_from_timestamp(attributes.get("last_analysis_date")),
            detection_stats=DetectionStats.model_validate(stats) if stats else None,
            detection_names=names,
            tags=attributes.get("tags") or [],
        )
        related, relationship_warnings = _parse_relationships(data.get("relationships"))
        warnings.extend(relationship_warnings)
        behavioral = []
        for field in ("popular_threat_classification", "crowdsourced_yara_results", "sandbox_verdicts", "tags"):
            if attributes.get(field):
                behavioral.append(f"VirusTotal third-party {field}: {json.dumps(attributes[field], ensure_ascii=False)[:16000]}")
        for endpoint in ("behaviour_summary", "behaviour_mitre_trees"):
            try:
                extra = await self._client.get(f"/files/{sha256}/{endpoint}", headers={"x-apikey": key})
                extra.raise_for_status()
                extra_data = extra.json().get("data")
                if not isinstance(extra_data, dict):
                    warnings.append(f"{endpoint}: resposta inválida")
                    continue
                entries = _behavior_evidence(endpoint, extra_data)
                warnings.append(f"{endpoint}: coletados {len(entries)} registros de evidência")
                behavioral.extend(entries)
                if not entries:
                    warnings.append(f"{endpoint}: sem evidência comportamental no retorno")
            except httpx.HTTPStatusError as exc:
                warnings.append(f"{endpoint}: HTTP {exc.response.status_code}; cobertura comportamental incompleta")
            except (httpx.HTTPError, ValueError, AttributeError):
                warnings.append(f"{endpoint}: falha de consulta ou resposta; cobertura comportamental incompleta")
        return SourceResult(
            source=self.source,
            status="ok",
            facts=facts,
            related_artifacts=related,
            warnings=sorted(set(warnings)),
            behavioral_evidence=sorted(set(behavioral)),
            raw=payload,
        )


def _behavior_evidence(endpoint: str, data: dict) -> list[str]:
    entries = []
    if isinstance(data.get("attributes"), dict):
        data = data["attributes"]
    if endpoint == "behaviour_mitre_trees":
        for sandbox, tree in data.items():
            if not isinstance(tree, dict):
                continue
            for tactic in tree.get("tactics", []):
                if not isinstance(tactic, dict):
                    continue
                for technique in tactic.get("techniques", []):
                    if not isinstance(technique, dict) or not re.fullmatch(r"T\d{4}(?:\.\d{3})?", str(technique.get("id", ""))):
                        continue
                    signatures = [s.get("description", "") for s in technique.get("signatures", []) if isinstance(s, dict)]
                    entries.append(f"Sandbox {sandbox} reports ATT&CK {technique['id']} {technique.get('name', '')}; tactic {tactic.get('id', '')}; signatures: {json.dumps(signatures, ensure_ascii=False)}. Third-party sandbox mapping, not analyst confirmation.")
    else:
        for technique in data.get("mitre_attack_techniques", []):
            if isinstance(technique, dict) and re.fullmatch(r"T\d{4}(?:\.\d{3})?", str(technique.get("id", ""))):
                entries.append(f"Sandbox aggregated reports ATT&CK {technique['id']} {technique.get('name', technique['id'])}; tactic unavailable; signatures: {technique.get('signature_description', '')}. Third-party mapping.")
        for field in ("processes_created", "processes_injected", "files_written", "files_deleted", "registry_keys_set", "command_executions", "commands_executed", "signature_matches"):
            values = data.get(field)
            if values:
                entries.append(f"VirusTotal aggregated sandbox behavior {field}: {json.dumps(values, ensure_ascii=False)[:12000]}. Third-party observation.")
    return entries


def _first_name(attributes: dict[str, Any]) -> str | None:
    names = attributes.get("names") or []
    return attributes.get("meaningful_name") or (names[0] if names else None)


def _parse_relationships(value: Any) -> tuple[list[RelatedArtifact], list[str]]:
    if not isinstance(value, dict):
        return [], []
    related: list[RelatedArtifact] = []
    warnings: list[str] = []
    mapping = {
        "contacted_ips": "ip",
        "contacted_domains": "domain",
        "contacted_urls": "url",
    }
    for relationship, expected_type in mapping.items():
        container = value.get(relationship) or {}
        items = container.get("data", []) if isinstance(container, dict) else []
        if not isinstance(items, list):
            warnings.append(f"Relação {relationship} malformada ignorada")
            continue
        for item in items:
            artifact = _relationship_item(item, expected_type)
            if artifact:
                related.append(artifact)
            else:
                warnings.append(f"Item inválido em {relationship} ignorado")
    return related, sorted(set(warnings))


def _relationship_item(item: Any, expected_type: str) -> RelatedArtifact | None:
    if not isinstance(item, dict):
        return None
    raw_value = item.get("id")
    if not isinstance(raw_value, str) or not raw_value:
        return None
    if expected_type == "ip":
        try:
            parsed = ipaddress.ip_address(raw_value)
        except ValueError:
            return None
        indicator_type = "ipv4" if parsed.version == 4 else "ipv6"
        value = parsed.compressed
    elif expected_type == "domain":
        value = raw_value.rstrip(".").lower()
        if not value or "." not in value:
            return None
        indicator_type = "domain"
    else:
        value = _decode_vt_url_id(raw_value)
        if value is None:
            return None
        indicator_type = "url"
    return RelatedArtifact(type=indicator_type, value=value, relationship="contacted")


def _decode_vt_url_id(value: str) -> str | None:
    try:
        padding = "=" * (-len(value) % 4)
        decoded = base64.urlsafe_b64decode(value + padding).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    parsed = urlsplit(decoded)
    return decoded if parsed.scheme in {"http", "https"} and parsed.hostname else None
