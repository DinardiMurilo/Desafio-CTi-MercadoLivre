"""Conservative review of unstructured network containment proposals."""
from __future__ import annotations

import re
import unicodedata
from typing import Literal

from pydantic import BaseModel

from meli_cti.normalization import NormalizedIndicator

NETWORK_TYPES = {"ipv4", "ipv6", "domain", "url"}
REVIEWED_NETWORK_GUIDANCE = (
    "Correlacionar IPs, domínios e URLs com processos, horários e serviços legítimos; "
    "validar a maliciosidade e obter revisão do analista antes de qualquer bloqueio de rede. "
    "Não executar bloqueio preventivo com base apenas em indicadores não confirmados."
)
_BLOCK = re.compile(r"\b(?:bloque\w*|block\w*|blacklist\w*|deny\w*|barr\w*|imped\w*)\b")
_NETWORK = re.compile(
    r"\b(?:ips?|ipv[46]|dominios?|domains?|urls?|redes?|network|infraestrutura|infrastructure|"
    r"destinos?|destinations?|conexoes|connections?|trafego|traffic|enderecos?|addresses?)\b"
)
_FILE = re.compile(r"\b(?:hash(?:es)?|sha-?256|sha-?1|md5|arquivos?|files?|amostras?|samples?)\b")


class RecommendationReview(BaseModel):
    original: str
    replacement: str
    reason: str
    status: Literal["pending_analyst_review"] = "pending_analyst_review"


def review_recommendations(
    proposals: list[str], indicators: list[NormalizedIndicator],
) -> tuple[list[str], list[RecommendationReview]]:
    protected = [item for item in indicators if item.type in NETWORK_TYPES and item.classification != "malicious"]
    if not protected:
        return list(proposals), []
    classifications = ", ".join(sorted({item.classification for item in protected}))
    reason = (
        f"Proposta de bloqueio retida para revisão: existem indicadores de rede classificados como {classifications}. "
        "A relação com a amostra não comprova maliciosidade nem autoriza contenção de rede."
    )
    recommendations = []
    reviews = []
    for proposal in proposals:
        text = "".join(char for char in unicodedata.normalize("NFKD", proposal.casefold()) if not unicodedata.combining(char))
        actions = list(_BLOCK.finditer(text))
        protective = False
        if len(actions) == 1:
            prefix = text[:actions[0].start()]
            protective = bool(re.search(r"(?:nao|nunca|do not|never|avoid|evitar|antes de|before)\s+(?:(?:qualquer|any)\s+)?$", prefix))
        file_only = bool(_FILE.search(text)) and not _NETWORK.search(text)
        mentions_protected = any(item.value.casefold() in proposal.casefold() for item in protected)
        if proposal != REVIEWED_NETWORK_GUIDANCE and actions and not protective and (not file_only or mentions_protected):
            recommendations.append(REVIEWED_NETWORK_GUIDANCE)
            reviews.append(RecommendationReview(original=proposal, replacement=REVIEWED_NETWORK_GUIDANCE, reason=reason))
        else:
            recommendations.append(proposal)
    return list(dict.fromkeys(recommendations)), reviews
