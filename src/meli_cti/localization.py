"""Portuguese presentation for stable API codes and older stored reports.

New reports are written in Portuguese. Original vendor evidence is kept verbatim.
"""

import re

LABELS = {
    "high": "Alta", "medium": "Média", "low": "Baixa", "unknown": "Não determinada",
    "complete": "Concluída", "partial": "Parcial", "failed": "Falhou",
    "ai_failed": "Falha na IA", "inconclusive": "Inconclusiva", "candidate": "Candidata",
    "attributed": "Atribuída", "third_party_assessment": "Avaliação de terceiros",
    "confirmed_fact": "Fato confirmado", "hypothesis": "Hipótese", "fact": "Fato",
    "analytic_judgment": "Juízo analítico", "malicious": "Malicioso",
    "suspicious": "Suspeito", "benign": "Benigno", "contacted": "Contato reportado",
    "embedded": "Embutido", "related": "Relacionado", "sample_metadata": "Metadado da amostra",
    "domain": "Domínio", "file_name": "Nome do arquivo",
}

LEGACY = {
    "Malware Triage Threat Intelligence Report": "Relatório de inteligência de ameaças - triagem de malware",
    "Hunt for the SHA-256, SHA-1, MD5 and observed file names across EDR, email and proxy telemetry.":
        "Pesquisar hashes e nomes de arquivo no EDR, correio e proxy.",
    "No ATT&CK technique has explicit evidentiary support.":
        "Nenhuma técnica ATT&CK tem evidência comportamental específica.",
    "Network artifacts are related observations, not confirmed malicious infrastructure or C2.":
        "Artefatos de rede são relações reportadas, sem confirmação de infraestrutura maliciosa ou C2.",
    "Insufficient corroborated evidence for malware-family attribution.":
        "Evidências corroboradas insuficientes para atribuir uma família de malware.",
}


def label(value: object) -> str:
    text = str(value)
    if text in LABELS:
        return LABELS[text]
    for original, translation in LEGACY.items():
        text = text.replace(original, translation)
    text = re.sub(r"The collection identified metadata for SHA-256 (\w+) from (\d+) source\(s\)\. .*",
                  r"Foram coletados metadados do SHA-256 \1 em \2 fontes. Atribuições exigem evidências específicas.", text)
    text = re.sub(r"An analysis of the sample identified by SHA-256 (\w+) reveals .*",
                  r"A análise da amostra SHA-256 \1 reúne sinais de terceiros; atribuição exige validação.", text)
    text = re.sub(r"collected (\d+) evidence record\(s\)", r"coletados \1 registros de evidência", text)
    return text


def localize_report_values(value, key=""):
    """Display stored fields; never alter technical identifiers or source evidence."""
    if key in {"evidence_ledger", "third_party_detection_labels", "indicators", "sample_sha256",
               "family", "model_name", "model_provider", "name", "technique_id", "evidence_ids",
               "recommendation_reviews", "category", "confidence", "status", "evidence_type",
               "relationship", "type", "code"}:
        return value
    if isinstance(value, dict):
        return {name: localize_report_values(item, name) for name, item in value.items()}
    if isinstance(value, list):
        return [localize_report_values(item, key) for item in value]
    return label(value) if isinstance(value, str) else value
