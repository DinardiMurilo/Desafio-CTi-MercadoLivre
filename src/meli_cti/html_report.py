from __future__ import annotations

import html
import json
import re
from datetime import datetime

from meli_cti.reporting import ThreatIntelligenceReport
from meli_cti.localization import label


def render_html_report(report: ThreatIntelligenceReport) -> str:
    """Render an escaped, dependency-free, printable HTML report."""
    report = ThreatIntelligenceReport.model_validate(report.model_dump())
    e = _escape
    evidence_anchors = {item.id: f"evidence-{index}" for index, item in enumerate(report.evidence_ledger)}
    technical_analysis = (
        report.agentic_analysis.narrative.technical_analysis if report.agentic_analysis else
        "\n\n".join(item.statement for item in report.key_findings)
    )
    findings = "".join(
        f"<li><strong>{e(item.category)}</strong> - {e(_finding_summary(item.statement))}<p>Evidências: {e(', '.join(item.evidence_ids))}</p></li>"
        for item in report.key_findings
    ) or "<li>Nenhum achado técnico disponível.</li>"
    indicators = "".join(
        "<tr>"
        f"<td>{e(item.type)}</td><td><code>{e(item.value)}</code></td>"
        f"<td>{e(', '.join(sorted({o.relationship for o in item.observations})))}</td><td>{e(item.classification)}</td>"
        f"<td>{e(item.relationship_confidence)}</td>"
        f"<td>{e(', '.join(sorted({o.source for o in item.observations})))}</td></tr>"
        for item in report.indicators if item.type in {"sha256", "sha1", "md5"}
    ) or '<tr><td colspan="6">Nenhum indicador correlacionado.</td></tr>'
    evidence = "".join(
        f'<article class="evidence" id="{evidence_anchors[item.id]}"><div class="evidence-meta"><strong>{e(item.id)}</strong>'
        f'<span>{e(item.source)}</span><span>{e(item.evidence_type)}</span>'
        f'<span>Confiança: {e(item.confidence)}</span></div>'
        f'<p>{e(_evidence_summary(item.statement))}</p>'
        f'<details><summary>Consultar evidência original da fonte</summary><p class="original">{e(item.statement)}</p></details></article>'
        for item in report.evidence_ledger
    ) or '<p>Sem evidências registradas.</p>'
    detections = "".join(
        f"<tr><th>{e(source)}</th>" + "".join(
            f"<td>{int(counts.get(key, 0))}</td>"
            for key in ("malicious", "suspicious", "harmless", "undetected", "timeout")
        ) + "</tr>"
        for source, counts in report.detection_statistics.items()
    ) or '<tr><td colspan="6">Sem estatísticas.</td></tr>'
    recommendations = _list(report.defensive_recommendations)
    recommendation_notice = (
        '<div class="notice"><strong>Propostas de bloqueio retidas para revisão</strong>'
        '<p>Orientações de contenção sem confirmação dos indicadores foram substituídas por validação e revisão analítica. '
        'As propostas originais permanecem no JSON de auditoria, separadas das recomendações vigentes.</p></div>'
        if report.recommendation_reviews else ""
    )
    hunting = _list(report.threat_hunting_opportunities)
    limitations = _list(report.limitations)
    techniques = report.mitre_attack or (
        [item.model_dump() for item in report.agentic_analysis.mitre_assessment.techniques]
        if report.agentic_analysis else []
    )
    technique_rows = []
    for item in techniques:
        citations = ", ".join(
            f'<a href="#{evidence_anchors[reference]}">{e(reference)}</a>' if reference in evidence_anchors else
            f'{e(reference)} (referência ausente)'
            for reference in item.get("evidence_ids", [])
        ) or "Sem referências de evidência registradas."
        technique_rows.append(
            f"<li><strong>{e(item.get('technique_id', ''))} - {e(item.get('name', ''))}</strong>"
            f"<p>Confiança: {e(item.get('confidence', 'unknown'))}</p><p>Evidências: {citations}</p>"
            f"<p>{e(item.get('rationale', ''))}</p></li>"
        )
    ttp = "".join(technique_rows) or "<li>Não há técnicas ATT&CK sustentadas pelas evidências disponíveis.</li>"
    generated = report.generated_at.strftime("%Y-%m-%d %H:%M UTC")
    family = report.classification.family or "Não atribuída"
    return f"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>{e(report.title)} — {e(report.sample_sha256)}</title>
<style>
:root{{--ink:#172033;--muted:#536176;--line:#dbe2ea;--bg:#eef2f7;--accent:#176b87;--warn:#fff4d6}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{max-width:1100px;margin:28px auto;padding:0 18px}}header,.card{{background:white;border:1px solid var(--line);border-radius:12px;padding:22px;margin-bottom:16px}}
h1{{font-size:1.6rem;margin:0 0 6px}}h2{{font-size:1.15rem;margin:0 0 14px;color:var(--accent)}}p{{margin:.4em 0}}.muted{{color:var(--muted)}}.hash{{overflow-wrap:anywhere;font-family:ui-monospace,monospace}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-top:16px}}.stat{{border:1px solid var(--line);border-radius:8px;padding:12px}}
.label{{display:block;color:var(--muted);font-size:.78rem;text-transform:uppercase;letter-spacing:.04em}}.notice{{background:var(--warn);border-left:4px solid #d59a00;padding:12px 14px;border-radius:5px}}
table{{border-collapse:collapse;width:100%;font-size:.9rem;table-layout:fixed}}th,td{{border-bottom:1px solid var(--line);padding:12px;text-align:left;vertical-align:top;overflow-wrap:break-word;word-break:normal}}th{{background:#f5f8fb}}td code{{overflow-wrap:anywhere}}.evidence{{padding:20px 0;border-bottom:1px solid var(--line);break-inside:avoid}}.evidence:last-child{{border:0}}.evidence-meta{{display:flex;gap:10px;flex-wrap:wrap;align-items:center;font-size:.8rem;color:var(--muted)}}.evidence-meta strong{{background:#e4f3f7;color:#176b87;padding:4px 9px;border-radius:5px}}.evidence p{{margin:12px 0;line-height:1.75}}details{{font-size:.85rem;color:var(--muted)}}summary{{cursor:pointer;color:var(--accent)}}.original{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f8fb;padding:14px;border-radius:6px}}.card{{overflow:hidden}}@media print{{.evidence{{break-inside:avoid}}.card{{break-inside:auto!important}}}}
ul{{padding-left:22px}}li{{margin:.45em 0}}.prose{{white-space:pre-wrap;overflow-wrap:anywhere}}.toolbar{{display:flex;justify-content:flex-end;margin-bottom:12px}}button{{background:var(--accent);color:white;border:0;border-radius:7px;padding:10px 14px;cursor:pointer}}
@media(max-width:650px){{main{{margin:10px auto;padding:0 10px}}header,.card{{padding:15px;overflow-x:auto}}}}
@media print{{body{{background:white}}main{{max-width:none;margin:0;padding:0}}.toolbar{{display:none}}header,.card{{break-inside:avoid;border-color:#bbb;margin-bottom:10px;padding:14px}}}}
</style></head><body><main>
<div class="toolbar"><button type="button" onclick="window.print()">Imprimir / salvar PDF</button></div>
<header><h1>{e(report.title)}</h1><p class="muted">Relatório de triagem passiva · gerado em {e(generated)}</p>
<p class="hash"><strong>SHA-256:</strong> {e(report.sample_sha256)}</p>
<div class="grid"><div class="stat"><span class="label">Classificação</span>{e(report.classification.status)}</div>
<div class="stat"><span class="label">Família sugerida</span>{e(family)}</div>
<div class="stat"><span class="label">Confiança</span>{e(report.confidence)}</div>
<div class="stat"><span class="label">Fontes consultadas</span>{e(', '.join(report.sources_consulted) or 'Nenhuma')}</div></div></header>
<section class="card"><h2>Resumo executivo</h2><p>{e(report.executive_summary)}</p>
<p><strong>Conclusão:</strong> {e(report.conclusion)}</p>
<p class="notice">Detecções de antivírus são avaliações de terceiros, não comprovação isolada de comportamento. Endereços relacionados não são C2 confirmado. Atribuição de família exige evidências convergentes.</p></section>
<section class="card"><h2>Análise técnica completa</h2><div class="prose">{e(technical_analysis) or 'Nenhuma narrativa técnica disponível.'}</div></section>
<section class="card"><h2>Achados</h2><ul>{findings}</ul></section>
<section class="card"><h2>Estatísticas de detecção</h2><table><thead><tr><th>Fonte</th><th>Maliciosos</th><th>Suspeitos</th><th>Inofensivos</th><th>Não detectados</th><th>Timeout</th></tr></thead><tbody>{detections}</tbody></table>
<p><strong>Rótulos de detecção:</strong> {e(json.dumps(report.third_party_detection_labels, ensure_ascii=False))}</p></section>
<section class="card"><h2>Identificadores da amostra</h2><p class="muted">Relações de rede não foram promovidas a IOCs de bloqueio. Consulte o JSON para investigar pivôs com processo e horário.</p><table><thead><tr><th>Tipo</th><th>Valor</th><th>Relação</th><th>Classificação</th><th>Confiança</th><th>Fontes</th></tr></thead><tbody>{indicators}</tbody></table></section>
<section class="card"><h2>Registro de evidências</h2><p class="muted">Resumo em português. O texto original permanece disponível para auditoria.</p>{evidence}</section>
<section class="card"><h2>Avaliação MITRE ATT&amp;CK</h2><p class="muted">Mapeamentos de terceiros exigem revisão das evidências antes da confirmação analítica.</p><ul>{ttp}</ul><p>{e(report.infrastructure_assessment)}</p></section>
<section class="card"><h2>Recomendações defensivas</h2>{recommendation_notice}<ul>{recommendations}</ul><h2>Oportunidades de hunting</h2><ul>{hunting}</ul></section>
<section class="card"><h2>Limitações</h2><ul>{limitations}</ul><p><strong>Escopo:</strong> {e(report.scope)}</p>
<p><strong>Metodologia:</strong> {e(' '.join(report.methodology))}</p>
<p><strong>Falhas de fonte:</strong> {e(json.dumps(report.source_failures, ensure_ascii=False))}</p></section>
<footer class="muted">Documento gerado automaticamente a partir dos dados persistidos. Revisão analítica humana recomendada.</footer>
</main></body></html>"""


def render_executive_html(report: ThreatIntelligenceReport, scan_id: int) -> str:
    """Present the saved scan to decision makers without another model call."""
    report = ThreatIntelligenceReport.model_validate(report.model_dump())
    e = _escape
    family = e(report.classification.family) if report.classification.family else "Não atribuída"
    findings = "".join(
        f"<li>{e(_finding_summary(item.statement))}</li>"
        for item in report.key_findings[:4]
    ) or "<li>Nenhum achado registrado.</li>"
    limitations = _list(report.limitations[:4])
    recommendations = _list(report.defensive_recommendations[:3])
    return f"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>Resumo executivo — análise {scan_id}</title>
<style>
:root{{--ink:#172033;--muted:#536176;--line:#dbe2ea;--bg:#eef2f7;--accent:#176b87}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{max-width:850px;margin:26px auto;padding:0 18px}}header,section{{background:white;border:1px solid var(--line);border-radius:10px;padding:20px;margin-bottom:14px}}
h1{{font-size:1.65rem;margin:0 0 5px}}h2{{color:var(--accent);font-size:1.12rem;margin:0 0 12px}}p{{margin:.5em 0}}.muted{{color:var(--muted)}}
code{{overflow-wrap:anywhere}}ul{{padding-left:22px}}li{{margin:7px 0}}.toolbar{{display:flex;gap:16px;justify-content:flex-end;margin-bottom:12px}}
a{{color:var(--accent)}}button{{background:var(--accent);color:white;border:0;border-radius:7px;padding:9px 13px;cursor:pointer}}
@media print{{body{{background:white}}main{{margin:0;max-width:none}}.toolbar{{display:none}}header,section{{break-inside:avoid}}}}
</style></head><body><main>
<div class="toolbar"><a href="/api/v1/scans/{scan_id}/technical/html">Ver relatório técnico</a><button type="button" onclick="window.print()">Imprimir / salvar PDF</button></div>
<header><h1>Resumo executivo</h1><p class="muted">Análise #{scan_id} · relatório gerado em {e(report.generated_at.strftime('%d/%m/%Y %H:%M UTC'))}</p>
<p><strong>SHA-256:</strong> <code>{e(report.sample_sha256)}</code></p></header>
<section><h2>Avaliação</h2><p>{e(report.executive_summary)}</p><p><strong>Conclusão:</strong> {e(report.conclusion)}</p></section>
<section><h2>Quem é a ameaça e o que quer?</h2><p><strong>Operador:</strong> não atribuído por esta triagem.</p>
<p><strong>Família sugerida:</strong> {family} (confiança: {e(report.classification.confidence)}). {e(report.classification.rationale)}</p>
<p><strong>Objetivo específico:</strong> não demonstrado pelos metadados desta amostra. Setor, local, vítimas e campanha não foram identificados por esta triagem.</p></section>
<section><h2>O que foi encontrado</h2><ul>{findings}</ul><p class="muted">Fontes consultadas: {e(', '.join(report.sources_consulted) or 'nenhuma')}. Falhas: {e(json.dumps(report.source_failures, ensure_ascii=False))}.</p></section>
<section><h2>Decisão e limites</h2><ul>{recommendations}</ul><h2>Limitações</h2><ul>{limitations}</ul></section>
<p class="muted">Resumo automático do scan salvo. Requer revisão humana; rótulos de terceiros não comprovam autoria, comportamento ou C2.</p>
</main></body></html>"""


def _escape(value: object) -> str:
    return html.escape(label(value), quote=True)


def _list(values: list[str]) -> str:
    return "".join(f"<li>{_escape(value)}</li>" for value in values) or "<li>Nenhum item registrado.</li>"


def _evidence_summary(statement: str) -> str:
    technique = re.search(r"Sandbox (.*?) reports ATT&CK (T\d{4}(?:\.\d{3})?) (.*?); tactic ([^;]+)", statement)
    if technique:
        sandbox, code, name, tactic = technique.groups()
        return f"A sandbox {sandbox} reportou a técnica {code} ({name}), associada à tática {tactic}. Trata-se de mapeamento de terceiros; requer revisão analítica. As assinaturas originais estão disponíveis abaixo."
    if 'Source returned metadata for SHA-256' in statement or statement.startswith('Fonte retornou metadados'):
        return 'A fonte retornou metadados para o SHA-256 investigado.'
    if 'third-party detection label' in statement or 'rótulos de detecção de terceiros' in statement:
        return 'A fonte reportou rótulos de detecção de terceiros. Esses rótulos não comprovam comportamento ou família isoladamente.'
    if 'antivirus detection statistics' in statement or 'estatísticas de antivírus' in statement:
        return 'A fonte reportou estatísticas de antivírus, usadas como sinais de reputação e não como comprovação comportamental.'
    if 'was reported as contacted' in statement:
        value = statement.split(' was reported')[0]
        return f'{value}: contato reportado pela fonte. Maliciosidade e função de comando e controle não confirmadas.'
    if 'third-party' in statement.lower() or 'sandbox behavior' in statement or 'reports ATT&CK' in statement:
        return 'Registro de sandbox ou fornecedor externo; consulte a evidência original e verifique a relação com esta amostra.'
    return statement


def _finding_summary(statement: str) -> str:
    if statement.startswith('Metadata for the sample'):
        return 'As fontes consultadas retornaram metadados da amostra.'
    if statement.startswith('Security vendors reported'):
        return 'Fornecedores reportaram detecções que apoiam a priorização. Elas não comprovam isoladamente comportamento ou família de malware.'
    if 'network indicator(s)' in statement:
        return 'Foram reportados indicadores de rede relacionados à amostra. Sua maliciosidade e função permanecem não confirmadas.'
    return statement
