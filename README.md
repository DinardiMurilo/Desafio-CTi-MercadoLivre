# MELI Threat Intelligence

Idioma: narrativas novas da GenAI e textos de apresentação usam português do Brasil. Campos e códigos do contrato JSON, nomes oficiais ATT&CK e evidências originais das fontes são preservados para rastreabilidade. Análises já armazenadas não são traduzidas retroativamente: repita a investigação com force=true. Recompile o frontend após alterações de apresentação.

Ransomware.live: com a chave configurada, consulta catálogo de grupos e faz enriquecimento limitado a três correspondências exatas de grupo/alias com tokens de detecções. Perfis e coincidências exatas de IOCs ficam em `ransomware_context` no JSON e na seção correspondente do HTML. Falhas e ausência de correspondência são explícitas. TTPs de grupos são contexto, não técnicas confirmadas da amostra. A compatibilidade real dos endpoints e permissões deve ser verificada com sua conta. Reinicie e use force=true para atualizar o cache.

Enriquecimento inclui classificação popular, YARA e veredictos sandbox do VirusTotal quando disponíveis, além de vendor_intel e intelligence do MalwareBazaar. Ransomware.live é consultado opcionalmente pelo hash exato quando RANSOMWARE_LIVE_API_KEY existe; resultados são contexto de reivindicações de vítimas, nunca prova de família. Não são consultados automaticamente domínios de infraestrutura compartilhada. Avisos registram cobertura dos endpoints comportamentais. Reinicie o backend e use force=true após atualizar.

## Coleta comportamental e TTPs

VirusTotal consulta também `behaviour_summary` e `behaviour_mitre_trees`. Técnicas explícitas são preservadas com IDs de evidência e sandbox, mesmo se omitidas pela IA. São avaliações de terceiros, não confirmação manual. HTTP 403/404/429 e relatórios vazios aparecem em source_warnings e limitações sem descartar os metadados da amostra. Duas requisições adicionais por investigação consomem cota. Use force=true após atualizar para evitar cache antigo.

## Provedor GenAI

OpenAI e Google Gemini estão disponíveis na API e CLI. Instale as dependências com `python -m pip install -e ".[dev]"`.

Para Gemini, configure no `.env`:

```dotenv
GENAI_PROVIDER=google
GOOGLE_API_KEY=sua-chave-local
GENAI_MODEL=identificador-do-modelo-habilitado-na-sua-conta
```

Para voltar à OpenAI, use `GENAI_PROVIDER=openai`, `OPENAI_API_KEY` e o identificador de modelo correspondente. As duas chaves podem coexistir: somente a do provedor selecionado será usada. Reinicie o backend e marque repetir análise para evitar reutilizar cache anterior. Não há fallback automático entre provedores.

## Frontend React / TypeScript / Vite

O painel oferece análise por SHA-256, resultados com evidências, histórico, pesquisa de indicadores e exportações. Não contém resultados simulados. As chaves permanecem no backend.

Na pasta do projeto, instale as dependências Python e gere o frontend:

```powershell
python -m pip install -e ".[dev]"
cd frontend
npm install
npm run build
cd ..
python -m uvicorn meli_cti.main:app --app-dir src --host 127.0.0.1 --port 8000 --env-file .env
```

Abra `http://127.0.0.1:8000`. O build fica em `src/meli_cti/web` e é servido pelo FastAPI. Para desenvolvimento, mantenha o backend em 8000 e execute `npm run dev` na pasta frontend; abra o endereço informado pelo Vite. O proxy encaminha API e health ao backend, sem CORS.

Docker agora usa build multiestágio Node/Python e inclui o painel na imagem final. Instale `python-dotenv` se usar a opção Uvicorn `--env-file` sem os extras standard disponíveis.

Consulte [OPERACAO.md](OPERACAO.md) para buscas, duplicados, exportações JSON/CSV, cache, repetição e critérios de aceite.

## Tecnologias e estrutura

Python 3.12+, FastAPI/Pydantic, HTTPX, LangGraph/LangChain OpenAI, SQLite e Docker Compose.
`src/meli_cti/clients` integra fontes; `normalization.py` preserva proveniência; `agent.py` orquestra análise; `application.py` coordena; `database.py` persiste; `api.py` transporta HTTP; `html_report.py` e `exports.py` apresentam resultados; `tests/` contém fixtures e mocks.

## Exemplo de chamada

```powershell
$body = @{sha256='7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e'; force=$false} | ConvertTo-Json
Invoke-RestMethod http://127.0.0.1:8000/api/v1/analyze -Method Post -ContentType application/json -Body $body
```

Formato ilustrativo da resposta (valores dependem da coleta real):

```json
{"scan_id": 1, "cached": false, "status": "partial", "report": {"sample_sha256": "<sha256>", "classification": {"status": "inconclusive", "family": null, "confidence": "low", "rationale": "<evidências>"}}}
```

O exemplo abrevia o objeto report; não representa resultado real do hash.

## Entrega da fase 6

Docker configurado com usuário sem privilégios, porta publicada apenas em localhost e volume SQLite persistente.

```powershell
Copy-Item .env.example .env
# Preencha as chaves no arquivo .env antes de iniciar.
docker compose up --build
```

Abra `http://127.0.0.1:8000/docs`. Os comandos locais de instalação e execução continuam abaixo.
O arquivo `.env` é excluído do contexto de build. Não remova o volume `cti-data` se quiser preservar o histórico.

Validação registrada: 15 testes aprovados e 1 teste HTTP ignorado pela ausência de FastAPI.
Docker não está disponível neste ambiente; build, execução do contêiner e consulta real ainda precisam de validação.
O frontend React/TypeScript/Vite previsto na fase 5 ainda está pendente; o HTML do relatório está implementado.
O prompt original define somente seis fases. `DEMONSTRACAO.md` contém o roteiro complementar para entrevista.

Plataforma de triagem passiva de malware desenvolvida até a **Fase 5** do desafio técnico.
Recebe um SHA-256, consulta fontes de inteligência, normaliza evidências, executa o fluxo
LangGraph, persiste o relatório em SQLite e expõe os resultados por FastAPI.

Nenhuma amostra é baixada ou executada.

## Arquitetura

```text
FastAPI routes
  -> AnalysisApplication
       -> VirusTotal / MalwareBazaar
       -> Normalização + evidence ledger
       -> LangGraph + validações pós-IA
       -> SQLite repository
```

As rotas contêm somente transporte HTTP. Coleta, análise e persistência permanecem nas
camadas de aplicação e domínio.

## Banco de dados

O arquivo padrão é `data/meli_cti.db`. O schema é idempotente e utiliza:

- `scans`: consulta, status, família, confiança, modelo e relatório JSON integral;
- `indicators`: indicadores normalizados com fonte, relação, evidência e observação;
- `analysis`: resumo, análise técnica, TTPs, recomendações e conclusão.

SQLite é configurado com WAL, foreign keys, busy timeout, transações e índices para hash e
indicadores. Uma gravação salva as três tabelas atomicamente.

## Endpoints

| Método | Endpoint | Finalidade |
|---|---|---|
| `GET` | `/health` | Estado da API e do banco |
| `POST` | `/api/v1/analyze` | Executa ou reutiliza investigação |
| `GET` | `/api/v1/analyze/{sha256}` | Recupera a análise mais recente |
| `GET` | `/api/v1/history` | Lista o histórico paginado |
| `GET` | `/api/v1/indicators` | Pesquisa indicadores persistidos |
| `GET` | `/api/v1/report/{sha256}` | Retorna o relatório JSON |
| `GET` | `/api/v1/report/{sha256}/html` | Relatório HTML responsivo e pronto para impressão/PDF |
| `GET` | `/docs` | Swagger/OpenAPI |

O HTML é montado a partir do relatório persistido, escapa os valores exibidos e não carrega recursos de terceiros. Use “Imprimir / salvar PDF” no navegador para exportar uma cópia.

### Exemplo

```json
{
  "sha256": "7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e",
  "force": false
}
```

Com `force=false`, uma análise concluída anteriormente é retornada sem consumir novamente
as APIs ou o modelo. Use `force=true` somente quando uma nova coleta for necessária.

## Instalação

Requer Python 3.12 ou superior.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

## Configuração

```powershell
$env:VT_API_KEY = "..."
$env:MALWAREBAZAAR_AUTH_KEY = "..."
$env:OPENAI_API_KEY = "..."
$env:GENAI_PROVIDER = "openai"
$env:GENAI_MODEL = "nome-do-modelo-habilitado-na-conta"
$env:DATABASE_PATH = "data/meli_cti.db"
```

A Ransomware.live continua disponível como fonte contextual, mas não é consultada
automaticamente por hash nem usada para confirmar família ou C2.

## Executar

```powershell
meli-cti-api
```

Alternativa:

```powershell
python -m uvicorn meli_cti.main:app --host 127.0.0.1 --port 8000
```

A API não deve ser exposta em `0.0.0.0` sem autenticação, TLS e controles adicionais.

## Testes

```powershell
python -m pytest -q
```

Os testes validam schema idempotente, persistência, cache, histórico, filtros e os formatos JSON/HTML. Os testes HTTP são executados quando FastAPI está instalado.

## Limitações atuais

- PDF é exportado pelo recurso de impressão do navegador; geração PDF no servidor não está incluída.
- Docker e revisão final pertencem à Fase 6.
- A triagem assistida não substitui análise dinâmica nem validação humana.
- Indicadores relacionados continuam `unknown` até existir evidência adicional.
