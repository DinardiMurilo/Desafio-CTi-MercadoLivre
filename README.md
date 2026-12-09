# Triagem de malware — desafio de Threat Intelligence

Este projeto parte do SHA-256 `7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e`. A API FastAPI consulta VirusTotal e MalwareBazaar, com enriquecimento opcional por análises existentes no tria.ge, preserva a origem das observações, executa uma triagem assistida por GenAI com LangGraph/LangChain e grava JSON, análise e indicadores em SQLite. Nenhuma amostra é baixada ou executada.

## Entregas para leitura imediata

- [Resumo executivo](reports/resumo-executivo.html): avaliação e decisão baseadas nos registros preservados do scan.
- [Relatório técnico](reports/relatorio-tecnico.html): método, evidências, técnicas candidatas, indicadores e limites.
- [Evidências originais selecionadas](reports/evidencias-selecionadas.json): sete registros do scan local citados pelo relatório, preservados para auditoria.

Abra os HTMLs diretamente no navegador. Eles usam somente as sete evidências do scan local incluídas no JSON acima; nenhuma captura, pesquisa manual ou consulta externa é usada para ampliar a conclusão. O VirusTotal registrou rótulos como Trojan, Dropper e Stealer, mas isso não prova essas funções. Phexia é apenas uma candidata de baixa confiança, pois seu nome aparece em rótulos de uma fonte. Operador, objetivo, alvo, C2 e impacto não foram atribuídos.

No painel, cada linha de **Histórico** oferece botões para abrir o resumo executivo e o relatório técnico do respectivo scan. Essas versões vêm do banco e podem conter mais campos que o recorte de sete evidências usado nos dois HTMLs deste repositório. Todas devem ser interpretadas conforme os dados efetivamente coletados pelo projeto.

## Executar a aplicação

Requer Docker Desktop com containers Linux. Na pasta do projeto:

```powershell
Copy-Item .env.example .env
# Preencha as chaves e o identificador do modelo no .env.
docker compose up --build --detach --wait
```

Abra `http://127.0.0.1:8000` para o painel ou `http://127.0.0.1:8000/docs` para a API. A porta é configurável por `CTI_PORT` no `.env`. O histórico fica no volume `cti-data`, separado do SQLite local de desenvolvimento. Sem as chaves de fontes e GenAI, o painel abre, mas uma nova análise não é possível. Confirme o nome de modelo disponível para a sua chave na documentação do provedor; um nome de apresentação não é identificador de API. Não há fallback automático entre provedores.

Alternativa local: Python 3.12+ e Node.js 22.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
Push-Location frontend
npm ci
npm run build
Pop-Location
.\start-backend.ps1
```

Variáveis: `VT_API_KEY`, `MALWAREBAZAAR_AUTH_KEY`, `TRIAGE_API_KEY` (opcional), `GENAI_PROVIDER=google` com `GOOGLE_API_KEY` ou `GENAI_PROVIDER=openai` com `OPENAI_API_KEY`, e `GENAI_MODEL`. Os valores de exemplo estão em `.env.example`. Não compartilhe `.env`.

### Enriquecimento opcional com tria.ge

Preencha `TRIAGE_API_KEY=` no `.env` local com a chave obtida em sua conta tria.ge.
Para aplicar no container: `docker compose up --build -d --force-recreate api`.
O cliente consulta análises já existentes pelo SHA-256 e lê apenas o `overview.json`
de um resultado cujo hash corresponde exatamente ao solicitado. Não envia, baixa
nem executa amostras. A chave não é exposta na resposta ou nos logs. Sem ela,
VirusTotal e MalwareBazaar continuam funcionando sem consultar tria.ge.

Famílias, assinaturas, TTPs e possíveis endpoints C2 vindos do sandbox são
avaliações de terceiros. IOCs de rede entram como relações, sem marcação automática
de maliciosidade ou confirmação de C2. Use **Atualizar fontes e repetir análise**
no painel para consultar a nova fonte quando já existir um scan no histórico.
Se a conta não tiver acesso à busca ou ao relatório, a falha ficará registrada
para essa fonte e as demais ainda poderão produzir um relatório parcial.

## Como funciona

`clients/` coleta metadados e resumos de comportamento; `normalization.py` preserva evidências e relações sem promover automaticamente IPs a C2; `agent.py` faz **uma chamada estruturada** ao modelo e valida o resultado em um grafo LangGraph; `reporting.py` monta o relatório; `database.py` persiste os resultados. Mapeamentos ATT&CK no relatório gerado exigem comportamento macOS específico, além do rótulo de uma sandbox. O painel mostra evidência original sob demanda, com apresentação em português.

| Método | Rota | Resultado |
|---|---|---|
| `POST` | `/api/v1/analyze` | Consulta ou cache; `force=true` consome APIs novamente |
| `GET` | `/api/v1/report/{sha256}` | Relatório JSON |
| `GET` | `/api/v1/report/{sha256}/html` | Relatório de triagem HTML imprimível |
| `GET` | `/api/v1/scans/{id}/executive/html` | Resumo executivo HTML do scan salvo |
| `GET` | `/api/v1/scans/{id}/technical/html` | Relatório técnico HTML do scan salvo |
| `GET` | `/api/v1/history` | Histórico |
| `GET` | `/api/v1/indicators` | Busca de relações por IP, domínio, hash etc. |
| `GET` | `/api/v1/report/{sha256}/indicators?format=csv` | Indicadores brutos para investigação; não é lista de bloqueio |
| `GET` | `/health` | Disponibilidade da API e SQLite |

O relatório estático do caso foi revisado por analista. A triagem gerada pela API é uma ferramenta de apoio: interpretações do modelo e telemetria de terceiros requerem revisão antes de agir. O JSON preserva campos de máquina e evidências originais; a narrativa e os rótulos de apresentação são em português.

## Verificar sem gastar cota externa

```powershell
.\test.ps1
Push-Location frontend
npm run build
Pop-Location
docker compose config --quiet
```

Os testes usam respostas e modelos simulados. Seu sucesso não prova disponibilidade das APIs externas. A validação final de Docker requer o daemon em funcionamento, uma consulta autorizada com chaves próprias e conferência do relatório; o ambiente desta revisão não permitiu iniciar o daemon.

Para apresentar em poucos minutos, siga [DEMONSTRACAO.md](DEMONSTRACAO.md).

Comandos de inicialização, diagnóstico e limpeza do histórico: [COMANDOS.md](COMANDOS.md).
