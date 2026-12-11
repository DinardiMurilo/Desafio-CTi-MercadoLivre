# Comandos do projeto

Execute os comandos abaixo no PowerShell, **na raiz deste repositório**. O projeto roda localmente; os relatórios revisados em `reports/` podem ser abertos sem servidor.

## Preparar o ambiente

Docker Desktop com contêineres Linux é o caminho mais curto. Configure apenas uma vez:

```powershell
if (-not (Test-Path -LiteralPath .env)) { Copy-Item .env.example .env }
notepad .env
```

Defina `VT_API_KEY`, `MALWAREBAZAAR_AUTH_KEY`, `GENAI_PROVIDER`, a chave do provedor escolhido (`GOOGLE_API_KEY` ou `OPENAI_API_KEY`) e `GENAI_MODEL` com um identificador aceito pela sua conta. Não publique `.env`. Os exemplos de configuração estão em `.env.example`.

Para habilitar o tria.ge, defina `TRIAGE_API_KEY` no `.env` com a chave da sua conta [tria.ge](https://tria.ge/account/apikeys). A chave é opcional para iniciar a aplicação e necessária para autenticar consultas ao tria.ge. `TRIAGE_BASE_URL` já aponta para `https://tria.ge/api/v0/`. Após alterar o `.env` no Docker, recrie a API com `docker compose up --build -d --force-recreate api`. A chave deve ficar apenas no ambiente local.

## Rodar com Docker

```powershell
.\start-docker.ps1
```

O script compila a imagem, inicia a API e confere saúde, banco e painel. Alternativa direta: `docker compose up --build --detach --wait`. Abra o painel em `http://127.0.0.1:8000` e a documentação da API em `http://127.0.0.1:8000/docs`. Se alterar `CTI_PORT` no `.env`, use essa porta no navegador.

```powershell
docker compose ps                        # Estado dos contêineres
docker compose logs --tail 100 api      # Últimas mensagens da API
docker compose logs --follow api        # Acompanhar mensagens ao vivo; Ctrl+C sai dos logs
docker compose restart api              # Reiniciar a API
docker compose down                     # Parar; preserva o histórico
```

## Rodar sem Docker (Windows)

Requer Python 3.12+ e Node.js 22. Na primeira execução:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
Push-Location frontend
npm ci
npm run build
Pop-Location
.\start-backend.ps1
```

O último comando mantém o servidor no terminal; pressione `Ctrl+C` para parar. O painel compilado é servido pela própria API. Após mudanças no frontend, execute novamente `npm run build` dentro de `frontend`. Para diagnóstico sem consultar provedores externos:

```powershell
.\test.ps1
Invoke-RestMethod http://127.0.0.1:8000/health
```

Se Docker estiver instalado, `docker compose config --quiet` valida o arquivo Compose sem iniciar contêineres.

## Consultar e analisar

Com a API ligada, os comandos `GET` abaixo consultam apenas dados já gravados. Substitua o hash se necessário:

```powershell
$sha = '7a8fc48ce4df4448b91a1e6b66410cca6993ac072cb12860b9cfa6438b25ed8e'
Invoke-RestMethod http://127.0.0.1:8000/api/v1/history
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/report/$sha"
Start-Process "http://127.0.0.1:8000/api/v1/report/$sha/html"
Invoke-WebRequest "http://127.0.0.1:8000/api/v1/report/$sha/indicators?format=csv" -OutFile (Join-Path $env:TEMP "indicadores-$sha.csv")
```

No painel, **Histórico** tem um botão para cada versão executiva e técnica salva. Pelo terminal, use o `id` retornado pela rota de histórico para abrir um scan específico, mesmo quando o hash foi analisado mais de uma vez:

```powershell
$scanId = 1 # Substitua pelo id mostrado no histórico
Start-Process "http://127.0.0.1:8000/api/v1/scans/$scanId/executive/html"
Start-Process "http://127.0.0.1:8000/api/v1/scans/$scanId/technical/html"
```

Após limpar o banco, as rotas de histórico e relatório estarão vazias até um novo scan. Uma análise inédita usa as APIs externas e pode consumir cotas; `force = $true` refaz a coleta mesmo se houver cache:

```powershell
$body = @{ sha256 = $sha; force = $false } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/analyze -ContentType 'application/json' -Body $body
```

Para refazer a coleta de uma análise já salva, marque **Atualizar fontes e repetir análise** no painel ou repita o `POST` com `force = $true`. O cliente tria.ge procura o SHA-256, confirma a correspondência exata e lê o resumo de uma análise existente. Se a conta não tiver acesso à busca ou ao relatório, a falha do tria.ge aparece no resultado e nos logs, com relatório parcial se outras fontes responderem. Rótulos de família e assinaturas são pistas com proveniência; endpoints de rede associados ao sandbox não confirmam C2 nem justificam bloqueio por si só.

Os dois HTMLs revisados do caso continuam disponíveis mesmo com o banco vazio:

```powershell
Start-Process .\reports\resumo-executivo.html
Start-Process .\reports\relatorio-tecnico.html
```

## Apagar o histórico

**Escolha somente o método usado para executar a API.** A operação apaga scans, indicadores, relatórios gerados e cache do banco correspondente. Os HTMLs revisados em `reports/` permanecem no repositório.

**Docker:** na raiz do projeto, pare e remova o volume do Compose. O próximo `up` criará um banco vazio.

```powershell
docker compose down --volumes
docker compose up --build --detach --wait
```

`docker compose down` sem `--volumes` preserva o histórico. O volume é específico do nome de projeto do Compose; execute na mesma pasta e com o mesmo contexto usados para iniciar a aplicação.

**Execução local:** pare `start-backend.ps1` com `Ctrl+C` antes de apagar o SQLite. Para o `DATABASE_PATH` padrão (`data/meli_cti.db`):

```powershell
foreach ($name in 'meli_cti.db', 'meli_cti.db-wal', 'meli_cti.db-shm') {
    $path = Join-Path .\data $name
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
}
.\start-backend.ps1
```

Se você alterou `DATABASE_PATH` no `.env`, localize esse arquivo e suas extensões `-wal` e `-shm` antes de removê-los. Não use o procedimento local para apagar o volume Docker.
