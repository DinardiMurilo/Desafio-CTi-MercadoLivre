[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
try {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw 'Docker nao encontrado. Instale o Docker Desktop e abra um novo terminal.'
    }

    $engineType = docker info --format '{{.OSType}}'
    if ($LASTEXITCODE -ne 0) {
        throw 'Nao foi possivel acessar o motor Docker. Confira se o Docker Desktop esta em execucao com containers Linux e se o terminal tem acesso ao motor.'
    }
    if ($engineType -ne 'linux') {
        throw 'Selecione containers Linux no Docker Desktop para executar esta imagem.'
    }

    docker compose version
    if ($LASTEXITCODE -ne 0) {
        throw 'Docker Compose nao esta disponivel.'
    }

    if (-not (Test-Path -LiteralPath '.env' -PathType Leaf)) {
        Copy-Item -LiteralPath '.env.example' -Destination '.env'
        Write-Host 'Arquivo .env criado. Preencha as chaves e o modelo para executar analises.'
    }

    docker compose config --quiet
    if ($LASTEXITCODE -ne 0) {
        throw 'Configuracao Docker Compose invalida.'
    }

    docker compose up --build --detach --wait --wait-timeout 180
    if ($LASTEXITCODE -ne 0) {
        throw 'Falha ao iniciar a aplicacao. Consulte: docker compose logs --tail 100 api'
    }

    $publishedAddress = docker compose port api 8000
    if ($LASTEXITCODE -ne 0 -or $publishedAddress -notmatch '^127\.0\.0\.1:\d+$') {
        throw 'Nao foi possivel identificar a porta local da aplicacao.'
    }
    $baseUrl = "http://$publishedAddress"
    $health = Invoke-RestMethod -Uri "$baseUrl/health" -TimeoutSec 10
    if ($health.status -ne 'ok' -or $health.database -ne 'ok') {
        throw 'A API iniciou, mas a verificacao de saude falhou.'
    }
    $panel = Invoke-WebRequest -Uri "$baseUrl/" -UseBasicParsing -TimeoutSec 10
    if ($panel.StatusCode -ne 200 -or $panel.Content -notmatch '<div id="root">') {
        throw 'A API iniciou, mas o painel nao foi encontrado na imagem.'
    }
    $null = Invoke-RestMethod -Uri "$baseUrl/api/v1/history?limit=1" -TimeoutSec 10

    Write-Host "Aplicacao pronta: $baseUrl"
    Write-Host "Documentacao da API: $baseUrl/docs"
}
finally {
    Pop-Location
}
