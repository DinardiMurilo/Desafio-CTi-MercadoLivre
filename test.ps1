[CmdletBinding()]
param(
    [switch]$InstallDependencies,
    [ValidateRange(10, 3600)]
    [int]$TimeoutSeconds = 120
)

$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
try {
    $venvPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
        python -m venv .venv
        if ($LASTEXITCODE -ne 0) {
            throw 'Falha ao criar .venv. Instale Python 3.12 ou superior.'
        }
        $InstallDependencies = $true
    }

    if ($InstallDependencies) {
        & $venvPython -m pip install -e '.[dev]'
        if ($LASTEXITCODE -ne 0) {
            throw 'Falha ao instalar as dependencias. Confira o acesso ao PyPI e execute novamente com -InstallDependencies.'
        }
    }

    & $venvPython -c 'import fastapi, httpx, pytest, pytest_asyncio'
    if ($LASTEXITCODE -ne 0) {
        throw 'A .venv esta incompleta. Execute: .\test.ps1 -InstallDependencies'
    }
    & $venvPython -m pip check
    if ($LASTEXITCODE -ne 0) {
        throw 'As dependencias da .venv estao inconsistentes. Execute: .\test.ps1 -InstallDependencies'
    }

    $testRunner = @'
import subprocess
import sys

try:
    timeout = int(sys.argv[1])
    diagnostic_timeout = min(20, max(1, timeout // 2))
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-o", f"faulthandler_timeout={diagnostic_timeout}"],
        timeout=timeout,
    )
except subprocess.TimeoutExpired:
    print("A suite excedeu o limite de tempo; verifique a pilha acima. Nenhum teste pendente foi considerado aprovado.", file=sys.stderr)
    sys.exit(124)
sys.exit(result.returncode)
'@
    & $venvPython -c $testRunner $TimeoutSeconds
    if ($LASTEXITCODE -ne 0) {
        throw "A suite de testes nao foi aprovada (codigo $LASTEXITCODE)."
    }
}
finally {
    Pop-Location
}
