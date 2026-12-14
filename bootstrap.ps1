param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectId,
    [string]$DeployTarget = "standard-cloud",
    [string]$Orchestrator = "orchestrated",
    [string]$PrimaryModel = "gemini-3.8-flash-high",
    [int]$Port = 8080,
    [string]$BriefFile = "",
    [string]$Idea = "",
    [switch]$Retrofit
)

$ErrorActionPreference = "Stop"
Write-Host "=== Bootstrapping Enterprise AI Project: $ProjectId ===" -ForegroundColor Cyan

$initArgs = @(
    "init_project.py",
    "--project-id", $ProjectId,
    "--target-dir", ".",
    "--deploy-target", $DeployTarget,
    "--orchestrator", $Orchestrator,
    "--primary-model", $PrimaryModel,
    "--port", $Port,
    "--force",
    "--scaffold-dirs",
    "--domain-brief",
    "--git-init"
)
if ($Retrofit) { $initArgs += "--retrofit" }
if (-not [string]::IsNullOrWhiteSpace($BriefFile)) { $initArgs += @("--brief-file", $BriefFile) }
if (-not [string]::IsNullOrWhiteSpace($Idea)) {
    $env:INIT_PROJECT_IDEA = ($Idea -replace "[\r\n]+", " ").Trim()
} else {
    Remove-Item Env:INIT_PROJECT_IDEA -ErrorAction SilentlyContinue
}

python @initArgs
if ($LASTEXITCODE -ne 0) { throw "init_project.py failed with exit code $LASTEXITCODE" }

if ((Test-Path ".env.example") -and (-not (Test-Path ".env"))) {
    Write-Host "[+] Creating local .env from .env.example (ignored by git; place real API keys here)..." -ForegroundColor Green
    Copy-Item -Path ".env.example" -Destination ".env"
}

if (-not (Test-Path ".venv")) {
    Write-Host "[+] Creating Python virtual environment (.venv)..." -ForegroundColor Green
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw "python -m venv .venv failed with exit code $LASTEXITCODE" }
}

$venvPython = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    throw "Virtual environment Python not found at $venvPython"
}
Write-Host "[+] Upgrading pip and installing baseline quality/dev tools..." -ForegroundColor Green
& $venvPython -m pip install --upgrade pip --quiet
if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed with exit code $LASTEXITCODE" }
if (Test-Path "pyproject.toml") {
    & $venvPython -m pip install -e ".[dev]" --quiet
    if ($LASTEXITCODE -ne 0) { throw "pip install -e .[dev] failed with exit code $LASTEXITCODE" }
} else {
    & $venvPython -m pip install ruff mypy pytest pytest-asyncio pytest-cov pytest-timeout pre-commit --quiet
    if ($LASTEXITCODE -ne 0) { throw "pip install baseline dev tools failed with exit code $LASTEXITCODE" }
}

$preCommitExe = ".\.venv\Scripts\pre-commit.exe"
if ((Test-Path ".git") -and (Test-Path ".pre-commit-config.yaml") -and (Test-Path $preCommitExe)) {
    Write-Host "[+] Installing local pre-commit hooks (.pre-commit-config.yaml)..." -ForegroundColor Green
    try {
        & $preCommitExe install
        if ($LASTEXITCODE -ne 0) {
            throw "pre-commit.exe exited with code $LASTEXITCODE"
        }
    } catch {
        Write-Warning "pre-commit.exe install blocked or failed ($($_.Exception.Message)). Writing fallback .git/hooks/pre-commit script..."
        New-Item -ItemType Directory -Path ".git/hooks" -Force | Out-Null
        $hookPath = Join-Path (Get-Location) ".git/hooks/pre-commit"
        $hookContent = @(
            "#!/usr/bin/env sh"
            "set -e"
            "PY_BIN=`"`""
            "if [ -x `".venv/Scripts/python.exe`" ]; then"
            "  PY_BIN=`".venv/Scripts/python.exe`""
            "elif [ -x `".venv/bin/python`" ]; then"
            "  PY_BIN=`".venv/bin/python`""
            "else"
            "  echo `"[pre-commit] WARNING: .venv python not found; skipping checks.`" >&2"
            "  exit 0"
            "fi"
            "HAS_PY=`$(find src tests -name '*.py' 2>/dev/null | head -n 1 || true)"
            "if [ -z `"`$HAS_PY`" ]; then"
            "  exit 0"
            "fi"
            "if `"`$PY_BIN`" -m ruff --version >/dev/null 2>&1; then"
            "  RUFF_TARGETS=`"`""
            "  [ -d `"src`" ] && RUFF_TARGETS=`"src/`""
            "  [ -d `"tests`" ] && RUFF_TARGETS=`"`$RUFF_TARGETS tests/`""
            "  if [ -n `"`$RUFF_TARGETS`" ]; then"
            "    `"`$PY_BIN`" -m ruff check `$RUFF_TARGETS"
            "  fi"
            "else"
            "  echo `"[pre-commit] WARNING: ruff not installed in .venv; skipping ruff check.`" >&2"
            "fi"
            "if [ -n `"`$(find src -name '*.py' 2>/dev/null | head -n 1 || true)`" ]; then"
            "  if `"`$PY_BIN`" -m mypy --version >/dev/null 2>&1; then"
            "    `"`$PY_BIN`" -m mypy src/"
            "  else"
            "    echo `"[pre-commit] WARNING: mypy not installed in .venv; skipping mypy check.`" >&2"
            "  fi"
            "fi"
        ) -join "`n"
        [System.IO.File]::WriteAllText($hookPath, "$hookContent`n", (New-Object System.Text.UTF8Encoding($false)))
    }
}

if (-not $Retrofit) {
    $cleanupFiles = @(
        "init_project.py",
        "QUICKSTART_INSTRUCTIONS.md",
        "INTERVIEW.md",
        "README_TEMPLATE.md",
        "CHEATSHEET_TEMPLATE.md",
        "bootstrap.sh"
    )
    foreach ($file in $cleanupFiles) {
        if (Test-Path $file) {
            Remove-Item -Path $file -Force
        }
    }
    if ($PSCommandPath -and (Test-Path $PSCommandPath)) {
        Remove-Item -Path $PSCommandPath -Force
    }
    if ((Test-Path ".git") -and (Get-Command git -ErrorAction SilentlyContinue)) {
        git add -A
        if ($LASTEXITCODE -ne 0) { throw "git add -A failed with exit code $LASTEXITCODE" }
    }
    Write-Host "[+] Cleaned up template bootstrap files. Workspace is ready for Phase -1!" -ForegroundColor Green
}

Write-Host "[+] Bootstrap complete! Opening VS Code..." -ForegroundColor Cyan
if (Get-Command code -ErrorAction SilentlyContinue) {
    code .
}
