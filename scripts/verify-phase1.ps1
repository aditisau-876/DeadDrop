<#
.SYNOPSIS
  Runs every Phase 1 check for DeadDrop in an ISOLATED copy of the project and reports each stage.

.DESCRIPTION
  Safety properties (all enforced by this script):
    * Works on a COPY of the repository in  <repo>\.verify\workspace  (created fresh each run).
      Your working tree, your .env files, your node_modules and your virtualenvs are never modified.
      .env files are NOT copied, so the tests cannot read your real configuration.
    * Uses its own PostgreSQL container (Docker Compose project "deaddrop-verify", port 55432,
      database "deaddrop_verify", no volumes). It never connects to any other database.
      Cleanup runs "docker compose -p deaddrop-verify down -v" - only that project.
    * Installs Python packages into a venv inside the workspace and runs "npm ci" inside the workspace copy.
    * The only things deleted are  <repo>\.verify\workspace  (guarded by a path check) and the throw-away
      compose project above.
    * Every stage is run even if an earlier one fails (stages that need a failed prerequisite are SKIPPED
      and count as failures). Exit code: 0 only if EVERY stage passed; 1 otherwise.

.PARAMETER SkipE2E          Do not run the full-stack end-to-end test.
.PARAMETER KeepWorkspace    Keep .verify\workspace after the run (logs are always kept in .verify\logs).
.PARAMETER PostgresPort     Host port for the throw-away database (default 55432).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\verify-phase1.ps1
#>
[CmdletBinding()]
param(
  [switch]$SkipE2E,
  [switch]$KeepWorkspace,
  [int]$PostgresPort = 55432
)

# Native commands report failure through $LASTEXITCODE, not exceptions.
$ErrorActionPreference = "Continue"
$RepoRoot  = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VerifyDir = Join-Path $RepoRoot ".verify"
$Workspace = Join-Path $VerifyDir "workspace"
$LogDir    = Join-Path $VerifyDir "logs"
$Project   = "deaddrop-verify"
$Results   = New-Object System.Collections.Generic.List[object]
$State     = @{ DbUp = $false; Venv = $false; Workspace = $false }

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

function Add-Result($Name, $Status, $Detail) {
  $Results.Add([pscustomobject]@{ Stage = $Name; Status = $Status; Detail = $Detail }) | Out-Null
  $colour = switch ($Status) { "PASS" { "Green" } "FAIL" { "Red" } default { "Yellow" } }
  Write-Host ("[{0}] {1} {2}" -f $Status, $Name, $Detail) -ForegroundColor $colour
}

function Invoke-Stage {
  param([string]$Name, [scriptblock]$Body, [bool]$Prerequisite = $true, [string]$SkipReason = "prerequisite stage failed")
  Write-Host ""
  Write-Host "=== $Name ===" -ForegroundColor Cyan
  if (-not $Prerequisite) { Add-Result $Name "SKIPPED" $SkipReason; return $false }
  $log = Join-Path $LogDir (($Name -replace "[^A-Za-z0-9]+", "_") + ".log")
  $global:LASTEXITCODE = 0
  try {
    & $Body 2>&1 | Tee-Object -FilePath $log | Out-Host
    $code = $LASTEXITCODE
  } catch {
    $_ | Out-String | Tee-Object -FilePath $log -Append | Out-Host
    $code = 1
  }
  if ($code -eq 0) { Add-Result $Name "PASS" "(log: $log)"; return $true }
  Add-Result $Name "FAIL" "exit code $code (log: $log)"
  return $false
}

function Find-Python {
  foreach ($candidate in @(@("py", "-3.12"), @("py", "-3.11"), @("python"), @("python3"))) {
    $exe = Get-Command $candidate[0] -ErrorAction SilentlyContinue
    if ($exe) {
      $probe = @($candidate | Select-Object -Skip 1) + @("-c", "import sys; print(sys.version_info[:2] >= (3, 11))")
      $ok = & $candidate[0] @probe 2>$null
      if ("$ok".Trim() -eq "True") { return ,$candidate }   # the comma keeps it an array
    }
  }
  return $null
}

# ------------------------------------------------------------------------------------------------
# 0. Preflight: tools
# ------------------------------------------------------------------------------------------------
$python = Find-Python
$tools = [ordered]@{
  "Python 3.11+"      = [bool]$python
  "node"              = [bool](Get-Command node -ErrorAction SilentlyContinue)
  "npm"               = [bool](Get-Command npm -ErrorAction SilentlyContinue)
  "docker"            = [bool](Get-Command docker -ErrorAction SilentlyContinue)
  "forge (Foundry)"   = [bool](Get-Command forge -ErrorAction SilentlyContinue)
  "anvil (Foundry)"   = [bool](Get-Command anvil -ErrorAction SilentlyContinue)
}
Write-Host "Preflight:" -ForegroundColor Cyan
$missing = @()
foreach ($t in $tools.Keys) {
  if ($tools[$t]) { Write-Host "  found   $t" -ForegroundColor Green } else { Write-Host "  MISSING $t" -ForegroundColor Red; $missing += $t }
}
if (Get-Command docker -ErrorAction SilentlyContinue) {
  docker info *> $null
  if ($LASTEXITCODE -ne 0) { Write-Host "  MISSING a running Docker daemon (start Docker Desktop)" -ForegroundColor Red; $missing += "docker daemon" }
}
$null = Invoke-Stage "00 preflight (required tools)" { if ($missing.Count -gt 0) { Write-Host ("Missing: " + ($missing -join ", ")); cmd /c exit 1 } else { cmd /c exit 0 } }

# ------------------------------------------------------------------------------------------------
# 1. Isolated workspace copy
# ------------------------------------------------------------------------------------------------
$State.Workspace = Invoke-Stage "01 isolated workspace copy" {
  $expected = Join-Path $RepoRoot ".verify\workspace"
  if ($Workspace -ne $expected -or -not $Workspace.StartsWith($RepoRoot)) { Write-Host "Refusing to touch $Workspace"; cmd /c exit 1; return }
  if (Test-Path $Workspace) { Remove-Item -Recurse -Force $Workspace }
  New-Item -ItemType Directory -Force -Path $Workspace | Out-Null
  # robocopy exit codes 0-7 mean success; .env* (except .env.example) and local state are NOT copied.
  robocopy $RepoRoot $Workspace /E /NFL /NDL /NJH /NJS /NP `
    /XD ".git" ".verify" "node_modules" ".venv" ".venv-verify" "__pycache__" "out" "cache" "broadcast" "dist" "local-backups" ".test-out" `
    /XF ".env" ".env.local" ".env.development" ".env.production" "anvil-state*.json" "*.tsbuildinfo"
  if ($LASTEXITCODE -lt 8) { $global:LASTEXITCODE = 0 }
}

# ------------------------------------------------------------------------------------------------
# 2. Throw-away PostgreSQL (own compose project, no volumes)
# ------------------------------------------------------------------------------------------------
# Remember the caller's values so they can be restored: this script must not leave your session changed.
$EnvNames = @("DEADDROP_VERIFY_PG_PORT", "DATABASE_URL", "JWT_SECRET_KEY", "APP_ENV", "DEADDROP_E2E")
$OriginalEnv = @{}
foreach ($n in $EnvNames) { $OriginalEnv[$n] = [Environment]::GetEnvironmentVariable($n, "Process") }
$env:DEADDROP_VERIFY_PG_PORT = "$PostgresPort"
$env:DATABASE_URL   = "postgresql+psycopg://postgres:postgres@127.0.0.1:$PostgresPort/deaddrop_verify"
$env:JWT_SECRET_KEY = "verify-only-secret-verify-only-secret-verify-only-123456"
$env:APP_ENV        = "development"

$State.DbUp = Invoke-Stage "02 throw-away PostgreSQL (docker compose project deaddrop-verify)" {
  docker compose -p $Project -f (Join-Path $Workspace "docker-compose.verify.yml") up -d --wait
} -Prerequisite ($State.Workspace -and $tools["docker"])

# ------------------------------------------------------------------------------------------------
# 3. Backend environment inside the workspace
# ------------------------------------------------------------------------------------------------
$BackendDir = Join-Path $Workspace "backend"
$VenvPython = Join-Path $BackendDir ".venv\Scripts\python.exe"
$State.Venv = Invoke-Stage "03 backend venv + pip install -r requirements.txt + pip check" {
  Push-Location $BackendDir
  try {
    $exe = $python[0]; $a = @($python | Select-Object -Skip 1) + @("-m", "venv", ".venv")
    & $exe @a
    if ($LASTEXITCODE -ne 0) { return }
    & $VenvPython -m pip install --upgrade pip
    & $VenvPython -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) { return }
    & $VenvPython -m pip check
  } finally { Pop-Location }
} -Prerequisite ($State.Workspace -and [bool]$python)

# ------------------------------------------------------------------------------------------------
# 4. Migrations (upgrade, downgrade the three Phase 1 revisions, upgrade again)
# ------------------------------------------------------------------------------------------------
$null = Invoke-Stage "04 database migrations (upgrade head / downgrade -3 / upgrade head)" {
  Push-Location $BackendDir
  try {
    & $VenvPython -m alembic upgrade head;   if ($LASTEXITCODE -ne 0) { return }
    & $VenvPython -m alembic downgrade -3;   if ($LASTEXITCODE -ne 0) { return }
    & $VenvPython -m alembic upgrade head
  } finally { Pop-Location }
} -Prerequisite ($State.DbUp -and $State.Venv)

# ------------------------------------------------------------------------------------------------
# 5. Full backend pytest suite (E2E is a separate stage so a skip can never hide inside it)
# ------------------------------------------------------------------------------------------------
$null = Invoke-Stage "05 backend pytest (full suite, e2e excluded)" {
  Push-Location $BackendDir
  try { & $VenvPython -m pytest -ra tests --ignore=tests/e2e } finally { Pop-Location }
} -Prerequisite $State.Venv

# ------------------------------------------------------------------------------------------------
# 6. Smart contracts
# ------------------------------------------------------------------------------------------------
$null = Invoke-Stage "06 Foundry contract tests (forge test)" {
  Push-Location (Join-Path $Workspace "contracts")
  try { forge test -vv } finally { Pop-Location }
} -Prerequisite ($State.Workspace -and $tools["forge (Foundry)"]) -SkipReason "forge is not installed"

# ------------------------------------------------------------------------------------------------
# 7. Full-stack end-to-end test (real anvil + real contract + real backend)
# ------------------------------------------------------------------------------------------------
if (-not $SkipE2E) {
  $null = Invoke-Stage "07 full-stack end-to-end (DEADDROP_E2E=1)" {
    Push-Location $BackendDir
    try {
      $env:DEADDROP_E2E = "1"
      & $VenvPython -m pytest -ra -s tests/e2e 2>&1 | Tee-Object -Variable e2eOutput | Out-Host
      $code = $LASTEXITCODE
      # pytest exits 0 when everything is SKIPPED; a skipped E2E is NOT a pass.
      if ($code -eq 0 -and (($e2eOutput | Out-String) -match "skipped")) { Write-Host "E2E was skipped, not run."; $code = 1 }
      if ($code -eq 0 -and -not (($e2eOutput | Out-String) -match "passed")) { Write-Host "E2E reported no passing test."; $code = 1 }
      cmd /c exit $code
    } finally { Remove-Item Env:\DEADDROP_E2E -ErrorAction SilentlyContinue; Pop-Location }
  } -Prerequisite ($State.Venv -and $tools["forge (Foundry)"] -and $tools["anvil (Foundry)"]) -SkipReason "needs the backend venv plus forge and anvil"
} else {
  Add-Result "07 full-stack end-to-end" "SKIPPED" "(-SkipE2E was given; counts as not verified)"
}

# ------------------------------------------------------------------------------------------------
# 8. Frontend: clean install in the workspace copy, production build, crypto tests (V1 + V2)
# ------------------------------------------------------------------------------------------------
$FrontendDir = Join-Path $Workspace "frontend"
$feOk = Invoke-Stage "08 frontend npm ci (workspace copy only)" {
  Push-Location $FrontendDir
  try { npm ci } finally { Pop-Location }
} -Prerequisite ($State.Workspace -and $tools["npm"])
$null = Invoke-Stage "09 frontend production build (npm run build)" {
  Push-Location $FrontendDir
  try { npm run build } finally { Pop-Location }
} -Prerequisite $feOk
$null = Invoke-Stage "10 frontend crypto tests: V1 + V2 (npm run test:crypto)" {
  Push-Location $FrontendDir
  try { npm run test:crypto } finally { Pop-Location }
} -Prerequisite $feOk

# ------------------------------------------------------------------------------------------------
# Cleanup (only our own compose project and our own workspace)
# ------------------------------------------------------------------------------------------------
if ($tools["docker"] -and (Test-Path (Join-Path $Workspace "docker-compose.verify.yml"))) {
  docker compose -p $Project -f (Join-Path $Workspace "docker-compose.verify.yml") down -v *> $null
}
if (-not $KeepWorkspace -and (Test-Path $Workspace) -and $Workspace.EndsWith(".verify\workspace")) {
  Remove-Item -Recurse -Force $Workspace -ErrorAction SilentlyContinue
}

foreach ($n in $EnvNames) { [Environment]::SetEnvironmentVariable($n, $OriginalEnv[$n], "Process") }

# ------------------------------------------------------------------------------------------------
# Summary
# ------------------------------------------------------------------------------------------------
Write-Host ""
Write-Host "================ SUMMARY ================" -ForegroundColor Cyan
$Results | Format-Table -AutoSize Stage, Status, Detail | Out-String -Width 200 | Write-Host
$bad = @($Results | Where-Object { $_.Status -ne "PASS" })
if ($bad.Count -eq 0) {
  Write-Host "ALL STAGES PASSED" -ForegroundColor Green
  exit 0
}
Write-Host ("{0} of {1} stages did NOT pass (FAIL or SKIPPED). Logs: {2}" -f $bad.Count, $Results.Count, $LogDir) -ForegroundColor Red
exit 1
