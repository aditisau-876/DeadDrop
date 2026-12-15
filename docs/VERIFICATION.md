# Running the Phase 1 verification (Windows 11 / PowerShell)

One command runs every check in an **isolated copy** of the project and prints a pass/fail table:

```powershell
cd C:\path\to\DeadDrop
powershell -ExecutionPolicy Bypass -File .\scripts\verify-phase1.ps1
```
(`-ExecutionPolicy Bypass` applies to that one process only; nothing is changed permanently.)
Options: `-SkipE2E` (counts as *not verified*), `-KeepWorkspace`, `-PostgresPort 55440`.
Linux/macOS/WSL/Git Bash: `./scripts/verify-phase1.sh` (same behaviour; `KEEP_WORKSPACE=1` keeps the copy).

## Prerequisites (install once; all need internet)
| Tool | Install | Check |
|---|---|---|
| PowerShell 7 (recommended) or Windows PowerShell 5.1 | `winget install Microsoft.PowerShell` | `pwsh --version` |
| Python 3.11+ (3.12 recommended) with the `py` launcher | `winget install Python.Python.3.12` | `py -3.12 --version` |
| Node.js 22 LTS + npm | `winget install OpenJS.NodeJS.LTS` | `node --version; npm --version` |
| Docker Desktop (WSL 2 backend), **running** | `winget install Docker.DockerDesktop` | `docker info` |
| Foundry (`forge`, `anvil`) | install Git (`winget install Git.Git`), open **Git Bash**, run `curl -L https://foundry.paradigm.xyz \| bash` then `foundryup`; add `%USERPROFILE%\.foundry\bin` to `PATH`; reopen PowerShell. (Alternative: run `verify-phase1.sh` inside WSL.) | `forge --version; anvil --version` |

Network use: PyPI, npm registry, Docker Hub (`postgres:16`), and Foundry downloading the Solidity compiler.
Disk: roughly 2-3 GB. Time: roughly 10-25 minutes.

## What the script does, stage by stage
`00` preflight · `01` copy the repo to `.verify\workspace` · `02` start PostgreSQL (compose project `deaddrop-verify`) ·
`03` backend venv + `pip install -r requirements.txt` + `pip check` · `04` Alembic `upgrade head`, `downgrade -3`, `upgrade head` ·
`05` full backend `pytest` (includes the auth API, cancellation and trustee-initiated recovery API tests) ·
`06` `forge test -vv` · `07` full-stack end-to-end test (real Anvil, real contract, real backend) ·
`08` `npm ci` · `09` `npm run build` · `10` `npm run test:crypto` (V1 and V2 crypto tests).
Every stage runs; a stage whose prerequisite failed is **SKIPPED and counted as a failure**. Exit code is `0` only if all
stages passed, otherwise `1`. Per-stage logs: `.verify\logs\*.log`.

## Isolation guarantees (and how to check them)
* **Your database is never touched.** Tests use a throw-away PostgreSQL container named `deaddrop-verify-postgres`
  (compose project `deaddrop-verify`, database `deaddrop_verify`, bound to `127.0.0.1:55432`, **no volumes**). `DATABASE_URL`
  is set only inside the script's process and restored afterwards.
* **Your environment files are never read or overwritten.** `.env` files are excluded from the copy, so the backend in the
  copy cannot load your real settings; nothing writes to any `.env`.
* **Your tree is not modified.** Work happens in `.verify\workspace`: the venv, `npm ci` / `node_modules`, `forge` output and
  `pip install` are all inside that copy. `package.json`, lock files and `requirements.txt` are not edited.
* **Destructive operations are limited to** (a) deleting `.verify\workspace` (guarded by an exact-path check) and (b)
  `docker compose -p deaddrop-verify down -v` (that one throw-away project only).
* Already tested for the Unix script: it was run against a copy of the project containing a sentinel `.env`, `backend/.env`
  and `frontend/node_modules`; afterwards every file outside `.verify` was byte-identical and neither `.env` nor `node_modules`
  appeared in the workspace; with missing tools it reported per-stage results and exited non-zero.
  **The PowerShell script could not be executed where it was written (no PowerShell available) and is unverified until you run it.**

## Running a single check by hand (inside the workspace copy or your own environment)
```powershell
# backend (set DATABASE_URL to a DISPOSABLE database first)
cd backend; py -3.12 -m venv .venv; .\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m pytest -ra tests --ignore=tests/e2e
$env:DEADDROP_E2E = "1"; .\.venv\Scripts\python -m pytest -ra -s tests/e2e     # needs forge + anvil
# contracts
cd ..\contracts; forge test -vv
# frontend
cd ..\frontend; npm ci; npm run build; npm run test:crypto
```
A pytest run that reports the e2e tests as **skipped** means they did **not** run.
