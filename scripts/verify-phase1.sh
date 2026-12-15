#!/usr/bin/env bash
# Linux/macOS/WSL/Git-Bash equivalent of scripts/verify-phase1.ps1 (same isolation guarantees):
#  * works on a COPY in .verify/workspace (no .env files copied; your tree/venv/node_modules untouched)
#  * throw-away PostgreSQL as compose project "deaddrop-verify" (no volumes, 127.0.0.1 only)
#  * every stage runs; a summary is printed; exit status is 0 only if EVERY stage passed
#    (skipped stages count as failures)
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERIFY="$ROOT/.verify"; WS="$VERIFY/workspace"; LOGS="$VERIFY/logs"; PROJECT=deaddrop-verify
PG_PORT="${DEADDROP_VERIFY_PG_PORT:-55432}"
mkdir -p "$LOGS"
RESULTS=(); FAILED=0
have() { command -v "$1" >/dev/null 2>&1; }
PY=""; for c in python3.12 python3.11 python3 python; do have "$c" && "$c" -c 'import sys; sys.exit(0 if sys.version_info>=(3,11) else 1)' && PY="$c" && break; done

stage() { # stage "name" prerequisite(0/1) skip-reason command...
  local name="$1" ok="$2" why="$3"; shift 3
  echo; echo "=== $name ==="
  if [ "$ok" != "1" ]; then RESULTS+=("SKIPPED  $name  ($why)"); FAILED=1; echo "[SKIPPED] $why"; return 1; fi
  local log="$LOGS/$(echo "$name" | tr -c 'A-Za-z0-9\n' '_').log"
  if ( "$@" ) 2>&1 | tee "$log"; [ "${PIPESTATUS[0]}" -eq 0 ]; then RESULTS+=("PASS     $name"); return 0; fi
  RESULTS+=("FAIL     $name  (log: $log)"); FAILED=1; return 1
}

MISSING=""
for t in docker node npm forge anvil; do have "$t" || MISSING="$MISSING $t"; done
[ -z "$PY" ] && MISSING="$MISSING python>=3.11"
docker info >/dev/null 2>&1 || MISSING="$MISSING docker-daemon"
stage "00 preflight (required tools)" 1 "" bash -c "[ -z '$MISSING' ] || { echo 'Missing:$MISSING'; exit 1; }"

copy_workspace() {
  case "$WS" in "$ROOT/.verify/workspace") ;; *) echo "refusing to touch $WS"; return 1;; esac
  rm -rf "$WS"; mkdir -p "$WS"
  (cd "$ROOT" && tar --exclude=.git --exclude=.verify --exclude=node_modules --exclude=.venv --exclude=.venv-verify \
      --exclude=__pycache__ --exclude=out --exclude=cache --exclude=broadcast --exclude=dist --exclude=local-backups \
      --exclude=.test-out --exclude='.env' --exclude='.env.local' --exclude='.env.development' --exclude='.env.production' \
      --exclude='anvil-state*.json' --exclude='*.tsbuildinfo' -cf - .) | (cd "$WS" && tar -xf -)
}
stage "01 isolated workspace copy" 1 "" copy_workspace && WS_OK=1 || WS_OK=0

export DEADDROP_VERIFY_PG_PORT="$PG_PORT"
export DATABASE_URL="postgresql+psycopg://postgres:postgres@127.0.0.1:$PG_PORT/deaddrop_verify"
export JWT_SECRET_KEY="verify-only-secret-verify-only-secret-verify-only-123456"
export APP_ENV=development
stage "02 throw-away PostgreSQL (compose project $PROJECT)" "$WS_OK" "workspace copy failed" \
  docker compose -p "$PROJECT" -f "$WS/docker-compose.verify.yml" up -d --wait && DB_OK=1 || DB_OK=0

VENVPY="$WS/backend/.venv/bin/python"
backend_env() { cd "$WS/backend" && "$PY" -m venv .venv && "$VENVPY" -m pip install --upgrade pip && "$VENVPY" -m pip install -r requirements.txt && "$VENVPY" -m pip check; }
stage "03 backend venv + pip install -r requirements.txt + pip check" $([ "$WS_OK" = 1 ] && [ -n "$PY" ] && echo 1 || echo 0) "workspace or python missing" backend_env && VENV_OK=1 || VENV_OK=0

migrations() { cd "$WS/backend" && "$VENVPY" -m alembic upgrade head && "$VENVPY" -m alembic downgrade -3 && "$VENVPY" -m alembic upgrade head; }
stage "04 database migrations (upgrade head / downgrade -3 / upgrade head)" $([ "$DB_OK" = 1 ] && [ "$VENV_OK" = 1 ] && echo 1 || echo 0) "needs the database and the venv" migrations

pytest_all() { cd "$WS/backend" && "$VENVPY" -m pytest -ra tests --ignore=tests/e2e; }
stage "05 backend pytest (full suite, e2e excluded)" "$VENV_OK" "backend venv failed" pytest_all

forge_tests() { cd "$WS/contracts" && forge test -vv; }
stage "06 Foundry contract tests (forge test)" $(have forge && [ "$WS_OK" = 1 ] && echo 1 || echo 0) "forge is not installed" forge_tests

e2e() { cd "$WS/backend" && out="$(DEADDROP_E2E=1 "$VENVPY" -m pytest -ra -s tests/e2e 2>&1)"; code=$?; echo "$out"
        [ $code -eq 0 ] && echo "$out" | grep -qi skipped && { echo "E2E was skipped, not run."; return 1; }
        [ $code -eq 0 ] && ! echo "$out" | grep -q passed && { echo "E2E reported no passing test."; return 1; }
        return $code; }
stage "07 full-stack end-to-end (DEADDROP_E2E=1)" $([ "$VENV_OK" = 1 ] && have forge && have anvil && echo 1 || echo 0) "needs the backend venv plus forge and anvil" e2e

stage "08 frontend npm ci (workspace copy only)" $([ "$WS_OK" = 1 ] && have npm && echo 1 || echo 0) "npm missing" bash -c "cd '$WS/frontend' && npm ci" && FE_OK=1 || FE_OK=0
stage "09 frontend production build (npm run build)" "$FE_OK" "npm ci failed" bash -c "cd '$WS/frontend' && npm run build"
stage "10 frontend crypto tests: V1 + V2 (npm run test:crypto)" "$FE_OK" "npm ci failed" bash -c "cd '$WS/frontend' && npm run test:crypto"

have docker && [ -f "$WS/docker-compose.verify.yml" ] && docker compose -p "$PROJECT" -f "$WS/docker-compose.verify.yml" down -v >/dev/null 2>&1
[ "${KEEP_WORKSPACE:-0}" = 1 ] || { case "$WS" in "$ROOT/.verify/workspace") rm -rf "$WS";; esac; }

echo; echo "================ SUMMARY ================"
printf '%s\n' "${RESULTS[@]}"
if [ "$FAILED" -eq 0 ]; then echo "ALL STAGES PASSED"; exit 0; fi
echo "Some stages did NOT pass (FAIL or SKIPPED). Logs: $LOGS"; exit 1
