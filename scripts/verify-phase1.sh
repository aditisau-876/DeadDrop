#!/usr/bin/env sh
# Runs every Phase 1 check in a properly configured environment and stops at the first failure.
# Requirements: Python 3.12, Node 22+, Docker (for PostgreSQL), Foundry (forge).
#   curl -L https://foundry.paradigm.xyz | bash && foundryup
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "== 1/6 PostgreSQL"
docker compose -f docker-compose.verify.yml up -d --wait
export DATABASE_URL="postgresql+psycopg://postgres:postgres@localhost:55432/deaddrop_verify"
export JWT_SECRET_KEY="verify-only-secret-verify-only-secret-verify-only-123456"

echo "== 2/6 backend environment (clean venv, pinned requirements, dependency consistency)"
cd "$ROOT/backend"
python3 -m venv .venv-verify
. .venv-verify/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
pip check

echo "== 3/6 migrations: upgrade, downgrade the three Phase 1 revisions, upgrade again"
alembic upgrade head
alembic downgrade -3
alembic upgrade head

echo "== 4/6 full backend test suite (includes auth API, cancellation API, V1/V2 crypto, ABI, migration graph)"
pytest -ra tests

echo "== 5/6 smart contracts"
cd "$ROOT/contracts"
forge test -vv

echo "== 6/6 frontend: clean install, production build, V1 + V2 crypto tests"
cd "$ROOT/frontend"
npm ci
npm run build
npm run test:crypto

echo "ALL PHASE 1 CHECKS PASSED"
