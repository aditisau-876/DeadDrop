# DeadDrop — Phase 1 report (revision 2)

## Verdict
**Phase 1 is NOT verified complete.** Every check that needs PostgreSQL, Foundry, FastAPI/SQLAlchemy, npm packages or a browser **could not be
executed in the environment where I work** (no network, none of those tools). I have therefore *prepared* those checks so you can run them
with one command on Windows 11, and I mark each of them **UNVERIFIED** below. Nothing in this report counts a compile check, a stand-in runner
or a static check as one of the integration tests you asked for. Phase 2 and V2 integration have **not** been started.

Blocker, reproduced in this session:
`pip download fastapi` -> "No matching distribution"; `curl https://pypi.org / registry.npmjs.org / github.com` -> "Could not resolve host";
`which forge anvil solc psql docker pwsh` -> none found.

## 1. The verification script (your request 1)
* `scripts/verify-phase1.ps1` (Windows 11, PowerShell 7 or 5.1) and `scripts/verify-phase1.sh` (Linux/macOS/WSL). Full prerequisites, the exact
  command and the isolation guarantees are in **`docs/VERIFICATION.md`**:
  `powershell -ExecutionPolicy Bypass -File .\scripts\verify-phase1.ps1`
* I inspected both scripts and `docker-compose.verify.yml` and confirmed by reading **and, for the shell script, by running it**:
  isolated test database (own compose project `deaddrop-verify`, port 55432, no volumes); your project database never contacted;
  `.env` files not copied and never overwritten; all installs happen inside `.verify\workspace` (a copy), so your `node_modules`, venvs, lock files and
  `requirements.txt` are untouched; destructive operations limited to the throw-away workspace and compose project; every stage is reported;
  exit code 0 only if every stage passed (SKIPPED counts as failure; an E2E that was skipped is treated as a failure).
* Executed evidence (shell script, on a copy of the project that contained sentinel `.env`, `backend/.env` and `frontend/node_modules`):
  all project files outside `.verify` byte-identical afterwards; sentinels absent from the workspace; per-stage PASS/FAIL/SKIPPED table printed;
  exit status 1 because tools were missing; a hanging `npm ci` was observed (offline) and then failed fast with retries disabled.
* **UNVERIFIED:** the PowerShell script could not be run here (no PowerShell). I reviewed it line by line and fixed three defects found in review
  (stage output polluting return values, single-element array unrolling, skipped-E2E detection), but it has never executed.

## 2. Integration checks you asked me to resolve — status
| Check | Status | How to run |
|---|---|---|
| Full backend pytest | **UNVERIFIED** (not run) | stage 05 |
| Recovery cancellation API tests (21 incl. trustee-initiated) | **UNVERIFIED** | stage 05 |
| Authentication and security API tests (16) | **UNVERIFIED** | stage 05 |
| Database migrations up/down/up | **UNVERIFIED** (graph checked statically: single head, additive, reversible) | stage 04 |
| Foundry contract tests | **UNVERIFIED** (the first-review Solidity hardening has never been compiled anywhere) | stage 06 |
| Frontend production build | **UNVERIFIED** | stages 08-09 |
| Active V1 frontend crypto tests | **Executed: 19 pass** (V1 10, fixtures 4, rotation 2, receipt 4 — `tsc` + `node --test`) | stage 10 |
| Existing V2 tests | **Executed: 22 TypeScript + 51 Python pass** | stage 10 / 05 |
| Full-stack end-to-end | **UNVERIFIED** — written (`backend/tests/e2e/test_v1_end_to_end.py`), never run | stage 07 |

The end-to-end test drives a real Anvil chain, the compiled contract, the real API and real cryptography through: owner account, trustees with wallets
and keys, composable policy registered on-chain, asset created with encrypted shares, trustee-initiated recovery verified on-chain, a rejected wrong-sender
request, cross-branch approvals that do not authorise, completing a branch, share release, reconstruction (authorised sets succeed; unauthorised sets,
including shares obtained legitimately, fail), execution with the opaque receipt, cancellation (DB-only refused, on-chain-then-verified accepted, repeat
refused, release blocked), and rotation to epoch 2 with old/mixed epoch rejection. Expect to iterate on it on first run: it was written against the code
and API shapes without being executed.

## 3. Security review (request 3) — see `docs/SECURITY_REVIEW_PHASE1.md`
Changes made in this round: verification endpoints now refuse to flip recoveries the database has closed; share release serialised with cancellation by a row
lock; receipt additionally bound to chain id and contract address; rotation finalisation checks sender and chain id; a static test fails if any verification path
drops its contract/chain/sender/asset/status check. Two flaws found by my own review of my tests: a false-positive epoch assertion (caught a `TypeError`, not the intended
failure) and several over-broad `raises(Exception)` assertions; all were replaced with specific ones, with a negative control.
Envelope context without asset id and commitment limits: **documented with backward-compatible plans, not implemented** (as you instructed).
Remaining: asset scoping is enforced by the backend, not the contract; no confirmation depth; release already in flight cannot be recalled; no independent review.

## 4. Both V1 formats (request 4)
Identified by the `scheme` field inside each decrypted share (`deaddrop-gf256-v1` flat, `deaddrop-tree-v1` policy-bound); the asset row carries no format, so only a
client holding decrypted shares can tell. Both recover (executed): TypeScript, an independent Python GF(256), and the Python tree implementation. Rotation preserves each
asset's format (it used to convert flat to tree silently; fixed, tested). **Fixture limits:** the *flat* format is verified against an asset made by the **original
release code** (first upload); the frozen flat/tree fixtures were generated by the **current** code; the tree format never existed in a released version, so no older
tree fixture is possible. Details: `docs/V1_SHARE_FORMATS.md`. A third, unintegrated representation (SLIP-39, Python only) is untouched.

## 5. V1 and V2 separation (request 6)
V2 is not integrated; `test_v2_not_wired_into_application` (executed) fails if any application module imports it; the reference code and
`docs/V2_LIBRARY_REPLACEMENT_PLAN.md` are preserved. Replacement libraries could not be checked offline and are not claimed to work.

## 6. Actual results from this environment (exact commands)
```
python3 -m compileall -q backend/app backend/tests backend/alembic backend/scripts                        OK
static undefined-name and import-target checks over every backend module                                   OK
python3 /tmp/shim/run.py tests.<module>   # minimal pytest stand-in; the tests are ordinary pytest tests
  chain_checks 20 · recovery_binding 12 · v1_recovery_receipt 12 · abi_matches_contract 3 · v1_readiness_policy 3
  v1_cross_language 5 · migration_graph 2 · v2_not_wired 2 · verification_paths_static 4 · v1_lifecycle_crypto 1
  policy_sharing 10 · auth_tokens 40 · auth_sessions 12 · v2_crypto 51                                      177 passed, 0 failed
python3 backend/scripts/gen_v2_vectors.py --check                                                           up to date
tsc -p <crypto config> && node --test v2 receipt v1 fixtures rotation                                       42 passed, 0 failed
bash -n scripts/verify-phase1.sh ; bash scripts/verify-phase1.sh (on a copy)                                syntax OK; isolation and reporting verified
```
No failure occurred in anything that ran. The Python figures come from a stand-in runner, not `pytest`.

## 7. Files
Created since the last report: `scripts/verify-phase1.ps1`, `docs/{VERIFICATION,SECURITY_REVIEW_PHASE1}.md`, `backend/tests/e2e/test_v1_end_to_end.py`,
`backend/tests/{test_verification_paths_static,test_v1_lifecycle_crypto}.py`, `test-vectors/v1/original_release_flat_asset.json`.
Modified: `scripts/verify-phase1.sh`, `docker-compose.verify.yml`, `backend/app/api/{blockchain,recovery_packages}.py`, `backend/app/crypto/recovery_receipt.py`,
`frontend/src/lib/crypto/recoveryReceipt.ts`, `frontend/src/pages/Recovery.tsx`, test files for the receipt and cross-language checks, `docs/V1_SHARE_FORMATS.md`.
(Earlier files are listed in the previous report; trustee request UI is `frontend/src/pages/TrusteeRecovery.tsx`.)

## 8. Phase 1 checklist
| Criterion | Status |
|---|---|
| Existing V1 assets remain compatible | **Verified** for flat (original-release fixture) and for current fixtures; see limits above |
| Encryption/decryption, policy-aware sharing | **Verified** (executed) |
| Evidence without plaintext leakage | **Verified** (executed) |
| Rotation keeps format, advances epoch, rejects old/mixed epochs (client side) | **Verified** (executed) |
| Trustee authorisation, cancellation sync, trustee-initiated recovery, backend rotation verification | **Implemented, UNVERIFIED** |
| Composable readiness endpoints / contract view | **Logic verified; endpoints and contract UNVERIFIED** |
| End-to-end (owner -> policy -> shares -> recovery -> release -> cancel -> rotate) | **Written, UNVERIFIED** |
| Backend, contract and frontend-build suites pass | **NOT VERIFIED** |
Please run `docs/VERIFICATION.md`'s command and send me the summary table and any failing logs; I will fix causes, not tests.
