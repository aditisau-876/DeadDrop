# DeadDrop — Phase 1 final acceptance report (V1 stabilisation)

## Verdict
**Phase 1 is NOT accepted as complete.** All code and documentation for the Phase 1 items is written, and everything that
can be executed without network access, PostgreSQL, Foundry or npm packages has been executed and passes. But the
checks that prove the end-to-end behaviour (backend API tests, migrations, Foundry, frontend build) **could not be run in the
authoring environment**, so trustee-initiated recovery and cancellation are *implemented, not verified*. Phase 2 and V2
integration have **not** been started.

### The exact blocker
The sandbox has no network and no toolchain. Attempted and failed:
```
pip download fastapi==0.115.0 --no-deps      -> "Could not find a version ... (from versions: none)"
curl -I https://registry.npmjs.org/react      -> Could not resolve host
curl -I https://pypi.org/simple/              -> Could not resolve host
curl -I https://github.com                    -> Could not resolve host
which forge anvil solc psql postgres docker   -> not found
```
Run everything in a configured environment with **one command**: `./scripts/verify-phase1.sh`
(starts PostgreSQL with `docker-compose.verify.yml`; clean venv + `pip install -r requirements.txt` + `pip check`;
`alembic upgrade head` / `downgrade -3` / `upgrade head`; `pytest -ra tests`; `forge test -vv`; `npm ci`, `npm run build`,
`npm run test:crypto`). Please send me any failure and I will fix the cause, not the test.

## 1. Files
**Created (this phase, relative to your uploaded zip):**
`backend/app/services/chain_checks.py`, `recovery_binding.py`, `backend/app/crypto/recovery_receipt.py`,
migrations `b2c3d4e5f6a7_…` and `c3d4e5f6a7b8_…`; tests `test_chain_checks`, `test_recovery_binding`, `test_v1_recovery_receipt`,
`test_abi_matches_contract`, `test_v1_readiness_policy`, `test_v1_cross_language`, `test_migration_graph`,
`test_v2_not_wired_into_application`, `test_recovery_cancellation_api`;
`frontend/src/pages/TrusteeRecovery.tsx`, `frontend/src/lib/crypto/recoveryReceipt.ts`,
`frontend/tests/crypto-v1/{v1,receipt,fixtures,rotation}.test.ts`;
`test-vectors/v1/{recovery_receipt,legacy_flat_asset,tree_asset,py_tree_shares}.json`;
`docs/{PHASE1_ACCEPTANCE_REPORT,V1_SHARE_FORMATS,V2_LIBRARY_REPLACEMENT_PLAN}.md`;
`scripts/verify-phase1.sh`, `docker-compose.verify.yml`.

**Modified:** `backend/app/api/{blockchain,recovery,recovery_packages,rotation_attempts,share_rotation}.py`,
`backend/app/blockchain/client.py`, `backend/app/models/recovery.py`, `backend/app/schemas/recovery.py`,
`backend/app/services/{audit_log,recovery_readiness}.py`, `frontend/package.json`, `frontend/tsconfig.json`
(removed the invalid `ignoreDeprecations`/`baseUrl`), `frontend/tsconfig.crypto-test.json`, `frontend/src/App.tsx`,
`frontend/src/components/Shell.tsx`, `frontend/src/pages/{Recovery,ShareRotation}.tsx`,
`frontend/src/lib/crypto/{recovery,rotationApi,rotationKeyVault,shareRotation}.ts` (the first and last only gained `.js` import
specifiers so Node can run the tests).

**Reviewed in full for this phase:** every file above plus `api/auth.py`, `core/security.py`, `models/{trustee,share,asset,policy}.py`,
`blockchain/reconciliation.py`, `blockchain/indexer.py` (read, not changed), `contracts/src/DeadDrop.sol` (read, not changed).

## 2. V1 security fixes completed
- **Asset binding.** The incident that goes on-chain and that trustees sign is now
  `dd1-incident:SHA-256(recovery, asset, policy, version, epoch, client nonce)` computed by the backend, so the chain record commits to the asset;
  the backend re-checks the commitment at registration and execution. Share release refuses any asset other than the one a
  recovery is bound to. *Limit:* the contract has no asset field, so asset scoping is enforced by the backend, not by the contract. Legacy recoveries (no nonce) stay policy-level.
- **Every critical transaction verification** now checks chain id and sender: policy registration, asset registration (also
  on-chain policy version and epoch), rotation finalisation (owner sender, chain id), recovery request (sender = initiating party),
  execution (authorised executor), cancellation (requester or owner, resulting state `CANCELLED`). Rotation failure reconciliation
  already checked the owner sender; chain id was added. Contract address was already checked by `verify_transaction`.
- **Cancellation / release cannot be bypassed:** DB-only cancel of an on-chain recovery is refused; unreadable chain → 503; chain
  `CANCELLED` reconciles the DB and blocks release; release re-reads chain state every call. *Residual race:* a share release that
  has already returned cannot be recalled if a cancellation lands a moment later.
- **Receipt review.** Key handling: HKDF-derived sub-key from the recovered key, plaintext never hashed; domain separation by fixed labels;
  replay protection by binding recovery, asset, policy, epoch, **chain id and contract address (added in this review)**; Python and TypeScript agree on 8 shared vectors;
  output is a fixed 32-byte MAC and contains no context. It is client-reported key confirmation, not proof of decryption.
- **Pre-existing bug fixed:** the backend ABI lacked the four recovery lifecycle functions (see Phase 0 report); a test now compares ABI and contract.
- **Rotation format preservation** (see §4).

## 3. Trustee-initiated recovery workflow
Implemented in code, **not verified end to end**: `GET /api/recovery/trustee/eligible-assets` (live eligibility and reasons from the same
function the create endpoint uses) → `TrusteeRecovery.tsx` (asset selection, share availability, wallet-match check, reason) →
`POST /api/recovery` → wallet `requestRecovery` → `POST …/verify` (sender, chain, contract, recovery, asset commitment, on-chain state).
Stages are shown separately (record created / awaiting wallet / mined / verifying / verified) and failure after record creation offers a retry
without creating a duplicate. **Not marked complete** because no browser, node or backend run has exercised it.

## 4. The two V1 share formats
Both preserved and recoverable; identification, behaviour and evidence in `docs/V1_SHARE_FORMATS.md`. Compatibility verified by frozen
fixtures and Python↔TypeScript tests (all executed). Rotation previously converted flat assets to tree silently; it now preserves each asset's format.
A third, backend-only SLIP-39 representation exists in `app/crypto/secret_sharing.py`; unused by any route, untouched.

## 5. Migration results
**Not executed** (no PostgreSQL). Static checks executed: single Alembic head `c3d4e5f6a7b8`, no dangling parents, new revisions chained in order, additive
(all new columns nullable) and reversible (`tests/test_migration_graph.py`).

## 6. Exact commands executed here, and results
```
python3 -m compileall -q backend/app backend/tests backend/alembic backend/scripts           -> OK
python3 /tmp/lint_names.py <modified modules>      (static undefined-name check)              -> OK
python3 /tmp/lint_imports.py backend <all modules> (static import-target check)               -> imports OK
python3 /tmp/shim/run.py tests.<module>            (minimal pytest stand-in, tests are pytest-style)
   test_chain_checks 20 · test_recovery_binding 12 · test_v1_recovery_receipt 12 · test_abi_matches_contract 3
   test_v1_readiness_policy 3 · test_v1_cross_language 4 · test_migration_graph 2 · test_v2_not_wired_into_application 2
   test_policy_sharing 10 · test_auth_tokens 40 · test_auth_sessions 12 · test_v2_crypto 51   -> 171 passed, 0 failed
python3 backend/scripts/gen_v2_vectors.py --check                                            -> vectors up to date
tsc -p (sandbox config) + node --test v2.test.js receipt.test.js v1.test.js fixtures.test.js rotation.test.js
   -> 41 tests, 41 pass, 0 fail   (V2 22, receipt 4, V1 10, fixtures 3, rotation 2)
```
No failures occurred in anything that could run. Two defects were found and fixed by these checks: ESM import specifiers in two crypto modules, and
an over-broad test include. The "Python tests" were run with a stand-in, not real `pytest`.

**Not run (blocked):** backend `pytest` as a whole, `tests/test_recovery_cancellation_api.py` (21), `tests/test_auth_api.py` (13),
`tests/test_auth_security.py` (3), Alembic migrations, `forge test`, `npm run build`, `npm ci`.

## 7. Frontend build
**Not run.** Only syntax checks (`tsc --noResolve`) of the changed pages and a strict type-check of the crypto modules.
Type errors in React pages would not have been detected.

## 8. Foundry
**Not run.** `contracts/` was not changed in this phase. However the **Solidity hardening from the first review pass
(`DeadDrop.sol`, `DeadDropHardening.t.sol`) has never been compiled** anywhere. Treat it as unverified until `forge test` passes.

## 9. Remaining issues and limitations
1. Unverified: contracts compile/test, migrations, API tests, frontend build, trustee workflow end to end.
2. Asset scoping of a recovery is a backend rule; the contract authorises per policy.
3. The recovered plaintext is shown in the browser before the on-chain execution transaction (reconstruction does not depend on it); success messages only follow verification.
4. A single global contract owner remains (contracts v2 is a later phase). The indexer reports DB/chain mismatches but does not repair them.
5. Share commitments are plain SHA-256 (no VSS) and the V1 envelope context omits the asset id.
6. Per-IP rate limiting for authentication must be provided by the deployment; trustee request limits are per trustee and per policy.
7. The V2 reference code is not integrated and must be replaced by libsodium/@noble/hpke-js before use (`docs/V2_LIBRARY_REPLACEMENT_PLAN.md`); nothing here claims it is secure or production ready.
8. No independent cryptographic or smart-contract review has taken place.

## 10. Phase 1 acceptance checklist (brief §12, V1 completion)
| Criterion | Status |
|---|---|
| Existing V1 assets remain compatible | **Partly verified** — frozen fixtures and cross-language tests pass; fixtures were produced by current code (no older release available) |
| Encryption and decryption work | **Verified** (TypeScript 10 + 3, Python cross-language 4) |
| Policy-aware sharing and reconstruction work | **Verified** (exhaustive subsets Python; nested/cross-branch TypeScript) |
| Trustee authorisation is enforced | **Implemented, not verified** (API tests unrun) |
| Cancellation synchronised with the blockchain | **Implemented, not verified** (pure rules 20 tests pass; API/integration tests unrun) |
| Trustee-initiated recovery works | **Implemented, not verified end to end — NOT complete** |
| Composable policy readiness correct | **Logic verified** (policy evaluation and readiness rules tested); endpoints and contract view unrun |
| Recovery evidence does not leak plaintext information | **Verified** (receipt design, 12 + 4 tests, shared vectors) |
| Share rotation and epoch validation work | **Client side verified** (rotation tests); backend verification hardened, unrun |
| Relevant backend, frontend and contract tests pass | **Not satisfied** — cannot be run here; use `scripts/verify-phase1.sh` |
