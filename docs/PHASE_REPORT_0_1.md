# DeadDrop — Phase 0 baseline and Phase 1 (V1 stabilisation) report

Status: **Phase 1 is NOT complete.** The work below is implemented and, where stated, tested; several
items could not be executed in the authoring environment and one acceptance item is still open.
Per the brief, Phase 2 should not start until these are resolved or explicitly waived.

## Environment limits (why some things are "not run")
No Foundry, no FastAPI/SQLAlchemy/pydantic/web3, no Postgres, no npm packages. "Run" below means executed
with plain Python 3 / Node 22 / `tsc`; "not run" means it only compiles or syntax-checks. Python tests were
run with a small pytest-compatible stand-in and are written for real pytest.

## Phase 0 — baseline (verified against the current code)
| Area | State |
|---|---|
| Frontend | React 19 / Vite. Pages: Dashboard, Policies, Assets, Recovery, Trustee approvals, Readiness, Rotation, Admin, Login, Register; separate landing page. |
| Backend | FastAPI; routers: auth, trustees, policies, assets, shares, recovery, recovery_packages, readiness, rotation, blockchain, audit. Alembic chain now ends at `b2c3d4e5f6a7`. |
| Contracts | `DeadDrop.sol` (policy programs, assets, EIP-712 approvals, recovery lifecycle, rotation) + `PolicyProgram.sol`; Foundry tests exist (not run here). |
| V1 crypto | AES-256-GCM, GF(256) Shamir, X25519 + HKDF + AES-GCM envelopes, SHA-256 commitments, recursive AND/OR/THRESHOLD. Two V1 share formats exist: flat Shamir and the policy-bound `deaddrop-tree-v1` from my first review pass; they are not yet labelled as distinct format versions (Phase 3). |
| V2 crypto | Experimental, standalone, not integrated: ristretto255 + Pedersen VSS over policy trees, HPKE, refresh, redistribution, proofs, shared vectors. |
| Tests | Backend: V1 tree sharing (10), V2 (51), auth tokens/sessions (52) pass here; API/contract suites not run. Frontend: only V2 crypto tests exist; **no TypeScript tests cover the active V1 modules** (Phase 2). |

### Earlier findings re-checked against the current code
| Finding | Present before this pass? | Now |
|---|---|---|
| Cancellation is database-only | Yes (no on-chain step, no frontend cancel UI) | Fixed (backend + UI); API tests not run |
| Trustee-initiated recovery unsupported by backend | Yes (owner/admin only) | Backend implemented; **frontend request UI not built** |
| Readiness uses a flat count | Yes, in two places: `recovery_readiness.py` (`len >= threshold`, forced `threshold >= 2`) and the execution payload (`approvals >= quorum`) | Fixed in both |
| Recovery evidence = `keccak256(plaintext)` | Yes | Replaced by an opaque receipt |
| Transaction sender not verified | Yes (no sender or chain-id check on recovery request/execute) | Added |
| **New:** backend ABI lacked `requestRecovery`, `submitApproval`, `executeRecovery`, `cancelRecovery` | Yes, so those transactions could not be decoded and recovery verification could not succeed | Added; a static test compares the ABI with `DeadDrop.sol` |

## Phase 1 changes
**4.1 Cancellation.** `POST /api/recovery/{id}/cancel` reads the chain. If the recovery exists on-chain and is
`REQUESTED`, a mined `cancelRecovery` hash is required; the backend verifies success, target contract, chain id,
function, recovery id, sender (on-chain requester or contract owner) and the resulting on-chain state
`CANCELLED` before updating the database. A chain already showing `CANCELLED` is synchronised; `EXECUTED` is
refused; an unreadable chain returns 503 instead of guessing. New `GET /api/blockchain/registration/recoveries/{id}/cancel`.
Share release follows verified chain state and reconciles a database still marked pending. Frontend: "Cancel this
recovery" submits the on-chain transaction, then the verified backend call.

**4.2 Trustee-initiated recovery (backend only).** A trustee may create a recovery only as an active member of the
policy with a registered wallet, naming an asset the policy protects and holding a current-epoch share of it;
limits: 3 requests per trustee per 24 h and 5 active recoveries per policy. Registration/execution verification
accept the owner/admin or the initiating trustee; the sender must be that trustee's registered wallet
(owner-initiated: the contract owner). The verified on-chain requester is stored and domain audit events recorded.
Migration `b2c3d4e5f6a7` adds nullable columns only.

**4.3 Readiness.** Share readiness evaluates the whole policy tree over trustees with structurally valid shares.
Execution readiness uses the contract's `isPolicySatisfied`, plus state, timelock, expiry and policy version/epoch.

**4.4 Evidence privacy.** `receipt = HMAC(HKDF(asset key), canonical(recovery, asset, policy, epoch))`; the plaintext is
never hashed. It is client-reported key-confirmation evidence, not proof of decryption, and the contract cannot
verify it. Python and TypeScript agree on shared vectors.

**4.5 Verification.** Added chain-id and sender checks (pure, unit-tested rules in `services/chain_checks.py`).
Still open: binding every verification to the asset id, and a review of the rotation-verification endpoints.

## Tests (exact commands and actual results)
Run here (pytest stand-in; use `pytest` normally):
- `tests.test_chain_checks` → 20 passed; `tests.test_v1_recovery_receipt` → 4; `tests.test_abi_matches_contract` → 3;
  `tests.test_v1_readiness_policy` → 3
- Re-run: auth tokens 40, auth sessions 12, V2 crypto 51, V1 tree sharing 10 → all passed; V2 vectors up to date
- TypeScript: `tsc` + `node --test` on V2 (22) and receipt (3) → 25 passed (`npm run test:crypto`)
- `python -m compileall backend` OK; Recovery page syntax-checked with `tsc --noResolve` (syntax only)

**Not run:** `tests/test_recovery_cancellation_api.py` (17 tests), `tests/test_auth_api.py`, Foundry tests,
the Alembic migrations, `npm run build`.

## Known issues / security concerns
1. Trustee-initiated recovery has no frontend UI; it must not be described as complete.
2. The cancellation/trustee API tests, migrations and the frontend build are unexecuted.
3. Contracts are unchanged this phase; the owner remains one global address until contracts v2.
4. The V2 ristretto255 code is my own reference implementation. Your brief forbids hand-written cryptographic
   arithmetic without expert review, so it must be replaced by libsodium / `@noble/curves` (and `hpke-js`) before V2
   is anything more than a test oracle. Cross-checks are still pending.
5. V1 has two share formats without version labels (see baseline); Phase 3 must label them.
6. Indexer reconciliation reports database/chain mismatches but does not repair them.

## Needed before Phase 1 can close
Run `pytest backend/tests`, `forge test`, `alembic upgrade head`, `npm run build`; build the trustee request UI; then
check section 12 of the brief for V1.

## Files
Created: `services/chain_checks.py`, `crypto/recovery_receipt.py`, `lib/crypto/recoveryReceipt.ts`, migration `b2c3d4e5f6a7`,
`test-vectors/v1/recovery_receipt.json`, tests `test_chain_checks`, `test_v1_recovery_receipt`, `test_abi_matches_contract`,
`test_v1_readiness_policy`, `test_recovery_cancellation_api`, `tests/crypto-v1/receipt.test.ts`, this report.
Modified: `api/recovery.py`, `api/blockchain.py`, `api/recovery_packages.py`, `blockchain/client.py`, `services/recovery_readiness.py`,
`services/audit_log.py`, `models/recovery.py`, `schemas/recovery.py`, `pages/Recovery.tsx`, `tsconfig.crypto-test.json`, `package.json`.
