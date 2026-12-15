# Phase 1 security review (V1)

Status of each item: **Fixed** (changed and covered by a test that was executed), **Fixed - test unrun** (changed; the test
needs the full stack), **Documented** (not changed on purpose) or **Open**. "Executed" means run in the authoring environment;
nothing here has been independently reviewed.

## 1. Asset-ID binding (creation -> registration -> execution -> share release)
* Creation: the backend computes `incident = "dd1-incident:" + SHA-256(recovery, asset, policy, version, epoch, nonce)`; the
  client supplies only a nonce. **Fixed** (12 executed tests on the commitment).
* Registration: the stored commitment is recomputed and the asset must belong to the policy at the recovery's epoch.
  **Fixed - test unrun** (API); static guard executed.
* Execution payload and verification: same checks plus database status. **Fixed - test unrun**; static guard executed.
* Share release: a recovery bound to asset X releases nothing for asset Y. **Fixed - test unrun**; static guard executed.
* **Residual:** the contract authorises per policy and has no asset field, so asset scoping is a *backend* rule. A backend that
  is compromised or buggy could release another asset's shares of the same policy. Closing this needs a contract change (Phase 6).
  Legacy recoveries (no nonce) remain policy-level by design.

## 2. Transaction sender, chain id, contract address
Every verification function is covered by `test_verification_paths_static.py` (executed): contract (`to` equals the configured
address), chain id (when the transaction carries one), sender (owner-only functions: owner; recovery request: initiating party;
cancellation: on-chain requester or owner; execution: requester, owner or policy trustee). **Fixed.** The rules themselves are
unit-tested (20 executed tests); the endpoints are not (API tests unrun).
* **Open:** no confirmation depth is required, so a chain reorganisation after verification can leave the database ahead of the chain.
  Recommended: a configurable minimum confirmation count (1 locally, 12+ on public networks) plus periodic reconciliation.

## 3. Rotation verification and reconciliation
Finalisation previously checked arguments, epochs, asset ids, wallets, commitments and policy version, but **not the sender or chain id**;
both were added (owner sender, chain id). Failed-rotation reconciliation already required the owner sender; chain id was added.
Contract address, asset ids, policy version and epoch were already checked. **Fixed - test unrun.** Rotation now also preserves each
asset's share format (executed tests).

## 4. Cancellation versus concurrent share release
* A database cancellation and a release for the same recovery are serialised by `SELECT ... FOR UPDATE` on the recovery row
  (PostgreSQL). **Fixed - test unrun** (cannot be exercised on SQLite).
* A database-only cancellation of an on-chain recovery is refused; chain state is read on every release, so an on-chain cancellation
  blocks later releases immediately. **Fixed.**
* **Inherent window (documented):** a release already in flight when an on-chain cancellation is mined cannot be recalled; a share that was
  returned stays returned. The timelock is the real protection: the owner can cancel only inside it (by contract design).
* Verification endpoints now refuse to flip a recovery the database has closed (CANCELLED/EXPIRED/EXECUTED). **Fixed - test unrun.**

## 5. Replay protection and receipt key handling
* Approvals are EIP-712 signatures bound to chain, contract, recovery, trustee, policy version and epoch; release challenges are single-use nonces.
  Existing behaviour, reviewed, unchanged.
* Receipt: HKDF sub-key from the recovered key, plaintext never hashed, bound to recovery, asset, policy, epoch, **chain id and contract address**;
  fixed-size MAC that contains no context; Python and TypeScript agree on 8 vectors; 16 executed tests. It is **client-reported key confirmation, not
  proof of decryption.**
* Key handling: the recovered AES key lives only in the tab's memory (never `localStorage`/`sessionStorage`/IndexedDB) until the tab is closed or
  the page reloads. Residual: any script running in the page (XSS) could read it; deploy with a strict CSP.

## 6. Database / blockchain inconsistencies
| Situation | Behaviour |
|---|---|
| Transaction mined, verify call never made | chain is read at release time; execution verify is idempotent |
| Chain `CANCELLED`, database pending | reconciled on the next release/cancel call; reconciliation job still only *reports* |
| Database cancelled before any on-chain request, request mined later | database status gates release and verification (guards added) |
| Rotation mined, finalise not called | release compares chain policy epoch with the recovery's epoch and refuses; rotation-attempt reconciliation exists |
| Chain reorganisation | **Open** (see 2) |

## 7. V1 envelope context omits the asset id - proposal (NOT implemented)
Current: HKDF info/AAD bind policy, trustee and epoch. A writer to the database could swap two envelopes of the same trustee,
policy and epoch between assets; the trustee would decrypt the *other* asset's share (no confidentiality loss - the backend already holds every
envelope - but an integrity/availability and confusion risk).
**Backward-compatible plan:** add `"ctx":2` to new envelopes; the decrypt path reads `ctx` and uses the current context when it is absent
(so every existing asset and the frozen fixtures keep working) and `…|asset:<id>` when it is 2. This needs the asset id *before* encryption:
add `POST /api/assets/reserve-id` (single-use id bound to the user, 10 minute expiry) and let `protect` accept it. Rotation keeps the
asset's `ctx`; upgrading an old asset is an explicit owner action (re-envelope with the recovered key), never automatic. Required tests: both
contexts open, cross-context and cross-asset substitution fail, original-release fixtures still pass. Store `envelope_ctx` per asset together
with the Phase 3 format/suite metadata.

## 8. Share commitment integrity and limits
Commitment = SHA-256 over `policy|trustee|epoch|share` (domain-prefixed text). Limits: no asset id; delimiter-joined (safe only because ids are
random URL-safe tokens); only verifiable by whoever decrypts the share (the backend cannot check it); and it is **not verifiable secret sharing** -
it cannot show that all shares come from one polynomial, so a faulty or malicious dealer is detected only at recovery. On-chain commitments
are the same value per wallet.
**Backward-compatible plan:** add `commitment_v2 = SHA-256(length-prefixed("DeadDrop/v1.1/share-commitment", asset, policy, trustee, epoch, share))`
in a new nullable column, verified when the envelope is `ctx:2`; keep the on-chain value unchanged until a new contract version. Add an optional
owner-side consistency self-test at creation (reconstruct from every minimal qualified set before the key is discarded). True verifiability is the
Phase 4 V2 suite, not a V1 patch.

## 9. Other findings
* The Python `decrypt_share` trusts the context inside the envelope; only the browser enforces the expected policy/trustee/epoch. The backend never
  decrypts shares, so this is documented, not changed.
* Frontend role gating is a convenience; every endpoint enforces roles server-side (reviewed for the endpoints changed here).
