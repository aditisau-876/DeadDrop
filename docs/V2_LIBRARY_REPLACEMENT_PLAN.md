# V2: replacing the hand-written cryptographic arithmetic

Status: **V2 is experimental and is NOT integrated.** `backend/app/crypto/v2` and `frontend/src/lib/crypto/v2` contain
hand-written ristretto255 and an HPKE reference. They are kept only as test/reference oracles. A test
(`backend/tests/test_v2_not_wired_into_application.py`) fails if any application module imports them.

## Required before any V2 integration (Phase 4/5)
1. **ristretto255:** use libsodium (`crypto_core_ristretto255_*` via PyNaCl, if the pinned version exposes it) in Python and
   `@noble/curves` (ristretto255) in TypeScript. Confirm APIs, versions, licences and maintenance status in a networked
   environment; **I could not check any of them here** (no network), so nothing in this repository claims they work.
2. **HPKE:** `hpke-js` in TypeScript; in Python an established implementation (`pyhpke`, or `cryptography`'s HPKE where the
   pinned version supports AAD; the version available here exposes no AAD parameter).
3. **Cross-checks:** run the existing shared vectors (`test-vectors/v2/vectors.json`) against the replacement
   implementations; add RFC 9496 and RFC 9180 test vectors from the RFC text; keep the reference code as an oracle only.
4. **Review:** independent cryptographic review of the Pedersen-over-policy-tree construction, refresh and redistribution,
   and the ristretto255 / HPKE integration, before V2 is offered to users.

## What the reference oracles already show (not a substitute for the above)
RFC 9496 base-point multiples and the RFC hash-to-group vector, and the RFC 9180 A.1.1 vector, are reproduced; the HPKE
reference interoperates with `cryptography`'s HPKE. These checks use values I reproduced from the RFCs and must be re-verified
against the published documents.
