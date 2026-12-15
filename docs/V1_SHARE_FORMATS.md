# V1 share formats: identification, compatibility and recovery

V1 currently contains **two active share formats** and one legacy backend-only representation. Formal suite and
format versioning (asset-level metadata) is Phase 3; this document records the actual behaviour today.

| Format | Where created | Wire form (inside the encrypted envelope) | Status |
|---|---|---|---|
| **flat** Shamir | browser, `lib/crypto/recovery.ts` | `{"scheme":"deaddrop-gf256-v1","x":<1..n>,"y":"<base64>"}` | active; every pre-existing asset |
| **tree** (policy-bound) | browser, `lib/crypto/policySharing.ts`; Python mirror `app/crypto/policy_sharing.py` | `{"scheme":"deaddrop-tree-v1","trustee_id":"…","tree":"<sha256 of canonical tree>","y":"<base64>"}` | active; new assets whose policy has a tree |
| SLIP-39 mnemonic | Python only, `app/crypto/secret_sharing.py` (`shamir_mnemonic`) | mnemonic words | legacy backend reference code; **no API route uses it**; kept, not integrated |

## How an asset identifies its format today
There is **no asset-level column**. The format is carried by the `scheme` field of each share, which is inside the
trustee's HPKE-less X25519/AES-GCM envelope and therefore visible only after the trustee decrypts it. The asset row
has only `threshold` (flat: the Shamir threshold; tree: the smallest authorised set, a display value) and `epoch`.

Consequences, stated plainly:
- the backend cannot tell which format an asset uses; only a client holding decrypted shares can;
- the recovery page decides per recovery: if **every** collected share is `deaddrop-tree-v1` and the policy tree is
  known, it reconstructs by policy; otherwise it uses the flat path. Mixed sets are never combined (tests below);
- both formats keep the same envelope, commitment (`SHA-256` over policy, trustee, epoch and the share) and AES-256-GCM
  asset encryption, so recovery of either is independent of the other.

## Rotation behaviour (changed in this phase)
Rotation used to convert a flat asset to the tree format whenever its policy had a tree (a silent format change).
It now **preserves** each asset's format: the recovery page records the format of every recovered asset in the in-memory
key vault, and rotation refuses to proceed if a format is unknown (re-recover first). Flat assets stay flat; tree assets
stay tree. Nothing converts between formats; any future conversion must be an explicit, verified migration (Phase 5+).

## Evidence that both formats stay recoverable (all executed)
- `frontend/tests/crypto-v1/v1.test.ts` (10): both formats end to end, tampering, below-threshold, duplicates, mixed formats.
- `frontend/tests/crypto-v1/fixtures.test.ts` (3): **frozen** assets (`test-vectors/v1/legacy_flat_asset.json`,
  `tree_asset.json`) must stay recoverable by future code; Python-created tree shares reconstruct in TypeScript.
- `frontend/tests/crypto-v1/rotation.test.ts` (2): rotation keeps format and key, advances the epoch, rejects old/mixed epochs.
- `backend/tests/test_v1_cross_language.py` (4): TypeScript-created envelopes decrypt in Python, commitments are identical,
  the flat asset is recovered by an independent Python GF(256) implementation, the tree asset by `policy_sharing.py`.
- `backend/tests/test_policy_sharing.py` (10): exhaustive subsets for the Python tree format.

## Limits of the compatibility fixtures (read before trusting them)
* `original_release_flat_asset.json` was produced by the **unmodified `recovery.ts` from the first uploaded project** (md5 recorded in the file):
  genuinely older code. It proves the *flat* format created by the original release is still recoverable by current code (TypeScript and an
  independent Python implementation, both executed).
* `legacy_flat_asset.json` and `tree_asset.json` were produced by the **current** code at the time they were frozen. They guard against *future*
  regressions; they cannot prove compatibility with older releases.
* **No released version ever produced `deaddrop-tree-v1`**: the tree format was introduced during this review, so no older tree fixture can exist. Its
  compatibility evidence is the Python implementation (written independently of the TypeScript one) reconstructing TypeScript-created shares and vice versa.
* The fixtures contain throw-away keys only. They do not cover assets created by any other fork of the code, nor database rows (no real stored asset was available).

## Known V1 limitations (documented, not changed)
- The envelope key derivation context is `policy:trustee:epoch` and does not include the asset id; the asset AAD
  includes policy and epoch but not the asset id.
- Share commitments are plain SHA-256 (no verifiable secret sharing): a corrupted share is detected at use, not at distribution.
- Identifiers are joined with `:` / `|` in contexts; this is safe only because identifiers are URL-safe random tokens.
- Flat and tree formats are not labelled at asset level (Phase 3).
