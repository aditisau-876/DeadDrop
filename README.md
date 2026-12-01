# DeadDrop

**Publicly Verifiable, Policy-Composable Emergency Recovery Protocol**

DeadDrop is an emergency recovery system for protecting sensitive digital assets when their owner becomes unavailable, loses access, or is otherwise unable to recover them independently.

Instead of relying on one person or one recovery key, DeadDrop distributes recovery capability among a set of trusted trustees. The owner defines a policy describing which combinations of trustees are allowed to authorize recovery. Recovery decisions are checked by a Solidity smart contract, while encrypted assets and encrypted trustee shares are coordinated by a FastAPI backend and a React frontend.

---

## Contents

- [What DeadDrop does](#what-deaddrop-does)
- [Core capabilities](#core-capabilities)
- [Architecture](#architecture)
- [Recovery lifecycle](#recovery-lifecycle)
- [Composable policy programs](#composable-policy-programs)
- [Cryptography and privacy model](#cryptography-and-privacy-model)
- [Technology stack](#technology-stack)
- [Repository structure](#repository-structure)
- [Requirements](#requirements)
- [Local development setup](#local-development-setup)
- [Deploy the contract to local Anvil](#deploy-the-contract-to-local-anvil)
- [Configure the backend and frontend](#configure-the-backend-and-frontend)
- [Tests and verification](#tests-and-verification)
- [Security considerations](#security-considerations)

---

## What DeadDrop does

DeadDrop lets an owner create a recovery policy, assign trustees, protect an asset, and define the authorization conditions under which that asset may be recovered.

A policy can express rules such as:

- Any 3 of 5 trustees may approve.
- Alice **AND** Bob must approve.
- (Alice **AND** Bob) **OR** (Carol **AND** Dave).
- (Alice **AND** Bob) **OR** (at least 2 of Carol, Dave, and Eve).

This is more flexible than a single flat threshold. The authorization rule is compiled into a deterministic policy program and registered on-chain. The smart contract evaluates trustee approvals against that program before allowing a recovery to execute.

DeadDrop is designed so that the blockchain provides publicly verifiable authorization evidence without storing the owner's plaintext asset or the trustees' plaintext shares.

## Core capabilities

### 1. Accounts, roles, and trustee management

- User registration and login.
- Role-based access for owners, trustees, and administrators.
- Trustee profiles with wallet addresses and public encryption keys.
- Policy ownership and trustee assignment.

### 2. Policy creation and registration

- Create policies and assign trustees.
- Store a human-readable policy expression and a structured policy tree.
- Validate nested `AND`, `OR`, and `THRESHOLD` rules.
- Compile a policy tree into deterministic postfix bytecode.
- Register the policy program on the DeadDrop smart contract through a connected browser wallet.
- Verify the mined transaction and compare its arguments and on-chain program hash with the backend's canonical registration payload.

### 3. Protected assets

- Protect an asset using client-side encryption.
- Create threshold shares for the recovery secret.
- Encrypt each trustee's share for that trustee.
- Store encrypted payloads and encrypted share envelopes in the backend.
- Track asset-specific share commitments and epochs.

### 4. Recovery requests and trustee approvals

- Create a recovery request against an active policy.
- Bind the request to the policy version and share epoch.
- Let trustees review requests and sign approvals.
- Use EIP-712 typed signatures to bind approvals to the recovery, policy, trustee, incident, version, epoch, chain, and contract.
- Verify approvals in the backend and submit the authorization evidence to the smart contract.
- Enforce the registered policy program on-chain.
- Apply the configured timelock and expiry rules.
- Record the recovery artifact hash on-chain after execution.

### 5. Share rotation

- Prepare new trustee shares and encrypted envelopes for a new epoch.
- Submit the new asset-specific commitments to the contract.
- Verify the exact successful mined transaction before finalizing the rotation in the database.
- Preserve previous encrypted share records for audit/history rather than silently replacing them.
- Reject stale epochs, skipped epochs, duplicate assets/trustees, incomplete asset sets, and invalid commitments.

### 6. Readiness, audit, and blockchain status

- Recovery readiness information.
- Audit log records for mutating API requests.
- Blockchain connection and contract status.
- Blockchain event indexing and reconciliation support.
- Recovery and rotation state tracking.

---

## Architecture

DeadDrop is split into three main applications:

| Layer | Technology | Responsibility |
|---|---|---|
| Frontend | React, TypeScript, Vite | User interface, wallet connection, client-side cryptographic operations, policy and recovery workflows |
| Backend | Python, FastAPI, SQLAlchemy, PostgreSQL | Authentication, policy and trustee coordination, encrypted-data metadata, lifecycle management, transaction verification |
| Smart contract | Solidity, Foundry, EVM | Policy registry, trustee authorization, approval evaluation, timelocks, recovery state, commitments, and share epochs |

### High-level architecture

```text
                 ┌──────────────────────────────┐
                 │         React UI             │
                 │  Owner / Trustee / Admin     │
                 └──────────────┬───────────────┘
                                │ HTTPS / JSON API
                                ▼
                 ┌──────────────────────────────┐
                 │       FastAPI Backend        │
                 │ Auth, policies, recovery,    │
                 │ encrypted records, audit,   │
                 │ blockchain verification     │
                 └───────┬──────────────┬───────┘
                         │              │
                         ▼              ▼
                ┌────────────────┐  ┌─────────────────┐
                │  PostgreSQL    │  │ EVM RPC         │
                │ Policies,      │  │ Anvil / testnet │
                │ users, metadata│  └────────┬────────┘
                │ encrypted data │           │
                └────────────────┘           ▼
                                   ┌─────────────────────┐
                                   │ DeadDrop.sol        │
                                   │ Policy programs,    │
                                   │ approvals, epochs,  │
                                   │ timelocks, hashes   │
                                   └─────────────────────┘
```

The frontend communicates with the backend for application data and uses a browser wallet (such as MetaMask) for user-approved blockchain transactions and typed-data signatures. The backend independently verifies transaction receipts, transaction arguments, configured chain ID, contract address, and relevant on-chain state.

---

## Recovery lifecycle

A typical recovery proceeds as follows:

1. **Create a policy:** The owner assigns trustees and defines a policy tree.
2. **Register the policy:** The backend compiles the policy tree. The owner connects the contract-owner wallet and submits the registration transaction. The backend verifies the exact mined transaction and stored program.
3. **Protect an asset:** The asset is encrypted on the client. Recovery shares are created and encrypted for their respective trustees. The backend stores only the encrypted material and required metadata.
4. **Request recovery:** An authorized user creates a recovery request with an incident description/hash and expiry.
5. **Collect trustee approvals:** Each trustee signs the request using the wallet registered to their trustee profile. The approval is bound to the policy version and epoch.
6. **Evaluate authorization:** The contract evaluates the approval set against the registered `AND` / `OR` / `THRESHOLD` program. Approvals from unrelated branches cannot be combined to satisfy an AND branch.
7. **Wait for the timelock:** The request cannot execute before its configured execution time and cannot execute after expiry.
8. **Execute and recover:** The contract records the execution and artifact hash. The authorized client-side recovery process uses the required trustee shares to reconstruct the recovery secret and decrypt the asset locally.

The smart contract does not receive the plaintext asset, AES key, or plaintext trustee shares.

---

## Composable policy programs

The backend validates a structured policy tree and compiles it into a deterministic postfix bytecode format. The contract validates the bytecode at registration and evaluates it against the approval state.

### Instruction format

| Opcode | Instruction | Bytes after opcode |
|---|---|---|
| `0x00` | `LEAF` | Trustee index |
| `0x01` | `AND` | Child count |
| `0x02` | `OR` | Child count |
| `0x03` | `THRESHOLD` | Threshold, then child count |

The compiler uses post-order traversal: child expressions are placed on the stack before their parent operator.

For example:

```text
(Alice AND Bob) OR (Carol AND Dave)
```

is represented by the byte sequence:

```text
00 00  00 01  01 02  00 02  00 03  01 02  02 02
```

The on-chain validator checks instruction completeness, supported opcodes, child counts, threshold ranges, trustee-index bounds, duplicate trustee references, and final stack shape. The current on-chain compiler contract supports up to 16 trustees and bounded program size.

The policy program hash is stored on-chain so that the registered authorization rule can be checked independently.

---

## Cryptography and privacy model

The repository contains cryptographic modules for asset encryption, threshold sharing, trustee-specific share encryption, commitments, and signed approvals.

### Asset encryption

- AES-256-GCM authenticated encryption.
- Fresh 96-bit nonce per encryption operation.
- Optional associated authenticated data (AAD).
- The asset plaintext and encryption key should remain on the client.

### Secret sharing

- Threshold-based Shamir-style secret sharing.
- A browser-compatible GF(256) share implementation is present for the current client flow.
- The current asset flow uses the `deaddrop-gf256-v1` share format.
- Share reconstruction should occur only in the authorized client context.

### Trustee share encryption

- X25519 ephemeral-static key agreement.
- HKDF-SHA256 key derivation.
- AES-256-GCM authenticated encryption of each trustee's share.
- Each envelope is bound to its policy ID, trustee ID, and share epoch.

A trustee's private encryption key must remain under that trustee's control. The corresponding public key can be registered with DeadDrop.

### Share commitments

- SHA-256 commitments bind a share to its policy, trustee, and epoch.
- Asset-specific commitments are recorded on-chain.
- The contract stores commitments, not plaintext shares.

### Trustee approvals

- EIP-712 typed-data signatures.
- The signature includes recovery ID, policy ID, trustee ID, incident hash, policy version, and policy epoch.
- The domain includes the chain ID and verifying contract address.
- The contract rejects duplicate approvals and approvals from wallets not assigned to the policy.

### What is stored on-chain?

The contract stores authorization and verification data, including:

- Policy hash, version, epoch, timelock, active state, and trustee registry.
- Compiled policy program and its hash.
- Asset identifiers/hashes and asset-scoped share commitments.
- Recovery state, approval state, execution timing, and recovery artifact hash.

The contract is not intended to store:

- Plaintext assets.
- AES encryption keys.
- Plaintext Shamir shares.
- Trustee private keys.
- Decrypted recovery material.

**Important:** These design goals do not replace an independent cryptographic audit. Verify the complete browser-to-backend-to-contract flow and ensure no secret material is accidentally logged, persisted, or transmitted before using real data.

---

## Technology stack

### Frontend

- React
- TypeScript
- Vite
- React Router
- TanStack Query
- Axios
- Zustand
- ethers.js
- wagmi / viem
- lucide-react

### Backend

- Python
- FastAPI
- Pydantic / pydantic-settings
- SQLAlchemy
- Alembic
- PostgreSQL / psycopg
- Web3.py
- cryptography
- shamir-mnemonic
- pytest

### Smart contracts and development

- Solidity `0.8.24`
- Foundry (`forge`, `anvil`)
- EVM-compatible local chain or test network
- EIP-712 typed-data signatures

---

## Repository structure

```text
DeadDrop/
├── backend/
│   ├── app/
│   │   ├── api/             # Auth, policies, trustees, assets, recovery, blockchain
│   │   ├── blockchain/      # Web3 client, event indexer, reconciliation
│   │   ├── core/            # Settings and authentication/security helpers
│   │   ├── crypto/          # Encryption, shares, envelopes, signatures, commitments
│   │   ├── db/              # SQLAlchemy database setup
│   │   ├── models/          # Database models
│   │   ├── schemas/         # API request/response schemas
│   │   └── services/        # Policy compiler, lifecycle, readiness, rotation
│   ├── alembic/             # Database migrations
│   ├── tests/               # Backend tests
│   ├── .env.example
│   └── run.py
│
├── contracts/
│   ├── src/
│   │   ├── DeadDrop.sol
│   │   └── PolicyProgram.sol
│   ├── script/
│   │   └── DeployDeadDrop.s.sol
│   ├── test/
│   │   ├── DeadDrop.t.sol
│   │   ├── DeadDropPolicyProgram.t.sol
│   │   └── DeadDropShareRotation.t.sol
│   ├── foundry.toml
│   └── anvil-state.json      # Local development state; preserve it
│
└── frontend/
    ├── src/
    │   ├── auth/
    │   ├── components/
    │   ├── features/
    │   ├── lib/
    │   │   └── crypto/
    │   ├── pages/
    │   └── store/
    ├── .env.example
    └── package.json
```

---

## Requirements

Install the following tools:

- Git
- Python 3.11 or a project-compatible Python version
- Node.js and npm
- PostgreSQL
- Foundry (for `forge` and `anvil`)
- MetaMask or another compatible injected browser wallet

The local blockchain configuration in the example environment uses chain ID `31337`.

---

## Local development setup

### 1. Clone the repository

```bash
git clone <YOUR_REPOSITORY_URL>
cd DeadDrop
```

If you already have the project locally, open a terminal in its root directory.

### 2. Configure PostgreSQL

Create a PostgreSQL database named `deaddrop` (or choose another name) and note its username and password.

The backend connection string follows this format:

```text
postgresql+psycopg://USERNAME:PASSWORD@localhost:5432/deaddrop
```

### 3. Configure and start the backend

From the project root:

```bash
cd backend
python -m venv .venv
```

Activate the environment.

Git Bash:

```bash
source .venv/Scripts/activate
```

PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Create the backend environment file:

```bash
cp .env.example .env
```

Edit `backend/.env` and set at least:

```env
APP_NAME=DeadDrop
APP_ENV=development
DEBUG=true

DATABASE_URL=postgresql+psycopg://USERNAME:PASSWORD@localhost:5432/deaddrop

BLOCKCHAIN_RPC_URL=http://127.0.0.1:8545
BLOCKCHAIN_CHAIN_ID=31337
BLOCKCHAIN_VERIFYING_CONTRACT_ADDRESS=0x0000000000000000000000000000000000000000

JWT_SECRET_KEY=replace-with-a-long-random-development-secret
ACCESS_TOKEN_EXPIRE_MINUTES=30
ALLOW_PUBLIC_REGISTRATION=true
```

The contract address is a placeholder until the updated contract is deployed. Replace it with the newly deployed address before using blockchain-backed workflows.

Run database migrations:

```bash
alembic upgrade head
```

Start the API:

```bash
python run.py
```

The API runs at:

```text
http://localhost:8000
```

FastAPI's interactive API documentation is available at:

```text
http://localhost:8000/docs
```

### 4. Configure and start the frontend

Open a second terminal:

```bash
cd frontend
npm install
cp .env.example .env
```

Set `frontend/.env`:

```env
VITE_API_BASE_URL=http://localhost:8000/api
VITE_CHAIN_ID=31337
VITE_CONTRACT_ADDRESS=0xYOUR_NEW_DEPLOYED_CONTRACT_ADDRESS
```

Start Vite:

```bash
npm run dev
```

The frontend normally runs at:

```text
http://localhost:5173
```

The wallet must be connected to the same chain ID configured for the backend and contract.

---

## Deploy the contract to local Anvil

### Preserve and load the saved development state

The repository includes `contracts/anvil-state.json` for local development. If you want to retain the saved local accounts, balances, and previous deployments, back up and load your existing local state.

Do not replace your current state file with a potentially older copy from an archive.

From Git Bash:

```bash
cd contracts
cp anvil-state.json anvil-state.backup.json
anvil --load-state ./anvil-state.json --state ./anvil-state.json --chain-id 31337
```

Keep Anvil running in this terminal.

Loading a saved state restores the old chain state; it does **not** upgrade an already deployed contract when Solidity source code changes. The updated `DeadDrop.sol` must be deployed as a new contract instance. The new instance has a new address and starts with fresh contract storage. Existing policy records on the old contract are not automatically migrated.

If you need a clean test chain, use a separate state filename rather than deleting the saved state.

### Deploy the updated contract

Use a private key printed by your local Anvil instance. For example, use the first local development account's private key. Never use a real wallet key or a production key for this step.

In a second Git Bash terminal:

```bash
cd /d/Projects/DeadDrop/contracts
export DEPLOYER_PRIVATE_KEY=0xYOUR_LOCAL_ANVIL_PRIVATE_KEY

forge script script/DeployDeadDrop.s.sol:DeployDeadDrop \
  --rpc-url http://127.0.0.1:8545 \
  --broadcast
```

Copy the newly deployed contract address from the Foundry output.

Update `BLOCKCHAIN_VERIFYING_CONTRACT_ADDRESS` in `backend/.env` and `VITE_CONTRACT_ADDRESS` in `frontend/.env` with that new address. Keep `BLOCKCHAIN_CHAIN_ID` and `VITE_CHAIN_ID` set to `31337` for local Anvil.

Because the new contract has empty storage, register the required policies again on the new contract. Do not assume old on-chain registrations have been carried over.

---

## Tests and verification

### Smart contracts

From `contracts/`:

```bash
forge fmt
forge build
forge test --match-path test/DeadDropPolicyProgram.t.sol -vvv
forge test -vvv
```

The latest user-reported local run completed successfully:

- Policy-program suite: 11 passed.
- Security/state-machine suite: 14 passed.
- Share-rotation suite: 10 passed.
- **Total: 35 passed, 0 failed.**

Foundry also reported lint warnings (for example, loop `require` checks, timestamp comparisons, and checked type casts). These did not fail compilation or tests, but should be reviewed before production deployment.

### Backend

With the backend virtual environment active and `.env` configured:

```bash
cd backend
python -m pytest -q
```

### Frontend

```bash
cd frontend
npm install
npm run build
```

A successful frontend production build runs the TypeScript build and Vite build.

### End-to-end test checklist

After deploying the updated contract and configuring both applications, verify:

- [ ] Owner can create a policy with a nested policy tree.
- [ ] The policy compiler output matches the bytecode registered on-chain.
- [ ] The backend verifies the exact policy registration transaction.
- [ ] The policy program hash read from the contract matches the expected hash.
- [ ] Owner can protect an asset and store encrypted trustee envelopes.
- [ ] A recovery request is registered against the correct policy version and epoch.
- [ ] Trustee wallets can sign approvals with the expected EIP-712 domain.
- [ ] An AND branch cannot be satisfied by mixing approvals from separate branches.
- [ ] OR and threshold branches behave as expected.
- [ ] The contract rejects duplicate and unassigned trustee approvals.
- [ ] Recovery cannot execute before the timelock or after expiry.
- [ ] Recovery execution and artifact hash are verified by the backend.
- [ ] Share rotation updates all expected asset commitments and epochs.
- [ ] A failed or mismatched rotation transaction does not mutate the database.
- [ ] Browser-side recovery reconstructs and decrypts the asset without sending plaintext secrets to the backend.

---

## Security considerations

DeadDrop handles high-value recovery material. Treat this repository as an MVP until the following are complete:

1. **Independent security review:** Audit Solidity authorization, policy-program parsing/evaluation, EIP-712 signing, backend authorization, and browser cryptography.
2. **Cryptographic review:** Verify the exact share format used by the browser and backend, reconstruction correctness, commitment semantics, key derivation, nonce handling, and envelope validation.
3. **Key custody:** Define secure trustee private-key generation, backup, rotation, revocation, and recovery procedures. Do not store trustee private keys in the backend.
4. **Production configuration:** Use HTTPS, production database credentials, strong JWT secrets, restricted CORS origins, secure cookie/token handling, rate limiting, and managed secrets.
5. **Database operations:** Configure backups, migrations, retention, access controls, and recovery procedures.
6. **Blockchain operations:** Verify chain ID and contract address, use a reviewed deployment process, monitor events, handle reorgs, and protect the contract owner account.
7. **Operational testing:** Test failure, timeout, duplicate transaction, stale epoch, expired request, lost trustee, and partial network outage scenarios.
8. **Deployment rehearsal:** Run the complete workflow on a public test network before any production deployment.

Never commit `.env` files, private keys, seed phrases, or plaintext recovery material. Use only local Anvil keys for local development.

---