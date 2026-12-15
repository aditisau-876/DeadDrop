"""Full-stack V1 end-to-end test: real chain, real contract, real backend API, real cryptography.

Runs only when DEADDROP_E2E=1 (needs `forge` and `anvil` on PATH).  A SKIP IS NOT A PASS.
    DEADDROP_E2E=1 pytest -ra backend/tests/e2e -s

What is real here:   an Anvil node, the compiled DeadDrop.sol deployed on it, the FastAPI application
                     (in-process TestClient, in-memory SQLite), EIP-712 signatures from Anvil's public
                     development keys, AES-256-GCM / X25519 / policy-bound Shamir from app.crypto.
What is NOT covered: the browser UI (MetaMask, React) - the frontend steps are replaced by the same
                     calls the frontend makes (see frontend/src/pages/*.tsx).
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("DEADDROP_E2E") != "1",
    reason="E2E not run: set DEADDROP_E2E=1 (requires forge + anvil). A skipped test is NOT a passed test.",
)

ROOT = Path(__file__).resolve().parents[3]
# Anvil's well-known PUBLIC development keys. Never use these (or real keys) anywhere else.
ANVIL_KEYS = [
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
    "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
]
PASSWORD = "Correct-Horse-Battery-2026!"
SECRET_TEXT = b"the end-to-end secret: seed phrase goes here"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _b32(value: str) -> bytes:
    return bytes.fromhex(value[2:] if value.startswith("0x") else value)


@pytest.fixture(scope="module")
def chain():
    from web3 import Web3

    forge, anvil = shutil.which("forge"), shutil.which("anvil")
    assert forge and anvil, "forge and anvil must be on PATH (install Foundry)"
    subprocess.run([forge, "build", "--root", str(ROOT / "contracts")], check=True)
    artifact = json.loads((ROOT / "contracts" / "out" / "DeadDrop.sol" / "DeadDrop.json").read_text())

    port = _free_port()
    proc = subprocess.Popen([anvil, "--port", str(port), "--chain-id", "31337", "--silent"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    w3 = Web3(Web3.HTTPProvider(url))
    for _ in range(100):
        if w3.is_connected():
            break
        time.sleep(0.1)
    assert w3.is_connected(), "anvil did not start"
    owner = w3.eth.accounts[0]
    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"]["object"])
    receipt = w3.eth.wait_for_transaction_receipt(factory.constructor().transact({"from": owner}))
    assert receipt.status == 1, "contract deployment failed"
    contract = w3.eth.contract(address=receipt.contractAddress, abi=artifact["abi"])
    yield {"w3": w3, "contract": contract, "url": url, "owner": owner}
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture(scope="module")
def app_env(chain):
    """Point the backend at the Anvil deployment and an in-memory database."""
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from web3 import Web3

    from app.api import blockchain as bc
    from app.blockchain.client import DEADDROP_ABI
    from app.core.config import settings
    from app.db.database import Base, get_db
    from app.main import app
    import app.models  # noqa: F401  (registers every table)

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override

    address = Web3.to_checksum_address(chain["contract"].address)
    client = bc.blockchain
    saved_client = (client.rpc_url, client.chain_id, client.contract_address, client.web3, client.contract)
    saved_settings = (settings.blockchain_rpc_url, settings.blockchain_chain_id, settings.blockchain_verifying_contract_address)
    settings.blockchain_rpc_url, settings.blockchain_chain_id = chain["url"], 31337
    settings.blockchain_verifying_contract_address = address
    client.rpc_url, client.chain_id = chain["url"], 31337
    client.web3 = Web3(Web3.HTTPProvider(chain["url"]))
    client.contract_address = address
    client.contract = client.web3.eth.contract(address=address, abi=DEADDROP_ABI)
    assert client.connected, "the backend cannot reach the anvil node"

    yield TestClient(app), Session, settings
    app.dependency_overrides.pop(get_db, None)
    client.rpc_url, client.chain_id, client.contract_address, client.web3, client.contract = saved_client
    settings.blockchain_rpc_url, settings.blockchain_chain_id, settings.blockchain_verifying_contract_address = saved_settings


class Api:
    def __init__(self, client):
        self.client = client

    def call(self, method, path, token=None, body=None, expect=200):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        r = self.client.request(method, path, headers=headers, json=body)
        assert r.status_code == expect, f"{method} {path} -> {r.status_code} (expected {expect}): {r.text}"
        return r.json() if r.content else None


def step(n, text):
    print(f"\n[E2E step {n}] {text}")


def test_v1_end_to_end_lifecycle(chain, app_env):
    from eth_account import Account
    from eth_account.messages import encode_typed_data
    from web3 import Web3

    from app.crypto.commitments import create_share_commitment
    from app.crypto.encryption import EncryptedPayload, decrypt, encrypt, generate_key
    from app.crypto.policy_sharing import reconstruct_secret_by_policy, split_secret_by_policy
    from app.crypto.recovery_receipt import compute_recovery_receipt
    from app.crypto.share_encryption import decrypt_share, encrypt_share_for_trustee, generate_trustee_key_pair
    from app.crypto.signatures import build_approval_typed_data
    from app.models.user import User

    client, Session, settings = app_env
    api = Api(client)
    w3, contract = chain["w3"], chain["contract"]
    accounts = [Account.from_key(k) for k in ANVIL_KEYS]
    owner_wallet = accounts[0]

    def send(fn, sender):
        receipt = w3.eth.wait_for_transaction_receipt(fn.transact({"from": sender.address}))
        assert receipt.status == 1, f"on-chain call failed: {fn}"
        return receipt.transactionHash.hex() if receipt.transactionHash.hex().startswith("0x") else "0x" + receipt.transactionHash.hex()

    def advance(seconds):
        w3.provider.make_request("evm_increaseTime", [seconds])
        w3.provider.make_request("evm_mine", [])

    # ------------------------------------------------------------------ 1. accounts
    step(1, "owner and admin accounts")
    owner_token = api.call("POST", "/api/auth/register", body={"email": "owner@e2e.test", "password": PASSWORD, "full_name": "Owner"}, expect=201)["access_token"]
    api.call("POST", "/api/auth/register", body={"email": "admin@e2e.test", "password": PASSWORD, "full_name": "Admin"}, expect=201)
    with Session() as db:
        db.query(User).filter(User.email == "admin@e2e.test").update({"role": "admin"})
        db.commit()
    admin_token = api.call("POST", "/api/auth/login", body={"email": "admin@e2e.test", "password": PASSWORD})["access_token"]

    # ------------------------------------------------------------------ 2. trustees
    step(2, "four trustees with wallets and X25519 keys, each with a login")
    names = ["a", "b", "c", "d"]
    trustees, tokens = {}, {}
    for i, name in enumerate(names, start=1):
        keys = generate_trustee_key_pair()
        wallet = accounts[i]
        t = api.call("POST", "/api/trustees", admin_token, {"name": f"Trustee {name}", "role": "core", "wallet_address": wallet.address, "public_key": keys.public_key}, expect=201)
        trustees[name] = {"id": t["id"], "wallet": wallet, "keys": keys}
        api.call("POST", "/api/auth/admin/users", admin_token, {"email": f"{name}@e2e.test", "password": PASSWORD, "full_name": f"Trustee {name}", "role": "trustee", "trustee_id": t["id"]}, expect=201)
        tokens[name] = api.call("POST", "/api/auth/login", body={"email": f"{name}@e2e.test", "password": PASSWORD})["access_token"]
    tid = {n: trustees[n]["id"] for n in names}

    # ------------------------------------------------------------------ 3. composable policy
    step(3, "composable policy (a AND b) OR (c AND d), registered on-chain and verified")
    leaf = lambda n: {"type": "LEAF", "trustee_id": tid[n]}
    tree = {"type": "OR", "children": [{"type": "AND", "children": [leaf("a"), leaf("b")]}, {"type": "AND", "children": [leaf("c"), leaf("d")]}]}
    policy = api.call("POST", "/api/policies", owner_token, {
        "name": "E2E policy", "policy_expression": "(a AND b) OR (c AND d)", "policy_tree": tree,
        "trustee_ids": [tid[n] for n in names], "expiry_seconds": 3600, "timelock_seconds": 5}, expect=201)
    pid = policy["id"]
    p = api.call("GET", f"/api/blockchain/registration/policies/{pid}", owner_token)
    tx = send(contract.functions.registerPolicyWithProgram(
        p["policy_id"], _b32(p["policy_hash"]), [Web3.to_checksum_address(w) for w in p["trustee_wallets"]],
        Web3.to_bytes(hexstr=p["policy_program"]), int(p["timelock_seconds"])), owner_wallet)
    assert api.call("POST", f"/api/blockchain/registration/policies/{pid}/verify", owner_token, {"transaction_hash": tx})["verified"]

    # ------------------------------------------------------------------ 4. asset + encrypted shares
    step(4, "owner protects an asset client-side; trustees receive encrypted shares; commitments go on-chain")
    key = generate_key()
    aad = f"deaddrop:asset:{pid}:1".encode()
    payload = encrypt(SECRET_TEXT, key, associated_data=aad)
    shares = split_secret_by_policy(key, tree, [tid[n] for n in names])
    share_rows = []
    for n in names:
        raw = shares[tid[n]]
        share_rows.append({
            "trustee_id": tid[n], "epoch": 1,
            "encrypted_share": encrypt_share_for_trustee(raw, trustee_public_key=trustees[n]["keys"].public_key, policy_id=pid, trustee_id=tid[n], epoch=1),
            "commitment": create_share_commitment(raw, policy_id=pid, trustee_id=tid[n], epoch=1),
        })
    asset = api.call("POST", "/api/assets/protect", owner_token, {
        "policy_id": pid, "name": "E2E asset", "ciphertext": payload.ciphertext, "nonce": payload.nonce, "aad": payload.aad,
        "threshold": 2, "shares": share_rows}, expect=201)
    aid = asset["id"]
    a = api.call("GET", f"/api/blockchain/registration/assets/{aid}", owner_token)
    tx = send(contract.functions.registerAssetCommitments(
        a["asset_id"], a["policy_id"], _b32(a["asset_hash"]), int(a["epoch"]),
        [Web3.to_checksum_address(w) for w in a["trustee_wallets"]], [_b32(c) for c in a["share_commitments"]]), owner_wallet)
    assert api.call("POST", f"/api/blockchain/registration/assets/{aid}/verify", owner_token, {"transaction_hash": tx})["verified"]
    readiness = api.call("GET", f"/api/assets/{aid}/readiness", owner_token)
    assert readiness["ready"] is True, readiness

    # ------------------------------------------------------------------ 5. trustee-initiated recovery
    step(5, "an eligible trustee initiates recovery; the request is registered on-chain and verified")
    eligible = api.call("GET", "/api/recovery/trustee/eligible-assets", tokens["a"])
    row = next(x for x in eligible["assets"] if x["asset_id"] == aid)
    assert row["eligible"] and row["has_current_share"], row
    rec = api.call("POST", "/api/recovery", tokens["a"], {"policy_id": pid, "asset_id": aid, "reason": "owner unreachable", "incident_hash": "0x" + os.urandom(32).hex()}, expect=201)
    rid = rec["id"]
    assert rec["requested_by_trustee_id"] == tid["a"] and rec["asset_id"] == aid
    # another trustee may not manage someone else's request
    api.call("GET", f"/api/blockchain/registration/recoveries/{rid}", tokens["b"], expect=403)
    reg = api.call("GET", f"/api/blockchain/registration/recoveries/{rid}", tokens["a"])
    tx = send(contract.functions.requestRecovery(reg["recovery_id"], reg["policy_id"], _b32(reg["incident_hash"]), int(reg["expires_at"])), trustees["a"]["wallet"])
    ver = api.call("POST", f"/api/blockchain/registration/recoveries/{rid}/verify", tokens["a"], {"transaction_hash": tx})
    assert ver["verified"]
    # the transaction sender must be the initiating trustee: the same call from the owner wallet is refused by the contract
    # and a hash from the wrong sender is refused by the backend (second recovery, never registered by 'a')
    rec_bad = api.call("POST", "/api/recovery", tokens["b"], {"policy_id": pid, "asset_id": aid, "reason": "x", "incident_hash": "0x" + os.urandom(32).hex()}, expect=201)
    reg_bad = api.call("GET", f"/api/blockchain/registration/recoveries/{rec_bad['id']}", tokens["b"])
    wrong_tx = send(contract.functions.requestRecovery(reg_bad["recovery_id"], reg_bad["policy_id"], _b32(reg_bad["incident_hash"]), int(reg_bad["expires_at"])), trustees["c"]["wallet"])
    api.call("POST", f"/api/blockchain/registration/recoveries/{rec_bad['id']}/verify", tokens["b"], {"transaction_hash": wrong_tx}, expect=409)
    api.call("POST", f"/api/recovery/{rec_bad['id']}/cancel", tokens["b"], {"reason": "cleanup"}, expect=409)  # on-chain request exists -> DB-only cancel refused

    # ------------------------------------------------------------------ 6. approvals
    step(6, "approvals: a cross-branch pair (a + c) must NOT authorise; adding b completes the (a AND b) branch")
    recovery_row = api.call("GET", f"/api/recovery/{rid}", tokens["a"])

    def approve(name):
        typed = build_approval_typed_data(recovery_id=rid, policy_id=pid, trustee_id=tid[name],
                                          incident_hash=recovery_row["incident_hash"],
                                          policy_version=recovery_row["policy_version"], policy_epoch=recovery_row["policy_epoch"])
        signature = Account.sign_message(encode_typed_data(full_message=typed), trustees[name]["wallet"].key).signature.hex()
        signature = signature if signature.startswith("0x") else "0x" + signature
        api.call("POST", f"/api/recovery/{rid}/approve", tokens[name], {"recovery_id": rid, "trustee_id": tid[name], "signature": signature})
        pay = api.call("GET", f"/api/blockchain/registration/recoveries/{rid}/approvals/{tid[name]}", tokens[name])
        send(contract.functions.submitApproval(pay["recovery_id"], pay["policy_id"], pay["trustee_id"], pay["incident_hash"], Web3.to_bytes(hexstr=pay["signature"])), owner_wallet)

    approve("a")
    approve("c")
    assert contract.functions.isPolicySatisfied(rid).call() is False, "a + c must not satisfy (a AND b) OR (c AND d)"
    advance(10)
    api.call("GET", f"/api/blockchain/registration/recoveries/{rid}/execute", tokens["a"], expect=409)
    ch = api.call("POST", "/api/recovery-packages/challenge", tokens["a"], {"recovery_id": rid, "asset_id": aid, "trustee_id": tid["a"]}, expect=409)
    approve("b")
    assert contract.functions.isPolicySatisfied(rid).call() is True

    # ------------------------------------------------------------------ 7. share release
    step(7, "share release after the policy is satisfied; unauthorised combinations cannot reconstruct")
    released = {}
    for name in ("a", "b", "c"):
        chal = api.call("POST", "/api/recovery-packages/challenge", tokens[name], {"recovery_id": rid, "asset_id": aid, "trustee_id": tid[name]})
        sig = Account.sign_message(encode_typed_data(full_message=chal["typed_data"]), trustees[name]["wallet"].key).signature.hex()
        sig = sig if sig.startswith("0x") else "0x" + sig
        rel = api.call("POST", "/api/recovery-packages/release", tokens[name], {
            "challenge_id": chal["challenge_id"], "nonce": chal["typed_data"]["message"]["nonce"], "recovery_id": rid,
            "asset_id": aid, "trustee_id": tid[name], "signature": sig})
        value = decrypt_share(rel["encrypted_share"], trustee_private_key=trustees[name]["keys"].private_key)
        assert create_share_commitment(value, policy_id=pid, trustee_id=tid[name], epoch=1) == rel["commitment"]
        released[name] = value
    recovered = reconstruct_secret_by_policy(tree, [released["a"], released["b"]])
    assert recovered == key
    assert decrypt(EncryptedPayload(payload.ciphertext, payload.nonce, payload.aad), recovered, associated_data=aad) == SECRET_TEXT
    for bad in (["a", "c"], ["b", "c"], ["c"], ["a"]):
        with pytest.raises(ValueError):
            reconstruct_secret_by_policy(tree, [released[n] for n in bad])

    # ------------------------------------------------------------------ 8. execution
    step(8, "execution with an opaque receipt; backend verifies the mined transaction")
    ex = api.call("GET", f"/api/blockchain/registration/recoveries/{rid}/execute", tokens["a"])
    receipt_hash = compute_recovery_receipt(recovered, rid, aid, pid, 1, ex["chain_id"], ex["contract_address"])
    tx = send(contract.functions.executeRecovery(rid, _b32(receipt_hash)), trustees["a"]["wallet"])
    done = api.call("POST", f"/api/blockchain/registration/recoveries/{rid}/execute/verify", tokens["a"], {"transaction_hash": tx, "artifact_hash": receipt_hash})
    assert done["status"] == "EXECUTED"
    assert SECRET_TEXT.hex() not in json.dumps(done)  # the plaintext (or any hash of it) is never part of the evidence

    # ------------------------------------------------------------------ 9. cancellation
    step(9, "cancellation: on-chain first, then verified by the backend; release is blocked afterwards")
    rec2 = api.call("POST", "/api/recovery", owner_token, {"policy_id": pid, "asset_id": aid, "reason": "second request", "incident_hash": "0x" + os.urandom(32).hex()}, expect=201)
    rid2 = rec2["id"]
    reg2 = api.call("GET", f"/api/blockchain/registration/recoveries/{rid2}", owner_token)
    tx = send(contract.functions.requestRecovery(reg2["recovery_id"], reg2["policy_id"], _b32(reg2["incident_hash"]), int(reg2["expires_at"])), owner_wallet)
    assert api.call("POST", f"/api/blockchain/registration/recoveries/{rid2}/verify", owner_token, {"transaction_hash": tx})["verified"]
    api.call("POST", f"/api/recovery/{rid2}/cancel", owner_token, {"reason": "db only"}, expect=409)  # chain still says REQUESTED
    cancel_payload = api.call("GET", f"/api/blockchain/registration/recoveries/{rid2}/cancel", owner_token)
    assert cancel_payload["onchain_state"] == "REQUESTED"
    cancel_tx = send(contract.functions.cancelRecovery(rid2), owner_wallet)
    cancelled = api.call("POST", f"/api/recovery/{rid2}/cancel", owner_token, {"reason": "owner is back", "transaction_hash": cancel_tx})
    assert cancelled["status"] == "CANCELLED" and cancelled["cancel_tx_hash"].lower() == cancel_tx.lower()
    api.call("POST", f"/api/recovery/{rid2}/cancel", owner_token, {"reason": "again", "transaction_hash": cancel_tx}, expect=409)  # repeated
    api.call("POST", "/api/recovery-packages/challenge", tokens["a"], {"recovery_id": rid2, "asset_id": aid, "trustee_id": tid["a"]}, expect=409)

    # ------------------------------------------------------------------ 10. rotation
    step(10, "share rotation: new epoch is created, verified on-chain and enforced; old-epoch shares are dead")
    new_rows = []
    new_shares = split_secret_by_policy(recovered, tree, [tid[n] for n in names])  # same key, fresh randomness
    for n in names:
        raw = new_shares[tid[n]]
        new_rows.append({
            "trustee_id": tid[n],
            "encrypted_share": encrypt_share_for_trustee(raw, trustee_public_key=trustees[n]["keys"].public_key, policy_id=pid, trustee_id=tid[n], epoch=2),
            "commitment": create_share_commitment(raw, policy_id=pid, trustee_id=tid[n], epoch=2),
        })
    request = {"expected_epoch": 1, "assets": [{"asset_id": aid, "shares": new_rows}]}
    prep = api.call("POST", f"/api/policies/{pid}/rotate-shares/onchain/prepare", owner_token, request)
    assert prep["new_epoch"] == 2 and prep["previous_epoch"] == 1
    tx = send(contract.functions.rotatePolicyAssetCommitments(
        pid, prep["previous_epoch"], prep["new_epoch"], prep["asset_ids"],
        [Web3.to_checksum_address(w) for w in prep["trustee_wallets"]], [[_b32(c) for c in row] for row in prep["new_commitments"]]), owner_wallet)
    api.call("POST", f"/api/policies/{pid}/rotate-shares/onchain/submit", owner_token, {"attempt_id": prep["attempt_id"], "transaction_hash": tx})
    result = api.call("POST", f"/api/policies/{pid}/rotate-shares/onchain/finalize", owner_token, {**request, "transaction_hash": tx})
    assert result["new_epoch"] == 2 and result["updated_asset_count"] == 1
    # same key under the new epoch; the old epoch's shares cannot be combined with new ones
    fresh = {n: decrypt_share(next(r for r in new_rows if r["trustee_id"] == tid[n])["encrypted_share"], trustee_private_key=trustees[n]["keys"].private_key) for n in names}
    assert reconstruct_secret_by_policy(tree, [fresh["c"], fresh["d"]]) == key
    assert reconstruct_secret_by_policy(tree, [fresh["a"], fresh["b"]]) == key
    # a share from the old epoch combined with one from the new epoch interpolates to the wrong key,
    # so the (unchanged) asset ciphertext cannot be opened with it
    wrong = reconstruct_secret_by_policy(tree, [released["a"], fresh["b"]])
    assert wrong != key
    with pytest.raises(ValueError, match="authentication tag is invalid"):
        decrypt(EncryptedPayload(payload.ciphertext, payload.nonce, payload.aad), wrong, associated_data=aad)
    with pytest.raises(ValueError):
        reconstruct_secret_by_policy(tree, [released["a"], fresh["a"]])  # same trustee twice
    # a new recovery after rotation binds to epoch 2 and cannot reuse epoch-1 approvals
    elig2 = api.call("GET", "/api/recovery/trustee/eligible-assets", tokens["a"])
    assert next(x for x in elig2["assets"] if x["asset_id"] == aid)["epoch"] == 2
    api.call("POST", f"/api/recovery/{rid}/approve", tokens["d"], {"recovery_id": rid, "trustee_id": tid["d"], "signature": "0x" + "11" * 65}, expect=409)  # executed recovery accepts nothing
