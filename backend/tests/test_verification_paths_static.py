"""Static guard: every function that accepts an on-chain transaction must check contract, chain id,
sender and (for recoveries) asset binding and database status.  Fails if a future edit drops a check.
"""
import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"


def functions(rel):
    path = APP / rel
    src = path.read_text()
    return {n.name: ast.get_source_segment(src, n) for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef)}


CONTRACT = ("to_deadrop_contract", "_read_mined_call")
CHAIN = ("require_chain_id", "_require_owner_transaction", "_read_mined_call")
SENDER = ("check_owner_sender", "_require_owner_transaction", "check_request_sender", "check_execution_sender",
          "check_cancellation", "configured_owner", "_read_mined_call")

# (file, function, extra tokens that must also appear)
PATHS = [
    ("api/blockchain.py", "verify_policy_registration", ()),
    ("api/blockchain.py", "verify_asset_registration", ("get_policy",)),
    ("api/blockchain.py", "verify_recovery_registration", ("_require_recovery_asset", "_require_recovery_status", "check_request_sender")),
    ("api/blockchain.py", "verify_recovery_execution", ("_require_recovery_asset", "_require_recovery_status", "check_execution_sender")),
    ("api/blockchain.py", "verify_onchain_cancellation", ("check_cancellation",)),
    ("api/share_rotation.py", "_finalize_saved_rotation", ()),
    ("api/rotation_attempts.py", "close_confirmed_reverted_rotation", ()),
]


def test_every_transaction_verification_checks_contract_chain_and_sender():
    missing = []
    for rel, name, extra in PATHS:
        src = functions(rel).get(name)
        assert src, f"{rel}::{name} not found"
        for label, tokens in (("contract", CONTRACT), ("chain id", CHAIN), ("sender", SENDER)):
            if not any(t in src for t in tokens):
                missing.append(f"{rel}::{name} lacks a {label} check")
        for token in extra:
            if token not in src:
                missing.append(f"{rel}::{name} lacks {token}")
    assert missing == [], missing


def test_recovery_payload_endpoints_check_asset_binding_and_status():
    src = functions("api/blockchain.py")
    for name in ("get_recovery_registration_payload", "get_recovery_execution_payload"):
        assert "_require_recovery_asset" in src[name], name
        assert "status" in src[name], name


def test_share_release_is_asset_bound_chain_gated_and_row_locked():
    src = functions("api/recovery_packages.py")["get_release_context"]
    assert "recovery.asset_id != asset_id" in src
    assert "release_blocked_reason" in src and "is_policy_satisfied" in src
    assert "with_for_update" in src


def test_cancellation_requires_verified_chain_evidence():
    src = functions("api/recovery.py")["cancel_recovery"]
    assert "verify_onchain_cancellation" in src and "get_recovery" in src
    assert "with_for_update" in src
