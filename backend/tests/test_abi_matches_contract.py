"""The backend ABI must match DeadDrop.sol exactly for every function it decodes or calls.

A missing entry makes ``decode_function_input`` fail, which silently breaks transaction
verification, so this is checked statically (no web3 import required).
"""
import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOL = (ROOT / "contracts" / "src" / "DeadDrop.sol").read_text()
CLIENT = ROOT / "backend" / "app" / "blockchain" / "client.py"

REQUIRED = {
    "requestRecovery", "submitApproval", "executeRecovery", "cancelRecovery",
    "isPolicySatisfied", "registerPolicyWithProgram", "rotatePolicyAssetCommitments", "owner",
}


def backend_abi():
    tree = ast.parse(CLIENT.read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "DEADDROP_ABI" for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError("DEADDROP_ABI not found")


def solidity_functions():
    out = {}
    for m in re.finditer(r"function\s+(\w+)\s*\(([^)]*)\)([^{;]*)[{;]", SOL):
        name, params, tail = m.group(1), m.group(2), m.group(3)
        types = []
        for p in [x.strip() for x in params.split(",") if x.strip()]:
            parts = [w for w in p.split() if w not in {"calldata", "memory", "storage"}]
            types.append(parts[0])
        out.setdefault(name, []).append({"types": types, "view": " view" in f" {tail}" or " pure" in f" {tail}"})
    return out


def test_required_functions_are_in_the_backend_abi():
    names = {e["name"] for e in backend_abi() if e.get("type") == "function"}
    assert REQUIRED <= names, REQUIRED - names


def test_every_abi_function_that_exists_in_the_contract_has_identical_inputs():
    sol = solidity_functions()
    checked = 0
    for entry in backend_abi():
        if entry.get("type") != "function" or entry["name"] not in sol:
            continue
        types = [i["type"] for i in entry["inputs"]]
        assert any(types == variant["types"] for variant in sol[entry["name"]]), (entry["name"], types, sol[entry["name"]])
        checked += 1
    assert checked >= 8


def test_recovery_lifecycle_functions_are_state_changing():
    entries = {e["name"]: e for e in backend_abi() if e.get("type") == "function"}
    for name in ("requestRecovery", "submitApproval", "executeRecovery", "cancelRecovery"):
        assert entries[name]["stateMutability"] == "nonpayable"
    assert entries["isPolicySatisfied"]["stateMutability"] == "view"
