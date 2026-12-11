import hashlib
import json
from pathlib import Path

import pytest

from app.crypto.recovery_receipt import canonical, compute_recovery_receipt

VECTORS = json.loads((Path(__file__).resolve().parents[2] / "test-vectors" / "v1" / "recovery_receipt.json").read_text())
KEY = bytes.fromhex(VECTORS["key_hex"])
CONTRACT = "0x5FbDB2315678afecb367f032d93F642f64180aa3"


def receipt(key=KEY, **over):
    args = dict(recovery_id="r", asset_id="a", policy_id="p", epoch=1, chain_id=31337, contract_address=CONTRACT)
    args.update(over)
    return compute_recovery_receipt(key, **args)


def test_matches_shared_vectors():
    for case in VECTORS["cases"]:
        got = compute_recovery_receipt(
            KEY, case["recovery_id"], case["asset_id"], case["policy_id"], case["epoch"],
            case["chain_id"], case["contract_address"],
        )
        assert got == case["receipt"]


@pytest.mark.parametrize("over", [
    {"recovery_id": "r2"}, {"asset_id": "a2"}, {"policy_id": "p2"}, {"epoch": 2}, {"chain_id": 1},
    {"contract_address": "0x0000000000000000000000000000000000000001"},
])
def test_receipt_is_bound_to_every_context_field(over):
    assert receipt(**over) != receipt()  # no replay across recovery, asset, policy, epoch, chain or contract


def test_contract_address_case_does_not_matter():
    assert receipt(contract_address=CONTRACT.lower()) == receipt(contract_address=CONTRACT.upper().replace("0X", "0x"))


def test_receipt_depends_on_the_key_and_never_on_plaintext():
    other = bytes(31) + b"\x01"
    assert receipt(other) != receipt()
    guess = hashlib.sha256(b"hunter2").hexdigest()  # the old scheme was a bare hash of the plaintext
    assert receipt()[2:] != guess


def test_receipt_is_opaque_fixed_size_and_contains_no_context():
    value = receipt(recovery_id="secret-recovery-name", asset_id="secret-asset-name")
    assert len(value) == 66 and value.startswith("0x")
    assert "secret" not in value
    assert b"secret-asset-name" not in bytes.fromhex(value[2:])


def test_key_confirmation_semantics_a_wrong_key_cannot_forge_the_receipt():
    assert receipt(bytes(32)) != receipt()
    assert receipt(KEY[::-1]) != receipt()


def test_encoding_is_unambiguous_and_inputs_validated():
    assert canonical("ab", "c", "p", 1, 1, CONTRACT) != canonical("a", "bc", "p", 1, 1, CONTRACT)
    with pytest.raises(ValueError):
        compute_recovery_receipt(b"short", "r", "a", "p", 1, 1, CONTRACT)
    with pytest.raises(ValueError):
        receipt(epoch=-1)
    with pytest.raises(ValueError):
        receipt(chain_id=-1)
