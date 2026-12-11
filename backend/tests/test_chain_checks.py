"""Pure rules applied to on-chain evidence: sender binding, cancellation, readiness, release."""
import pytest

from app.services import chain_checks as C
from app.services.chain_checks import ChainCheckError

OWNER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
ALICE = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
BOB = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"
EVE = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65"


# ---------------------------------------------------------------- request sender
def test_owner_initiated_request_must_come_from_contract_owner():
    C.check_request_sender(tx_from=OWNER, onchain_requester=OWNER.lower(), contract_owner=OWNER, initiator_trustee_wallet=None)
    with pytest.raises(ChainCheckError):
        C.check_request_sender(tx_from=ALICE, onchain_requester=ALICE, contract_owner=OWNER, initiator_trustee_wallet=None)


def test_trustee_initiated_request_must_come_from_that_trustees_wallet():
    C.check_request_sender(tx_from=ALICE.lower(), onchain_requester=ALICE, contract_owner=OWNER, initiator_trustee_wallet=ALICE)
    with pytest.raises(ChainCheckError):  # another trustee relays the transaction
        C.check_request_sender(tx_from=BOB, onchain_requester=BOB, contract_owner=OWNER, initiator_trustee_wallet=ALICE)
    with pytest.raises(ChainCheckError):  # the owner wallet cannot stand in for a trustee-initiated record
        C.check_request_sender(tx_from=OWNER, onchain_requester=OWNER, contract_owner=OWNER, initiator_trustee_wallet=ALICE)


def test_on_chain_requester_must_equal_transaction_sender():
    with pytest.raises(ChainCheckError):
        C.check_request_sender(tx_from=OWNER, onchain_requester=ALICE, contract_owner=OWNER, initiator_trustee_wallet=None)


def test_address_comparison_is_case_insensitive_and_empty_is_denied():
    C.check_execution_sender(tx_from=ALICE.upper().replace("0X", "0x"), onchain_requester=OWNER, contract_owner=OWNER, trustee_wallets=[ALICE.lower()])
    with pytest.raises(ChainCheckError):
        C.check_execution_sender(tx_from="", onchain_requester="", contract_owner="", trustee_wallets=[])


# ---------------------------------------------------------------- cancellation
def cancel_kwargs(**over):
    base = dict(function_name="cancelRecovery", decoded_recovery_id="rec-1", expected_recovery_id="rec-1",
                tx_from=OWNER, onchain_requester=ALICE, contract_owner=OWNER, onchain_state="CANCELLED")
    base.update(over)
    return base


def test_valid_cancellation_by_owner_or_requester():
    C.check_cancellation(**cancel_kwargs())
    C.check_cancellation(**cancel_kwargs(tx_from=ALICE))


@pytest.mark.parametrize("over", [
    {"function_name": "executeRecovery"},            # wrong function
    {"decoded_recovery_id": "rec-2"},                 # cancels another recovery
    {"tx_from": EVE},                                 # stranger
    {"tx_from": BOB},                                 # non-requester trustee
    {"onchain_state": "REQUESTED"},                   # transaction mined but state not cancelled
    {"onchain_state": "EXECUTED"},
])
def test_invalid_cancellations_rejected(over):
    with pytest.raises(ChainCheckError):
        C.check_cancellation(**cancel_kwargs(**over))


# ---------------------------------------------------------------- chain id
def test_chain_id_binding():
    C.require_chain_id(31337, 31337)
    C.require_chain_id(None, 31337)  # legacy transactions carry no chain id
    with pytest.raises(ChainCheckError):
        C.require_chain_id(1, 31337)


# ---------------------------------------------------------------- readiness / release
def ready(**over):
    base = dict(onchain_state="REQUESTED", policy_satisfied=True, now_ts=1000, execute_after=900,
                expires_at=2000, policy_current=True)
    base.update(over)
    return C.execution_readiness(**base)


def test_readiness_requires_real_policy_satisfaction():
    assert ready() == (True, "Ready")
    ok, reason = ready(policy_satisfied=False)
    assert not ok and "do not satisfy" in reason


@pytest.mark.parametrize("over,fragment", [
    ({"onchain_state": "CANCELLED"}, "not pending"),
    ({"onchain_state": "EXECUTED"}, "not pending"),
    ({"policy_current": False}, "version or epoch"),
    ({"now_ts": 800}, "timelock"),
    ({"now_ts": 2000}, "expired"),
    ({"now_ts": 5000}, "expired"),
])
def test_readiness_blockers(over, fragment):
    ok, reason = ready(**over)
    assert not ok and fragment in reason


def test_share_release_follows_chain_state():
    assert C.release_blocked_reason("REQUESTED") is None
    assert C.release_blocked_reason("EXECUTED") is None
    assert "cancelled" in C.release_blocked_reason("CANCELLED")
    assert C.release_blocked_reason("UNKNOWN") is not None
    assert C.release_blocked_reason("NONE") is not None
