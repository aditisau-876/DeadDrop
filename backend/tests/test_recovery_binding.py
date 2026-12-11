"""The on-chain incident commits to recovery, asset, policy, version and epoch."""
import types

import pytest

from app.services.recovery_binding import PREFIX, binding_matches, compute_incident


def args(**over):
    base = dict(recovery_id="rec-1", asset_id="asset-1", policy_id="pol-1", policy_version=1, policy_epoch=2, nonce="0xabc")
    base.update(over)
    return base


def test_incident_is_deterministic_and_prefixed():
    assert compute_incident(**args()) == compute_incident(**args())
    assert compute_incident(**args()).startswith(PREFIX) and len(compute_incident(**args())) == len(PREFIX) + 64


@pytest.mark.parametrize("over", [
    {"recovery_id": "rec-2"}, {"asset_id": "asset-2"}, {"asset_id": None}, {"policy_id": "pol-2"},
    {"policy_version": 2}, {"policy_epoch": 3}, {"nonce": "0xabd"},
])
def test_every_field_changes_the_incident(over):
    assert compute_incident(**args(**over)) != compute_incident(**args())


def test_field_boundaries_are_unambiguous():
    assert compute_incident(**args(recovery_id="ab", asset_id="c")) != compute_incident(**args(recovery_id="a", asset_id="bc"))


def recovery(**over):
    fields = dict(id="rec-1", asset_id="asset-1", policy_id="pol-1", policy_version=1, policy_epoch=2, incident_nonce="0xabc")
    fields.update(over)
    r = types.SimpleNamespace(**fields)
    r.incident_hash = over.get("incident_hash") or compute_incident(
        recovery_id=r.id, asset_id=r.asset_id, policy_id=r.policy_id,
        policy_version=r.policy_version, policy_epoch=r.policy_epoch, nonce=r.incident_nonce or "x")
    return r


def test_binding_detects_repointing_at_another_asset_or_epoch():
    good = recovery()
    assert binding_matches(good)
    good.asset_id = "asset-2"          # database row altered to point at another asset
    assert not binding_matches(good)
    good = recovery()
    good.policy_epoch = 3
    assert not binding_matches(good)


def test_legacy_recoveries_without_nonce_are_left_alone():
    legacy = types.SimpleNamespace(id="x", asset_id=None, policy_id="p", policy_version=1, policy_epoch=1,
                                   incident_nonce=None, incident_hash="0xrandom")
    assert binding_matches(legacy)


def test_input_validation():
    with pytest.raises(ValueError):
        compute_incident(**args(nonce=""))
    with pytest.raises(ValueError):
        compute_incident(**args(nonce="x" * 129))
    with pytest.raises(ValueError):
        compute_incident(**args(policy_epoch=-1))
