"""HTTP-level tests: on-chain-verified cancellation and trustee-initiated recovery.

NOT RUN in the authoring environment (it has no FastAPI/SQLAlchemy/Postgres): the pure rules they
rely on are covered by test_chain_checks.py.  Run with the full backend dependency set.
The blockchain client is replaced by a small fake; nothing here talks to a node.
"""
import os
from datetime import datetime, timedelta

os.environ.setdefault("JWT_SECRET_KEY", "t" * 64)

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import recovery as recovery_api
from app.db.database import Base, get_db
from app.main import app
from app.models import *  # noqa: F401,F403
from app.models.asset import ProtectedAsset
from app.models.policy import Policy
from app.models.recovery import RecoveryRequest
from app.models.share import EncryptedShare
from app.models.trustee import Trustee
from app.models.user import User

PASSWORD = "Correct-Horse-Battery-2026!"
TX = "0x" + "ab" * 32
WALLET = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"


def filled(model, **given):
    """Build a model row, filling any other NOT NULL column that has no default."""
    for col in model.__table__.columns:
        if col.name in given or col.nullable or col.default is not None or col.server_default is not None:
            continue
        if col.primary_key:
            given[col.name] = "x" + col.name
            continue
        py = col.type.python_type
        given[col.name] = (
            1 if py is int else True if py is bool else datetime.utcnow() if py is datetime
            else [] if py is list else {} if py is dict else "x"
        )
    return model(**given)


class FakeChain:
    def __init__(self):
        self.recovery = {"exists": False}
        self.unreachable = False

    def get_recovery(self, recovery_id):
        if self.unreachable:
            raise RuntimeError("rpc down")
        return dict(self.recovery)


@pytest.fixture()
def env(monkeypatch):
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
    chain = FakeChain()
    monkeypatch.setattr(recovery_api, "blockchain", chain)
    monkeypatch.setattr(recovery_api, "verify_onchain_cancellation", lambda rid, tx: {"verified": True})
    yield TestClient(app), Session, chain
    app.dependency_overrides.pop(get_db, None)


def signup(client, email, role=None, Session=None):
    r = client.post("/api/auth/register", json={"email": email, "password": PASSWORD, "full_name": email})
    assert r.status_code == 201
    if role and Session:
        with Session() as db:
            db.query(User).filter(User.email == email).update({"role": role})
            db.commit()
    return {"Authorization": f"Bearer {r.json()['access_token']}"}, r.json()["user"]["id"]


def seed(Session, owner_id, trustee_user_id=None, wallet=WALLET, with_share=True, expiry=3600):
    with Session() as db:
        tree = {"type": "AND", "children": [{"type": "LEAF", "trustee_id": "t1"}, {"type": "LEAF", "trustee_id": "t2"}]}
        db.add(filled(Policy, id="pol1", owner_user_id=owner_id, name="P", policy_expression="t1 AND t2", policy_tree=tree,
                      trustee_ids=["t1", "t2"], version=1, epoch=1, active=True, expiry_seconds=expiry, timelock_seconds=10))
        db.add(filled(Trustee, id="t1", user_id=trustee_user_id, name="T1", role="core", wallet_address=wallet, active=True))
        db.add(filled(Trustee, id="t2", user_id=None, name="T2", role="core", wallet_address=None, active=True))
        db.add(filled(ProtectedAsset, id="as1", owner_user_id=owner_id, policy_id="pol1", name="A", ciphertext="c", nonce="n", epoch=1, threshold=2))
        if with_share:
            db.add(filled(EncryptedShare, id="sh1", asset_id="as1", trustee_id="t1", encrypted_share="e", commitment="c", epoch=1))
        db.commit()


def add_recovery(Session, status="PENDING", **over):
    with Session() as db:
        db.add(filled(RecoveryRequest, id=over.pop("id", "rec1"), policy_id="pol1", reason="r", incident_hash="h", status=status,
                      approvals=0, required_approvals=2, policy_version=1, policy_epoch=1, created_at=datetime.utcnow(), **over))
        db.commit()


def status_of(Session, rid="rec1"):
    with Session() as db:
        return db.get(RecoveryRequest, rid).status


# ------------------------------------------------------------------ cancellation
def test_cancel_not_registered_on_chain_is_recorded(env):
    client, Session, chain = env
    h, uid = signup(client, "o@example.org")
    seed(Session, uid)
    add_recovery(Session)
    assert client.post("/api/recovery/rec1/cancel", headers=h, json={"reason": "no longer needed"}).status_code == 200
    assert status_of(Session) == "CANCELLED"


def test_database_only_cancellation_of_an_on_chain_recovery_is_refused(env):
    client, Session, chain = env
    h, uid = signup(client, "o@example.org")
    seed(Session, uid)
    add_recovery(Session)
    chain.recovery = {"exists": True, "state": "REQUESTED"}
    r = client.post("/api/recovery/rec1/cancel", headers=h, json={"reason": "x"})
    assert r.status_code == 409 and "on-chain" in r.json()["detail"]
    assert status_of(Session) == "PENDING"


def test_cancellation_with_verified_transaction_syncs_database(env):
    client, Session, chain = env
    h, uid = signup(client, "o@example.org")
    seed(Session, uid)
    add_recovery(Session, status="APPROVED")
    chain.recovery = {"exists": True, "state": "CANCELLED"}
    r = client.post("/api/recovery/rec1/cancel", headers=h, json={"reason": "x", "transaction_hash": TX})
    assert r.status_code == 200 and r.json()["status"] == "CANCELLED" and r.json()["cancel_tx_hash"] == TX


def test_failed_verification_leaves_the_database_untouched(env, monkeypatch):
    client, Session, chain = env
    h, uid = signup(client, "o@example.org")
    seed(Session, uid)
    add_recovery(Session)
    chain.recovery = {"exists": True, "state": "REQUESTED"}

    def reject(rid, tx):
        raise HTTPException(status_code=409, detail="The on-chain recovery is not in the CANCELLED state.")

    monkeypatch.setattr(recovery_api, "verify_onchain_cancellation", reject)
    assert client.post("/api/recovery/rec1/cancel", headers=h, json={"reason": "x", "transaction_hash": TX}).status_code == 409
    assert status_of(Session) == "PENDING"


def test_chain_already_cancelled_is_synchronised_without_a_hash(env):
    client, Session, chain = env
    h, uid = signup(client, "o@example.org")
    seed(Session, uid)
    add_recovery(Session)
    chain.recovery = {"exists": True, "state": "CANCELLED"}
    assert client.post("/api/recovery/rec1/cancel", headers=h, json={"reason": "x"}).status_code == 200
    assert status_of(Session) == "CANCELLED"


def test_unreachable_chain_refuses_instead_of_guessing(env):
    client, Session, chain = env
    h, uid = signup(client, "o@example.org")
    seed(Session, uid)
    add_recovery(Session)
    chain.unreachable = True
    assert client.post("/api/recovery/rec1/cancel", headers=h, json={"reason": "x"}).status_code == 503
    assert status_of(Session) == "PENDING"


def test_repeated_cancellation_is_rejected(env):
    client, Session, chain = env
    h, uid = signup(client, "o@example.org")
    seed(Session, uid)
    add_recovery(Session)
    assert client.post("/api/recovery/rec1/cancel", headers=h, json={"reason": "x"}).status_code == 200
    assert client.post("/api/recovery/rec1/cancel", headers=h, json={"reason": "x"}).status_code == 409


def test_cancel_after_execution_or_expiry_is_rejected(env):
    client, Session, chain = env
    h, uid = signup(client, "o@example.org")
    seed(Session, uid)
    add_recovery(Session, id="done", status="EXECUTED")
    assert client.post("/api/recovery/done/cancel", headers=h, json={"reason": "x"}).status_code == 409
    add_recovery(Session, id="late", expires_at=datetime.utcnow() - timedelta(minutes=1))
    assert client.post("/api/recovery/late/cancel", headers=h, json={"reason": "x"}).status_code == 410
    chain.recovery = {"exists": True, "state": "EXECUTED"}
    add_recovery(Session, id="raced")
    assert client.post("/api/recovery/raced/cancel", headers=h, json={"reason": "x"}).status_code == 409


def test_other_owner_and_non_initiating_trustee_cannot_cancel(env):
    client, Session, chain = env
    h, uid = signup(client, "o@example.org")
    other, _ = signup(client, "p@example.org")
    t_h, t_uid = signup(client, "t@example.org", "trustee", Session)
    seed(Session, uid, trustee_user_id=t_uid)
    add_recovery(Session)
    assert client.post("/api/recovery/rec1/cancel", headers=other, json={"reason": "x"}).status_code in {403, 404}
    assert client.post("/api/recovery/rec1/cancel", headers=t_h, json={"reason": "x"}).status_code == 403
    assert status_of(Session) == "PENDING"


# ------------------------------------------------------------------ trustee-initiated
def request_body(**over):
    body = {"policy_id": "pol1", "reason": "owner unreachable", "incident_hash": "incident", "asset_id": "as1"}
    body.update(over)
    return body


def test_member_trustee_can_initiate_and_it_is_recorded(env):
    client, Session, _ = env
    _, uid = signup(client, "o@example.org")
    t_h, t_uid = signup(client, "t@example.org", "trustee", Session)
    seed(Session, uid, trustee_user_id=t_uid)
    r = client.post("/api/recovery", headers=t_h, json=request_body())
    assert r.status_code == 201, r.text
    assert r.json()["requested_by_trustee_id"] == "t1" and r.json()["asset_id"] == "as1"


@pytest.mark.parametrize("case", ["not_member", "no_wallet", "no_asset", "no_share", "wrong_asset", "inactive_policy"])
def test_ineligible_trustees_are_refused(env, case):
    client, Session, _ = env
    _, uid = signup(client, "o@example.org")
    t_h, t_uid = signup(client, "t@example.org", "trustee", Session)
    seed(Session, uid, trustee_user_id=t_uid if case != "not_member" else None, wallet=None if case == "no_wallet" else WALLET,
         with_share=(case != "no_share"))
    if case == "inactive_policy":
        with Session() as db:
            db.query(Policy).update({"active": False})
            db.commit()
    body = request_body(**({"asset_id": None} if case == "no_asset" else {"asset_id": "nope"} if case == "wrong_asset" else {}))
    r = client.post("/api/recovery", headers=t_h, json=body)
    assert r.status_code in {403, 404, 409, 422}, (case, r.status_code, r.text)


def test_trustee_rate_limit(env):
    client, Session, _ = env
    _, uid = signup(client, "o@example.org")
    t_h, t_uid = signup(client, "t@example.org", "trustee", Session)
    seed(Session, uid, trustee_user_id=t_uid)
    codes = [client.post("/api/recovery", headers=t_h, json=request_body()).status_code for _ in range(4)]
    assert codes[:3] == [201, 201, 201] and codes[3] == 429


def test_unauthenticated_and_owner_creation_still_work(env):
    client, Session, _ = env
    assert client.post("/api/recovery", json=request_body()).status_code == 401
    h, uid = signup(client, "o@example.org")
    seed(Session, uid)
    r = client.post("/api/recovery", headers=h, json=request_body(asset_id=None))
    assert r.status_code == 201 and r.json()["requested_by_trustee_id"] is None


# ------------------------------------------------------------------ eligibility listing + asset binding
def test_eligibility_listing_explains_why_a_trustee_cannot_request(env):
    client, Session, _ = env
    _, uid = signup(client, "o@example.org")
    t_h, t_uid = signup(client, "t@example.org", "trustee", Session)
    seed(Session, uid, trustee_user_id=t_uid, wallet=None, with_share=False)
    body = client.get("/api/recovery/trustee/eligible-assets", headers=t_h).json()
    assert body["trustee"]["wallet_registered"] is False
    asset = body["assets"][0]
    assert asset["eligible"] is False and asset["has_current_share"] is False
    assert any("wallet" in r for r in asset["reasons"]) and any("share" in r for r in asset["reasons"])


def test_eligibility_listing_for_an_eligible_trustee_and_role_restriction(env):
    client, Session, _ = env
    o_h, uid = signup(client, "o@example.org")
    t_h, t_uid = signup(client, "t@example.org", "trustee", Session)
    seed(Session, uid, trustee_user_id=t_uid)
    asset = client.get("/api/recovery/trustee/eligible-assets", headers=t_h).json()["assets"][0]
    assert asset["eligible"] is True and asset["has_current_share"] is True and asset["reasons"] == []
    assert client.get("/api/recovery/trustee/eligible-assets", headers=o_h).status_code == 403  # owners use the owner flow
    assert client.get("/api/recovery/trustee/eligible-assets").status_code == 401


def test_created_recovery_commits_its_incident_to_the_asset(env):
    from app.services.recovery_binding import binding_matches, compute_incident

    client, Session, _ = env
    h, uid = signup(client, "o@example.org")
    seed(Session, uid)
    r = client.post("/api/recovery", headers=h, json=request_body(incident_hash="0xclientnonce"))
    assert r.status_code == 201
    with Session() as db:
        rec = db.get(RecoveryRequest, r.json()["id"])
        assert rec.incident_nonce == "0xclientnonce" and rec.incident_hash.startswith("dd1-incident:")
        assert binding_matches(rec)
        assert rec.incident_hash == compute_incident(
            recovery_id=rec.id, asset_id="as1", policy_id="pol1",
            policy_version=rec.policy_version, policy_epoch=rec.policy_epoch, nonce="0xclientnonce")
        rec.asset_id = "as-other"          # repointing the row at another asset breaks the commitment
        assert not binding_matches(rec)
