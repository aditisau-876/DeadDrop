
from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.rotation_attempts import record_rotation_submission
from app.db.database import Base
from app.models import Policy, ShareRotationAttempt
from app.schemas.share_rotation import OnchainRotationSubmissionRequest


@pytest.fixture()
def db_session():
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(bind=engine)

    TestingSession = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )

    session = TestingSession()

    session.add(
        Policy(
            id="submission-policy",
            owner_user_id=None,
            name="Submission test",
            description=None,
            policy_expression="2 of 3 trustees",
            policy_tree=None,
            trustee_ids=[
                "trustee-a",
                "trustee-b",
                "trustee-c",
            ],
            version=1,
            epoch=1,
            active=True,
        )
    )

    session.add(
        ShareRotationAttempt(
            id="submission-attempt",
            policy_id="submission-policy",
            previous_epoch=1,
            new_epoch=2,
            payload={
                "expected_epoch": 1,
                "assets": [],
            },
            status="PREPARED",
        )
    )

    session.commit()

    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def admin_user():
    return SimpleNamespace(
        id="admin-user",
        role="admin",
    )


def test_submission_records_exact_hash_and_changes_status(db_session):
    tx_hash = "0x" + "a" * 64

    result = record_rotation_submission(
        policy_id="submission-policy",
        data=OnchainRotationSubmissionRequest(
            attempt_id="submission-attempt",
            transaction_hash=tx_hash,
        ),
        db=db_session,
        user=admin_user(),
    )

    attempt = db_session.get(
        ShareRotationAttempt,
        "submission-attempt",
    )

    assert result["status"] == "SUBMITTED"
    assert result["transaction_hash"] == tx_hash
    assert attempt.status == "SUBMITTED"
    assert attempt.transaction_hash == tx_hash


def test_submission_is_idempotent_for_same_hash(db_session):
    tx_hash = "0x" + "b" * 64

    request = OnchainRotationSubmissionRequest(
        attempt_id="submission-attempt",
        transaction_hash=tx_hash,
    )

    first = record_rotation_submission(
        "submission-policy",
        request,
        db_session,
        admin_user(),
    )

    second = record_rotation_submission(
        "submission-policy",
        request,
        db_session,
        admin_user(),
    )

    assert first["idempotent"] is False
    assert second["idempotent"] is True
    assert second["transaction_hash"] == tx_hash


def test_submission_rejects_different_hash_for_same_attempt(db_session):
    first_hash = "0x" + "c" * 64
    second_hash = "0x" + "d" * 64

    record_rotation_submission(
        "submission-policy",
        OnchainRotationSubmissionRequest(
            attempt_id="submission-attempt",
            transaction_hash=first_hash,
        ),
        db_session,
        admin_user(),
    )

    with pytest.raises(HTTPException) as error:
        record_rotation_submission(
            "submission-policy",
            OnchainRotationSubmissionRequest(
                attempt_id="submission-attempt",
                transaction_hash=second_hash,
            ),
            db_session,
            admin_user(),
        )

    assert error.value.status_code == 409
