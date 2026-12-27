"""Tests for canonical Ed25519 signing, atomic nonces, operator auth, and delegation tickets."""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.database import SessionLocal
from app.main import app
from app.models import Agent
from app.seed import seed_network
from app.services.agent_signer import sign_agent_request
from app.services.crypto_auth import verify_delegation_ticket, verify_signed_envelope
from app.services.discovery import mint_delegation_ticket
from app.services.orchestrator import create_queued_task


def _reset_and_get_agents(db):
    seed_network(db, force_reset=True)
    return {a.handle: a for a in db.scalars(select(Agent)).all()}


def test_canonical_ed25519_signature_accepted() -> None:
    """Valid canonical envelope passes verification using DB public_key_hex only."""
    with TestClient(app):
        db = SessionLocal()
        try:
            agents = _reset_and_get_agents(db)
            beta = agents["researcher-beta"]
            body = {"task": "t1", "score": 1}
            env = sign_agent_request(signer_handle="researcher-beta", method="POST", path="/api/test", body=body)
            verified = verify_signed_envelope(
                db,
                agent_id=beta.id,
                method="POST",
                path="/api/test",
                timestamp_utc=env["timestamp_utc"],
                nonce=env["nonce"],
                body=body,
                signature_hex=env["signature_hex"],
            )
            assert verified.id == beta.id
            db.commit()
        finally:
            db.close()


def test_impersonation_wrong_key_rejected() -> None:
    """Rogue key claiming researcher-beta's ID fails Ed25519 verification with 401."""
    with TestClient(app):
        db = SessionLocal()
        try:
            agents = _reset_and_get_agents(db)
            beta = agents["researcher-beta"]
            body = {"claim": "spoof"}
            env = sign_agent_request(signer_handle="rogue-spoofer", method="POST", path="/api/test", body=body)
            with pytest.raises(HTTPException) as exc_info:
                verify_signed_envelope(
                    db,
                    agent_id=beta.id,
                    method="POST",
                    path="/api/test",
                    timestamp_utc=env["timestamp_utc"],
                    nonce=env["nonce"],
                    body=body,
                    signature_hex=env["signature_hex"],
                )
            assert exc_info.value.status_code == 401
            assert "INVALID_SIGNATURE" in exc_info.value.detail
        finally:
            db.close()


def test_body_tampering_after_signing_rejected() -> None:
    """Valid signature over original body fails when body payload is mutated."""
    with TestClient(app):
        db = SessionLocal()
        try:
            agents = _reset_and_get_agents(db)
            beta = agents["researcher-beta"]
            orig_body = {"amount": 10}
            env = sign_agent_request(signer_handle="researcher-beta", method="POST", path="/api/test", body=orig_body)
            with pytest.raises(HTTPException) as exc_info:
                verify_signed_envelope(
                    db,
                    agent_id=beta.id,
                    method="POST",
                    path="/api/test",
                    timestamp_utc=env["timestamp_utc"],
                    nonce=env["nonce"],
                    body={"amount": 99999},
                    signature_hex=env["signature_hex"],
                )
            assert exc_info.value.status_code == 401
            assert "INVALID_SIGNATURE" in exc_info.value.detail
        finally:
            db.close()


def test_expired_timestamp_rejected() -> None:
    """Timestamps older than ±60 seconds are rejected with 401 SIGNATURE_EXPIRED."""
    with TestClient(app):
        db = SessionLocal()
        try:
            agents = _reset_and_get_agents(db)
            beta = agents["researcher-beta"]
            stale_ts = (datetime.now(UTC) - timedelta(seconds=120)).isoformat()
            body = {"ping": 1}
            env = sign_agent_request(
                signer_handle="researcher-beta",
                method="POST",
                path="/api/test",
                body=body,
                timestamp_utc=stale_ts,
            )
            with pytest.raises(HTTPException) as exc_info:
                verify_signed_envelope(
                    db,
                    agent_id=beta.id,
                    method="POST",
                    path="/api/test",
                    timestamp_utc=env["timestamp_utc"],
                    nonce=env["nonce"],
                    body=body,
                    signature_hex=env["signature_hex"],
                )
            assert exc_info.value.status_code == 401
            assert "SIGNATURE_EXPIRED" in exc_info.value.detail
        finally:
            db.close()


def test_atomic_sqlite_nonce_replay_rejected() -> None:
    """Reusing (agent_id, nonce) triggers IntegrityError -> 401 REPLAY_DETECTED."""
    with TestClient(app):
        db = SessionLocal()
        try:
            agents = _reset_and_get_agents(db)
            beta = agents["researcher-beta"]
            body = {"msg": "once"}
            env = sign_agent_request(signer_handle="researcher-beta", method="POST", path="/api/test", body=body)
            verify_signed_envelope(
                db,
                agent_id=beta.id,
                method="POST",
                path="/api/test",
                timestamp_utc=env["timestamp_utc"],
                nonce=env["nonce"],
                body=body,
                signature_hex=env["signature_hex"],
            )
            db.commit()

            with pytest.raises(HTTPException) as exc_info:
                verify_signed_envelope(
                    db,
                    agent_id=beta.id,
                    method="POST",
                    path="/api/test",
                    timestamp_utc=env["timestamp_utc"],
                    nonce=env["nonce"],
                    body=body,
                    signature_hex=env["signature_hex"],
                )
            assert exc_info.value.status_code == 401
            assert "REPLAY_DETECTED" in exc_info.value.detail
        finally:
            db.close()


def test_operator_only_protection_rejects_missing_or_bearer_jwt() -> None:
    """Human kill-switch routes require X-Operator-Token and do not accept Bearer JWTs."""
    with TestClient(app) as client:
        agents = client.get("/api/agents").json()["agents"]
        target_id = agents[0]["id"]

        r_no_hdr = client.post(f"/api/agents/{target_id}/control", json={"status": "PAUSED", "reason": "test"})
        assert r_no_hdr.status_code == 401

        r_bearer = client.post(
            f"/api/agents/{target_id}/control",
            headers={"Authorization": "Bearer fake-jwt-bypass"},
            json={"status": "PAUSED", "reason": "test"},
        )
        assert r_bearer.status_code == 401


def test_delegation_ticket_lifecycle_and_violations() -> None:
    """Verify valid ticket redemption and rejection on scope violation, reuse, wrong task, and expiry."""
    with TestClient(app):
        db = SessionLocal()
        try:
            agents = _reset_and_get_agents(db)
            planner = agents["planner-alpha"]
            beta = agents["researcher-beta"]
            task1 = create_queued_task(db, source_pack_id="photosynthesis")
            task2 = create_queued_task(db, source_pack_id="newtons_laws")

            # Scope violation
            t_scope = mint_delegation_ticket(
                db, task_id=task1.id, issuer=planner, assignee=beta, allowed_scope="research:submit"
            )
            with pytest.raises(HTTPException) as exc_scope:
                verify_delegation_ticket(
                    db, ticket_id=t_scope.id, task_id=task1.id, acting_agent_id=beta.id, required_scope="audit:submit"
                )
            assert exc_scope.value.status_code == 403
            assert "SCOPE_VIOLATION" in exc_scope.value.detail

            # Wrong task_id
            with pytest.raises(HTTPException) as exc_task:
                verify_delegation_ticket(
                    db, ticket_id=t_scope.id, task_id=task2.id, acting_agent_id=beta.id, required_scope="research:submit"
                )
            assert exc_task.value.status_code == 403
            assert "TICKET_TASK_MISMATCH" in exc_task.value.detail

            # Valid consumption then single-use reuse rejection
            verify_delegation_ticket(
                db, ticket_id=t_scope.id, task_id=task1.id, acting_agent_id=beta.id, required_scope="research:submit"
            )
            with pytest.raises(HTTPException) as exc_reuse:
                verify_delegation_ticket(
                    db, ticket_id=t_scope.id, task_id=task1.id, acting_agent_id=beta.id, required_scope="research:submit"
                )
            assert exc_reuse.value.status_code == 403
            assert "TICKET_REUSED" in exc_reuse.value.detail

            # Expired TTL
            t_exp = mint_delegation_ticket(
                db, task_id=task1.id, issuer=planner, assignee=beta, allowed_scope="research:submit", ttl_seconds=-10
            )
            with pytest.raises(HTTPException) as exc_exp:
                verify_delegation_ticket(
                    db, ticket_id=t_exp.id, task_id=task1.id, acting_agent_id=beta.id, required_scope="research:submit"
                )
            assert exc_exp.value.status_code == 403
            assert "TICKET_EXPIRED" in exc_exp.value.detail
        finally:
            db.close()
