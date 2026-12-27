"""Tests for discovery receipts, probation fairness, mid-task kill switch, failover & leases."""

import threading
import time

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.database import SessionLocal
from app.main import app
from app.models import Agent, AuditLog, DiscoveryReceipt, Task
from app.seed import seed_network
from app.services.discovery import discover_partner_signed, score_candidate
from app.services.orchestrator import create_queued_task, execute_task_state_machine


def test_signed_decision_receipt_and_exclusion_reasons() -> None:
    """Discovery persists Signed Decision Receipt with explicit rejection reasons for inactive/rogue agents."""
    with TestClient(app):
        db = SessionLocal()
        try:
            seed_network(db, force_reset=True)
            planner = db.scalar(select(Agent).where(Agent.handle == "planner-alpha"))
            spoofer = db.scalar(select(Agent).where(Agent.handle == "rogue-spoofer"))
            assert planner is not None and spoofer is not None
            spoofer.status = "REVOKED"
            db.flush()

            task = create_queued_task(db, source_pack_id="photosynthesis")
            winner, receipt = discover_partner_signed(
                db,
                task_id=task.id,
                requester=planner,
                role="researcher",
                required_capabilities=["research", "synthesis", "citation"],
            )
            db.commit()

            stored = db.get(DiscoveryReceipt, receipt.id)
            assert stored is not None
            assert len(stored.requester_signature_hex) == 128
            assert winner.handle in {"researcher-beta", "researcher-newbie"}
            assert "rogue-spoofer" in stored.rejected_json
            assert "REVOKED" in stored.rejected_json
        finally:
            db.close()


def test_cold_start_bayesian_probation_exploration() -> None:
    """Newbie agent in PROBATION gets bounded exploration boost and graduates to ACTIVE on task success."""
    with TestClient(app):
        db = SessionLocal()
        try:
            seed_network(db, force_reset=True)
            newbie = db.scalar(select(Agent).where(Agent.handle == "researcher-newbie"))
            assert newbie is not None
            assert newbie.status == "PROBATION"

            scored = score_candidate(newbie, ["research", "synthesis", "citation"])
            assert scored["probation_bonus"] > 0

            task = create_queued_task(db, source_pack_id="newtons_laws")
            res = execute_task_state_machine(db, task_id=task.id, use_demo_fallback=True, step_delay_ms=0)
            assert res["task"]["status"] == "COMMITTED"
            db.refresh(newbie)
            assert newbie.status == "ACTIVE"
            assert newbie.trust_trials >= 1
        finally:
            db.close()


def test_mid_task_human_abort_halts_before_commit_and_rolls_back() -> None:
    """Human abort during async task execution stops before COMMITTED and writes TASK_ABORTED_BY_HUMAN."""
    with TestClient(app) as client:
        client.post("/api/admin/reset", headers={"X-Operator-Token": "veriguild-local-operator-token"})
        start_resp = client.post(
            "/api/tasks/start",
            headers={"X-Operator-Token": "veriguild-local-operator-token"},
            json={"source_pack_id": "industrial_rev", "use_demo_fallback": True, "step_delay_ms": 600},
        )
        assert start_resp.status_code == 202
        task_id = start_resp.json()["task_id"]

        # Abort mid-flight
        time.sleep(0.35)
        abort_resp = client.post(
            f"/api/tasks/{task_id}/abort",
            headers={"X-Operator-Token": "veriguild-local-operator-token"},
        )
        assert abort_resp.status_code == 200

        # Wait for background worker to observe cancel_requested and exit
        for _ in range(30):
            status_body = client.get(f"/api/tasks/{task_id}").json()
            if status_body["task"]["status"] in {"ABORTED_BY_HUMAN", "COMMITTED", "FAILED"}:
                break
            time.sleep(0.15)

        assert status_body["task"]["status"] == "ABORTED_BY_HUMAN"
        logs = client.get("/api/audit-logs?action=TASK_ABORTED_BY_HUMAN").json()["logs"]
        assert len(logs) >= 1


def test_self_healing_failover_recovers_from_bad_work() -> None:
    """When rogue-researcher fails Audit, it is QUARANTINED and failover finishes task via backup researcher."""
    with TestClient(app):
        db = SessionLocal()
        try:
            seed_network(db, force_reset=True)
            task = create_queued_task(db, source_pack_id="photosynthesis", auto_failover=True)
            res = execute_task_state_machine(
                db,
                task_id=task.id,
                use_demo_fallback=True,
                simulate_rogue_worker=True,
                step_delay_ms=0,
            )
            assert res["task"]["status"] == "COMMITTED"
            assert res["task"]["failover_count"] == 1
            assert res["failover_events"][0]["failed_agent"] == "rogue-researcher"

            rogue = db.scalar(select(Agent).where(Agent.handle == "rogue-researcher"))
            assert rogue is not None
            assert rogue.status == "QUARANTINED"
            assert rogue.reputation_score == 30.0  # 45.0 - 15.0
        finally:
            db.close()


def test_self_healing_failover_recovers_from_mid_task_worker_revocation() -> None:
    """Revoking the active researcher mid-task triggers Self-Healing Failover to a backup researcher."""
    with TestClient(app):
        db = SessionLocal()
        try:
            seed_network(db, force_reset=True)
            task = create_queued_task(db, source_pack_id="newtons_laws", auto_failover=True)
            task_id = task.id
        finally:
            db.close()

        def _revoke_worker_mid_flight() -> None:
            wdb = SessionLocal()
            try:
                for _ in range(40):
                    t = wdb.get(Task, task_id)
                    if t and t.status == "RESEARCHING" and t.current_worker_id:
                        worker = wdb.get(Agent, t.current_worker_id)
                        if worker:
                            worker.status = "REVOKED"
                            wdb.commit()
                            return
                    wdb.expire_all()
                    time.sleep(0.05)
            finally:
                wdb.close()

        killer = threading.Thread(target=_revoke_worker_mid_flight, daemon=True)
        killer.start()

        exec_db = SessionLocal()
        try:
            res = execute_task_state_machine(
                exec_db, task_id=task_id, use_demo_fallback=True, step_delay_ms=350
            )
            assert res["task"]["status"] == "COMMITTED"
            assert res["task"]["failover_count"] >= 1
            assert any(
                "WORKER_REVOKED_MID_TASK" == a.action
                for a in exec_db.scalars(select(AuditLog)).all()
            )
        finally:
            exec_db.close()
        killer.join(timeout=2)


def test_capability_lease_rate_limit_enforced() -> None:
    """Exhausting an agent's max_tasks_per_hour blocks task creation with 429."""
    with TestClient(app):
        db = SessionLocal()
        try:
            seed_network(db, force_reset=True)
            planner = db.scalar(select(Agent).where(Agent.handle == "planner-alpha"))
            assert planner is not None
            planner.tasks_used_this_hour = planner.max_tasks_per_hour
            db.commit()

            with pytest.raises(HTTPException) as exc_info:
                create_queued_task(db, source_pack_id="photosynthesis")
            assert exc_info.value.status_code == 429
            assert "CAPABILITY_LEASE_EXHAUSTED" in exc_info.value.detail
        finally:
            db.close()
