"""Tests for /api/health, 9-agent roster seeding, source packs, and static SPA serving."""

from fastapi.testclient import TestClient

from app.database import SessionLocal
from app.main import app
from app.seed import seed_network


def test_health_and_seeded_roster() -> None:
    """Verify /api/health, /api/source-packs, and all 9 seeded agents."""
    with TestClient(app) as client:
        db = SessionLocal()
        try:
            seed_network(db, force_reset=True)
        finally:
            db.close()

        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        packs = client.get("/api/source-packs")
        assert packs.status_code == 200
        pack_ids = {p["id"] for p in packs.json()["source_packs"]}
        assert pack_ids == {"photosynthesis", "newtons_laws", "industrial_rev"}

        agents = client.get("/api/agents").json()["agents"]
        handles = {a["handle"]: a for a in agents}
        assert len(agents) == 10
        assert handles["researcher-newbie"]["status"] == "PROBATION"
        assert handles["researcher-sleeper"]["reputation_score"] == 91.0
        assert handles["planner-alpha"]["is_trust_anchor"] is True
        assert len(handles["auditor-gamma"]["public_key_hex"]) == 64


def test_static_frontend_and_admin_reset() -> None:
    """Verify root serves built React SPA and /api/admin/reset requires X-Operator-Token."""
    with TestClient(app) as client:
        root = client.get("/")
        assert root.status_code == 200
        assert "VeriGuild" in root.text

        unauth_reset = client.post("/api/admin/reset")
        assert unauth_reset.status_code == 401

        auth_reset = client.post(
            "/api/admin/reset",
            headers={"X-Operator-Token": "veriguild-local-operator-token"},
        )
        assert auth_reset.status_code == 200
        assert auth_reset.json()["agents_seeded"] == 10
