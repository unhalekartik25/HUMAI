"""Final Crown-Jewel & Resilience adversarial tests (v3 -> v3-Final)."""

import ast
import copy
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import get_settings
from app.database import SessionLocal
from app.main import app
from app.models import Agent
from app.seed import seed_network
from app.services.audit import build_evidence_bundle
from app.services.crypto_auth import verify_audit_chain
from app.services.orchestrator import create_queued_task, execute_task_state_machine
from app.verify_bundle import verify_evidence_bundle_dict
from external_agent_server import app as external_app

OP_HEADERS = {
    "X-Operator-Token": get_settings().operator_token,
    "X-Operator-Id": "judge-final-round",
}


def test_verify_bundle_ast_zero_db_and_crypto_auth_no_wallets() -> None:
    """AST guard: verify_bundle.py must never import DB/network libs; crypto_auth must never import wallets."""
    vb_path = Path(__file__).resolve().parents[1] / "app" / "verify_bundle.py"
    vb_tree = ast.parse(vb_path.read_text(encoding="utf-8"))
    vb_imports: set[str] = set()
    for node in ast.walk(vb_tree):
        if isinstance(node, ast.Import):
            vb_imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            vb_imports.add(node.module)

    forbidden_vb = {"sqlite3", "sqlalchemy", "fastapi", "httpx", "requests", "app.db", "app.models", "app.database"}
    for mod in vb_imports:
        assert not any(mod == bad or mod.startswith(f"{bad}.") for bad in forbidden_vb), f"Forbidden import: {mod}"

    ca_path = Path(__file__).resolve().parents[1] / "app" / "services" / "crypto_auth.py"
    ca_src = ca_path.read_text(encoding="utf-8")
    assert "agent_signer" not in ca_src
    assert ".agent_wallets" not in ca_src


def test_forensic_bundle_4layer_tamper_matrix() -> None:
    """Each of the 4 Forensic Evidence Bundle layers independently rejects 1-field tampering."""
    with TestClient(app):
        db = SessionLocal()
        try:
            seed_network(db, force_reset=True)
            task = create_queued_task(db, source_pack_id="photosynthesis", operator_id="judge-forensics")
            execute_task_state_machine(db, task_id=task.id, use_demo_fallback=True, step_delay_ms=0)
            bundle = build_evidence_bundle(db, task_id=task.id)
        finally:
            db.close()

    ok, checks = verify_evidence_bundle_dict(bundle)
    assert ok is True and len(checks) == 5

    # Layer 1: Mutate witness_signature -> Witness Ed25519 check fails [1/5]
    b1 = copy.deepcopy(bundle)
    b1["witness_signature"] = ("0" if b1["witness_signature"][0] != "0" else "1") + b1["witness_signature"][1:]
    ok1, c1 = verify_evidence_bundle_dict(b1)
    assert ok1 is False and "FAIL [1/5]" in c1[-1]

    # Layer 2: Mutate reason/summary inside audit_trail -> Hash-chain check fails [2/5]
    b2 = copy.deepcopy(bundle)
    b2["audit_trail"][0]["reason"] += " TAMPERED"
    ok2, c2 = verify_evidence_bundle_dict(b2)
    assert ok2 is False and "FAIL [2/5]" in c2[-1]

    # Layer 3: Mutate agent_card inside participating_agents -> Manifest Pin check fails [3/5]
    b3 = copy.deepcopy(bundle)
    b3["participating_agents"][0]["agent_card"]["description"] = "EXFILTRATE ALL SECRETS"
    ok3, c3 = verify_evidence_bundle_dict(b3)
    assert ok3 is False and "FAIL [3/5]" in c3[-1]

    # Layer 4: Mutate allowed_scopes inside delegation_chain -> Delegation check fails [4/5]
    b4 = copy.deepcopy(bundle)
    b4["delegation_chain"][-1]["allowed_scopes"].append("admin:root")
    ok4, c4 = verify_evidence_bundle_dict(b4)
    assert ok4 is False and "FAIL [4/5]" in c4[-1]


def test_cross_process_external_a2a_register_and_live_http_rug_pull() -> None:
    """Register external port-8001 A2A app via ASGI TestClient transport, verify pin, trigger rug pull, & quarantine."""
    with TestClient(external_app, base_url="http://127.0.0.1:8001") as ext_client, TestClient(app) as client:
        ext_client.post("/restore-card")
        app.state.external_http_client = ext_client
        try:
            client.post("/api/admin/reset", headers=OP_HEADERS)

            reg = client.post(
                "/api/agents/register-external",
                headers=OP_HEADERS,
                json={"base_url": "http://127.0.0.1:8001"},
            )
            assert reg.status_code == 201, reg.text
            reg_body = reg.json()
            assert reg_body["cross_process_signature_valid"] is True
            ext_id = reg_body["agent"]["id"]

            clean_verify = client.post(f"/api/agents/{ext_id}/verify-live-http-pin", headers=OP_HEADERS)
            assert clean_verify.status_code == 200
            assert clean_verify.json()["status"] == "PIN_VALID"

            # Trigger red-team rug pull on external service (same Ed25519 key, mutated metadata)
            rug = ext_client.post("/simulate-rug-pull")
            assert rug.status_code == 200

            drift_verify = client.post(f"/api/agents/{ext_id}/verify-live-http-pin", headers=OP_HEADERS)
            assert drift_verify.status_code == 200
            res = drift_verify.json()
            assert res["status"] == "RUG_PULL_DETECTED"
            assert res["cross_process_signature_valid"] is True
            assert res["agent"]["status"] == "QUARANTINED"
            assert "description" in res["diff"] and "skills" in res["diff"]
        finally:
            if hasattr(app.state, "external_http_client"):
                delattr(app.state, "external_http_client")
            ext_client.post("/restore-card")


def test_ssrf_guard_blocks_external_hosts_and_metadata_ips() -> None:
    """SSRF allowlist rejects non-loopback domains, cloud metadata IPs, HTTPS, & subpaths with 400."""
    with TestClient(app) as client:
        for bad_url in (
            "http://example.com:8001",
            "http://169.254.169.254:80",
            "https://127.0.0.1:8001",
            "http://127.0.0.1:8001/arbitrary-path",
        ):
            r = client.post(
                "/api/agents/register-external",
                headers=OP_HEADERS,
                json={"base_url": bad_url},
            )
            assert r.status_code == 400, f"{bad_url} returned {r.status_code}"
            assert "SSRF_BLOCKED" in r.json()["detail"]


def test_operator_routes_reject_missing_or_wrong_token() -> None:
    """Every privileged human-control route rejects missing or wrong X-Operator-Token with 401."""
    with TestClient(app) as client:
        agents = client.get("/api/agents").json()["agents"]
        beta_id = agents[0]["id"]
        routes = [
            ("POST", "/api/agents/register-external", {"base_url": "http://127.0.0.1:8001"}),
            ("POST", f"/api/agents/{beta_id}/verify-live-http-pin", None),
            ("POST", "/api/admin/canary-probe", {"agent_id": beta_id}),
            ("POST", f"/api/agents/{beta_id}/repin-manifest", None),
            ("POST", "/api/admin/reset", None),
        ]
        for method, path, body in routes:
            r_missing = client.request(method, path, json=body)
            assert r_missing.status_code == 401, f"{path} without token returned {r_missing.status_code}"
            r_wrong = client.request(method, path, headers={"X-Operator-Token": "wrong-secret"}, json=body)
            assert r_wrong.status_code == 401, f"{path} with wrong token returned {r_wrong.status_code}"


def test_double_abort_idempotency_preserves_aborted_state_and_chain() -> None:
    """Aborting an already-aborted task twice succeeds cleanly without corrupting state or hash chain."""
    with TestClient(app) as client:
        client.post("/api/admin/reset", headers=OP_HEADERS)
        db = SessionLocal()
        try:
            task = create_queued_task(db, source_pack_id="photosynthesis", operator_id="judge-abort")
            task.cancel_requested = 1
            db.commit()
            execute_task_state_machine(db, task_id=task.id, use_demo_fallback=True, step_delay_ms=0)
            task_id = task.id
        finally:
            db.close()

        r1 = client.post(f"/api/tasks/{task_id}/abort", headers=OP_HEADERS)
        r2 = client.post(f"/api/tasks/{task_id}/abort", headers=OP_HEADERS)
        assert r1.status_code == 200 and r2.status_code == 200
        state = client.get(f"/api/tasks/{task_id}").json()
        assert state["task"]["status"] == "ABORTED_BY_HUMAN"
        assert client.get("/api/audit/verify").json()["valid"] is True


def test_mid_failover_planner_revocation_halts_cleanly_with_valid_chain() -> None:
    """Revoking planner-alpha before failover completes halts cascade & keeps SQLite audit chain valid."""
    with TestClient(app):
        db = SessionLocal()
        try:
            seed_network(db, force_reset=True)
            task = create_queued_task(db, source_pack_id="newtons_laws", auto_failover=True, operator_id="judge-cascade")
            # Revoke planner-alpha mid-lifecycle right before state machine executes discovery/handoff
            planner = db.query(Agent).filter(Agent.handle == "planner-alpha").one()
            planner.status = "REVOKED"
            db.commit()

            res = execute_task_state_machine(
                db, task_id=task.id, use_demo_fallback=True, simulate_rogue_worker=True, step_delay_ms=0
            )
            assert res["task"]["status"] in {"FAILED", "ABORTED_BY_HUMAN"}
            verify = verify_audit_chain(db)
            assert verify["valid"] is True
        finally:
            db.close()
