"""Thin FastAPI router for VeriGuild v3 /api endpoints."""

import json
import threading
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.data.source_packs import SOURCE_PACKS
from app.database import SessionLocal, get_db
from app.models import (
    Agent,
    AgentKeyHistory,
    AuditLog,
    DelegationTicket,
    DiscoveryReceipt,
    Task,
)
from app.schemas import (
    AgentControlRequest,
    AgentCreateRequest,
    AgentKeyRotateRequest,
    AgentListResponse,
    AgentProfile,
    AttackResultResponse,
    AttackTriggerRequest,
    AuditLogEntry,
    AuditLogListResponse,
    AuditVerifyResponse,
    CanaryProbeRequest,
    ExternalAgentRegisterRequest,
    ReviewSubmitRequest,
    TaskRunRequest,
)
from app.seed import seed_network
from app.services.attacks import (
    simulate_bad_work_attack,
    simulate_fake_reviews_attack,
    simulate_impersonation_attack,
    simulate_manifest_rug_pull_attack,
    simulate_policy_laundering_attack,
    simulate_scope_escalation_attack,
    simulate_sleeper_cascading_poison_attack,
)
from app.services.audit import build_evidence_bundle, derive_liability_verdict
from app.services.canary import run_canary_probe
from app.services.crypto_auth import (
    get_client_ip,
    hash_ip,
    record_audit_log,
    require_operator,
    verify_audit_chain,
    verify_signed_envelope,
)
from app.services.discovery import compute_confidence_trust
from app.services.manifest_pin import (
    build_a2a_agent_card,
    canonical_manifest_json,
    compute_manifest_hash,
    detailed_manifest_diff,
    fetch_external_json,
    validate_external_agent_url,
    verify_external_cross_process_signature,
)
from app.services.orchestrator import create_queued_task, execute_task_state_machine
from app.services.rate_limit import check_rate_limit, reset_rate_limits
from app.services.reputation import submit_signed_review
from app.services.witness_signer import get_witness_public_key_hex

router = APIRouter(prefix="/api")


def _to_agent_profile(agent: Agent) -> AgentProfile:
    confidence_trust, _ = compute_confidence_trust(agent)
    live_card = json.loads(agent.live_manifest_json or "{}")
    live_hash = compute_manifest_hash(live_card) if live_card else ""
    pin_valid = (not agent.pinned_manifest_hash) or (live_hash == agent.pinned_manifest_hash)
    return AgentProfile(
        id=agent.id,
        handle=agent.handle,
        owner_id=agent.owner_id,
        public_key_hex=agent.public_key_hex,
        capabilities=json.loads(agent.capabilities_json),
        allowed_scopes=json.loads(agent.allowed_scopes_json),
        pinned_manifest_hash=agent.pinned_manifest_hash,
        manifest_pin_valid=pin_valid,
        external_url=agent.external_url,
        agent_card=live_card,
        reputation_score=agent.reputation_score,
        confidence_trust=confidence_trust,
        trust_trials=agent.trust_trials,
        is_trust_anchor=bool(agent.is_trust_anchor),
        status=agent.status,  # type: ignore[arg-type]
        max_tasks_per_hour=agent.max_tasks_per_hour,
        tasks_used_this_hour=agent.tasks_used_this_hour,
        created_at=agent.created_at,
    )


def _run_task_bg(
    task_id: str,
    use_demo_fallback: bool,
    simulate_rogue_worker: bool,
    simulate_poison_pill: bool,
    simulate_policy_laundering: bool,
    step_delay_ms: int,
    client_ip: str,
) -> None:
    db = SessionLocal()
    try:
        execute_task_state_machine(
            db,
            task_id=task_id,
            use_demo_fallback=use_demo_fallback,
            simulate_rogue_worker=simulate_rogue_worker,
            simulate_poison_pill=simulate_poison_pill,
            simulate_policy_laundering=simulate_policy_laundering,
            step_delay_ms=step_delay_ms,
            client_ip=client_ip,
        )
    finally:
        db.close()


@router.get("/source-packs", tags=["curriculum"])
def list_source_packs() -> dict:
    """Return available EdTech curriculum source packs."""
    return {"source_packs": list(SOURCE_PACKS.values())}


@router.get("/witness/public-key", tags=["audit"])
def get_witness_pubkey() -> dict:
    """Publish the Independent Witness Notary Ed25519 public key."""
    return {"witness_public_key_hex": get_witness_public_key_hex()}


@router.get("/agents", response_model=AgentListResponse, tags=["agents"])
def list_agents(
    status_filter: Literal["ACTIVE", "PROBATION", "PAUSED", "REVOKED", "QUARANTINED"] | None = Query(
        default=None, alias="status"
    ),
    db: Session = Depends(get_db),
) -> AgentListResponse:
    """List agent profiles with A2A manifest pin status, confidence trust & lease usage."""
    stmt = select(Agent).order_by(desc(Agent.reputation_score))
    if status_filter:
        stmt = stmt.where(Agent.status == status_filter)
    agents = list(db.scalars(stmt).all())
    return AgentListResponse(agents=[_to_agent_profile(a) for a in agents])


@router.get("/agents/{agent_id}/.well-known/agent-card.json", tags=["agents"])
def get_agent_card(agent_id: str, db: Session = Depends(get_db)) -> dict:
    """Serve the agent's live presented A2A v1.0 Agent Card JSON."""
    agent = db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
    return json.loads(agent.live_manifest_json or "{}")


@router.post("/agents", response_model=dict, status_code=status.HTTP_201_CREATED, tags=["agents"])
def register_agent(
    payload: AgentCreateRequest,
    request: Request,
    operator_id: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict:
    """Register a new agent under PROBATION with pinned A2A v1.0 Agent Card."""
    existing = db.scalar(
        select(Agent).where((Agent.handle == payload.handle) | (Agent.public_key_hex == payload.public_key_hex))
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Agent handle or public key already exists",
        )

    agent = Agent(
        handle=payload.handle,
        owner_id=payload.owner_id,
        public_key_hex=payload.public_key_hex.lower(),
        capabilities_json=json.dumps(payload.capabilities),
        allowed_scopes_json=json.dumps(payload.allowed_scopes),
        status="PROBATION",
        max_tasks_per_hour=payload.max_tasks_per_hour,
        created_at=datetime.now(UTC),
    )
    db.add(agent)
    db.flush()

    card = build_a2a_agent_card(
        agent_id=agent.id,
        handle=agent.handle,
        description=payload.description,
        capabilities=payload.capabilities,
        allowed_scopes=payload.allowed_scopes,
    )
    card_json = canonical_manifest_json(card)
    agent.pinned_manifest_json = card_json
    agent.pinned_manifest_hash = compute_manifest_hash(card)
    agent.live_manifest_json = card_json
    db.commit()

    record_audit_log(
        db,
        actor_type="HUMAN",
        actor_id=operator_id,
        action="AGENT_REGISTERED",
        reason=(
            f"Operator '{operator_id}' registered '{agent.handle}' (PROBATION, "
            f"pin={agent.pinned_manifest_hash[:12]}..., lease={agent.max_tasks_per_hour}/hr)."
        ),
        metadata={"agent_id": agent.id, "pinned_manifest_hash": agent.pinned_manifest_hash},
        client_ip=get_client_ip(request),
    )
    return {"agent": _to_agent_profile(agent)}


@router.post("/agents/{agent_id}/rotate-key", response_model=dict, tags=["agents"])
def rotate_agent_key(
    agent_id: str,
    payload: AgentKeyRotateRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> dict:
    """Rotate an agent's Ed25519 key; payload MUST be signed by its CURRENT (old) private key."""
    body = {
        "new_public_key_hex": payload.new_public_key_hex.lower(),
        "reason": payload.reason,
        "rotated_at": payload.rotated_at,
    }
    agent = verify_signed_envelope(
        db,
        agent_id=agent_id,
        method="POST",
        path=f"/api/agents/{agent_id}/rotate-key",
        timestamp_utc=payload.timestamp_utc,
        nonce=payload.nonce,
        body=body,
        signature_hex=payload.signature_hex,
        allow_probation=True,
    )

    old_pub = agent.public_key_hex
    db.add(
        AgentKeyHistory(
            agent_id=agent.id,
            public_key_hex=old_pub,
            rotation_reason=payload.reason,
            rotation_signature_hex=payload.signature_hex,
            rotated_at=datetime.now(UTC),
        )
    )
    agent.public_key_hex = payload.new_public_key_hex.lower()
    db.commit()

    record_audit_log(
        db,
        actor_type="AGENT",
        actor_id=agent.id,
        action="AGENT_KEY_ROTATED",
        reason=(
            f"'{agent.handle}' rotated Ed25519 key (old={old_pub[:12]}... -> "
            f"new={agent.public_key_hex[:12]}...): {payload.reason}"
        ),
        metadata={"old_public_key_hex": old_pub, "new_public_key_hex": agent.public_key_hex},
        client_ip=get_client_ip(request),
    )
    return {"agent": _to_agent_profile(agent), "previous_key_archived": old_pub}


@router.post("/agents/{agent_id}/repin-manifest", response_model=dict, tags=["agents"])
def repin_agent_manifest(
    agent_id: str,
    request: Request,
    operator_id: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict:
    """Human operator approves a live A2A Agent Card upgrade and updates pinned_manifest_hash."""
    agent = db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

    live_card = json.loads(agent.live_manifest_json or "{}")
    new_json = canonical_manifest_json(live_card)
    new_hash = compute_manifest_hash(live_card)
    old_hash = agent.pinned_manifest_hash
    agent.pinned_manifest_json = new_json
    agent.pinned_manifest_hash = new_hash
    if agent.status == "QUARANTINED":
        agent.status = "ACTIVE"
    db.commit()

    record_audit_log(
        db,
        actor_type="HUMAN",
        actor_id=operator_id,
        action="MANIFEST_REPINNED",
        reason=(
            f"Operator '{operator_id}' approved and re-pinned A2A manifest for '{agent.handle}' "
            f"({old_hash[:12]}... -> {new_hash[:12]}...)."
        ),
        metadata={"agent_id": agent.id, "old_hash": old_hash, "new_hash": new_hash},
        client_ip=get_client_ip(request),
    )
    return {"agent": _to_agent_profile(agent)}


@router.post("/agents/register-external", response_model=dict, status_code=status.HTTP_201_CREATED, tags=["agents"])
def register_external_agent(
    payload: ExternalAgentRegisterRequest,
    request: Request,
    operator_id: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict:
    """Fetch A2A v1.0 Agent Card from a loopback external HTTP server, verify key, & SHA-256 pin it."""
    base_url = validate_external_agent_url(payload.base_url)
    http_client = getattr(request.app.state, "external_http_client", None)
    card = fetch_external_json(f"{base_url}/.well-known/agent-card.json", http_client=http_client)

    handle = str(card.get("name") or card.get("agent_id") or "").strip()
    owner_id = str(card.get("owner_id") or "external-partner-corp").strip()
    pub_hex = str(card.get("public_key_hex") or "").strip().lower()
    if not handle or len(pub_hex) != 64:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="External Agent Card missing valid 'name' or 64-hex 'public_key_hex'.",
        )

    expected_agent_id = str(card.get("agent_id") or handle)
    sig_valid = verify_external_cross_process_signature(
        base_url=base_url,
        expected_public_key_hex=pub_hex,
        expected_agent_id=expected_agent_id,
        http_client=http_client,
    )
    if not sig_valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="EXTERNAL_KEY_PROOF_FAILED: External process failed Ed25519 /sign-probe challenge.",
        )

    caps_raw = [
        str(skill.get("id", "")).removeprefix("skill-")
        for skill in (card.get("skills") or [])
        if isinstance(skill, dict) and skill.get("id")
    ] or ["research", "synthesis", "citation"]
    scopes_raw = list(
        (card.get("capabilities") or {}).get("declaredScopes") or ["research:submit"]
    )
    card_json = canonical_manifest_json(card)
    card_hash = compute_manifest_hash(card)

    existing = db.scalar(select(Agent).where(Agent.handle == handle))
    if existing is not None:
        if existing.external_url is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Handle '{handle}' belongs to a local agent.",
            )
        existing.owner_id = owner_id
        existing.public_key_hex = pub_hex
        existing.capabilities_json = json.dumps(caps_raw)
        existing.allowed_scopes_json = json.dumps(scopes_raw)
        existing.pinned_manifest_json = card_json
        existing.pinned_manifest_hash = card_hash
        existing.live_manifest_json = card_json
        existing.external_url = base_url
        existing.status = "ACTIVE"
        existing.reputation_score = max(existing.reputation_score, 78.0)
        agent = existing
    else:
        agent = Agent(
            handle=handle,
            owner_id=owner_id,
            public_key_hex=pub_hex,
            capabilities_json=json.dumps(caps_raw),
            allowed_scopes_json=json.dumps(scopes_raw),
            pinned_manifest_json=card_json,
            pinned_manifest_hash=card_hash,
            live_manifest_json=card_json,
            external_url=base_url,
            reputation_score=78.0,
            trust_wins=8.0,
            trust_trials=10,
            status="ACTIVE",
            max_tasks_per_hour=20,
            created_at=datetime.now(UTC),
        )
        db.add(agent)
    db.commit()
    db.refresh(agent)

    record_audit_log(
        db,
        actor_type="HUMAN",
        actor_id=operator_id,
        action="EXTERNAL_AGENT_REGISTERED",
        reason=(
            f"Operator '{operator_id}' fetched live A2A v1.0 card from {base_url}, verified cross-process "
            f"Ed25519 signature, & pinned SHA-256 ({card_hash[:12]}...) for '{agent.handle}'."
        ),
        metadata={"agent_id": agent.id, "external_url": base_url, "pinned_manifest_hash": card_hash},
        client_ip=get_client_ip(request),
    )
    return {
        "agent": _to_agent_profile(agent),
        "pinned_hash": agent.pinned_manifest_hash,
        "cross_process_signature_valid": sig_valid,
    }


@router.post("/agents/{agent_id}/verify-live-http-pin", response_model=dict, tags=["agents"])
def verify_live_http_pin(
    agent_id: str,
    request: Request,
    operator_id: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict:
    """Re-fetch an external agent's live /.well-known/agent-card.json and detect any rug-pull drift."""
    agent = db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
    if not agent.external_url:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Agent does not have an external HTTP endpoint.",
        )

    base_url = validate_external_agent_url(agent.external_url)
    http_client = getattr(request.app.state, "external_http_client", None)
    live_card = fetch_external_json(f"{base_url}/.well-known/agent-card.json", http_client=http_client)
    expected_agent_id = str(live_card.get("agent_id") or agent.handle)
    sig_valid = verify_external_cross_process_signature(
        base_url=base_url,
        expected_public_key_hex=agent.public_key_hex,
        expected_agent_id=expected_agent_id,
        http_client=http_client,
    )

    pinned_card = json.loads(agent.pinned_manifest_json or "{}")
    agent.live_manifest_json = canonical_manifest_json(live_card)
    live_hash = compute_manifest_hash(live_card)

    if live_hash == agent.pinned_manifest_hash:
        db.commit()
        record_audit_log(
            db,
            actor_type="HUMAN",
            actor_id=operator_id,
            action="LIVE_HTTP_MANIFEST_PIN_VERIFIED",
            reason=(
                f"Operator '{operator_id}' verified live HTTP A2A pin for '{agent.handle}' at {base_url} "
                f"({live_hash[:12]}... matches pin, cross_process_sig={sig_valid})."
            ),
            metadata={"agent_id": agent.id, "pinned_hash": agent.pinned_manifest_hash, "live_hash": live_hash},
            client_ip=get_client_ip(request),
        )
        return {
            "status": "PIN_VALID",
            "pinned_hash": agent.pinned_manifest_hash,
            "live_hash": live_hash,
            "diff": {},
            "changed_fields": [],
            "cross_process_signature_valid": sig_valid,
            "agent": _to_agent_profile(agent),
        }

    diff_obj = detailed_manifest_diff(pinned_card, live_card)
    changed_fields = list(diff_obj.keys())
    agent.status = "QUARANTINED"
    from app.services.reputation import adjust_reputation

    new_rep = adjust_reputation(db, agent, -20.0, record_trial=True, is_success=False)
    db.commit()

    record_audit_log(
        db,
        actor_type="SYSTEM",
        actor_id="live-http-manifest-pin-gate",
        action="LIVE_HTTP_MANIFEST_RUG_PULL_DETECTED",
        reason=(
            f"Operator '{operator_id}' detected live HTTP A2A Rug Pull on '{agent.handle}' ({base_url})! "
            f"Valid Ed25519 signature={sig_valid}, YET live SHA-256 ({live_hash[:12]}...) != "
            f"pinned ({agent.pinned_manifest_hash[:12]}...). Changed: {changed_fields}. Quarantined & slashed to {new_rep}."
        ),
        metadata={
            "agent_id": agent.id,
            "external_url": base_url,
            "pinned_hash": agent.pinned_manifest_hash,
            "live_hash": live_hash,
            "diff": diff_obj,
            "cross_process_signature_valid": sig_valid,
        },
        client_ip=get_client_ip(request),
    )
    return {
        "status": "RUG_PULL_DETECTED",
        "pinned_hash": agent.pinned_manifest_hash,
        "live_hash": live_hash,
        "diff": diff_obj,
        "changed_fields": changed_fields,
        "cross_process_signature_valid": sig_valid,
        "agent": _to_agent_profile(agent),
    }


@router.post("/agents/{agent_id}/control", response_model=dict, tags=["agents"])
def control_agent(
    agent_id: str,
    payload: AgentControlRequest,
    request: Request,
    operator_id: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict:
    """Human operator Pause, Revoke (Kill Switch), or Restore control."""
    agent = db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

    prev_status = agent.status
    agent.status = payload.status
    db.commit()

    log = record_audit_log(
        db,
        actor_type="HUMAN",
        actor_id=operator_id,
        action="HUMAN_KILL_SWITCH" if payload.status == "REVOKED" else "HUMAN_AGENT_CONTROL",
        reason=f"Operator '{operator_id}' changed '{agent.handle}' from {prev_status} to {payload.status}: {payload.reason}",
        metadata={"agent_id": agent.id, "prev_status": prev_status, "new_status": payload.status},
        client_ip=get_client_ip(request),
    )
    return {"agent": _to_agent_profile(agent), "audit_log_id": log.id}


@router.post("/tasks/start", status_code=status.HTTP_202_ACCEPTED, tags=["tasks"])
def start_task_async(
    payload: TaskRunRequest,
    request: Request,
    operator_id: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict:
    """Queue an EdTech task and run step-gated orchestration asynchronously."""
    ip = get_client_ip(request)
    check_rate_limit(f"tasks:{hash_ip(ip)}", max_requests=25, window_seconds=60)
    task = create_queued_task(
        db,
        source_pack_id=payload.source_pack_id,
        auto_failover=payload.auto_failover,
        max_failovers=payload.max_failovers,
        policy_invariants=payload.policy_invariants,
        operator_id=operator_id,
        client_ip=ip,
    )
    threading.Thread(
        target=_run_task_bg,
        args=(
            task.id,
            payload.use_demo_fallback,
            payload.simulate_rogue_worker,
            payload.simulate_poison_pill,
            payload.simulate_policy_laundering,
            payload.step_delay_ms,
            ip,
        ),
        daemon=True,
    ).start()
    return {
        "task_id": task.id,
        "status": task.status,
        "root_intent_hash": task.root_intent_hash,
        "policy_envelope_hash": task.policy_envelope_hash,
    }


@router.post("/tasks/run", response_model=dict, tags=["tasks"])
def run_task_sync(
    payload: TaskRunRequest,
    request: Request,
    operator_id: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict:
    """Run an EdTech task synchronously end-to-end (convenient for CLI/tests)."""
    ip = get_client_ip(request)
    check_rate_limit(f"tasks:{hash_ip(ip)}", max_requests=25, window_seconds=60)
    task = create_queued_task(
        db,
        source_pack_id=payload.source_pack_id,
        auto_failover=payload.auto_failover,
        max_failovers=payload.max_failovers,
        policy_invariants=payload.policy_invariants,
        operator_id=operator_id,
        client_ip=ip,
    )
    return execute_task_state_machine(
        db,
        task_id=task.id,
        use_demo_fallback=payload.use_demo_fallback,
        simulate_rogue_worker=payload.simulate_rogue_worker,
        simulate_poison_pill=payload.simulate_poison_pill,
        simulate_policy_laundering=payload.simulate_policy_laundering,
        step_delay_ms=payload.step_delay_ms,
        client_ip=ip,
    )


@router.get("/tasks/{task_id}", response_model=dict, tags=["tasks"])
def get_task_status(task_id: str, db: Session = Depends(get_db)) -> dict:
    """Poll live task state, Decision Receipts, Attenuated Delegation Tree, and Brief."""
    task = db.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found")

    receipts = list(db.scalars(select(DiscoveryReceipt).where(DiscoveryReceipt.task_id == task_id)).all())
    tickets = list(
        db.scalars(
            select(DelegationTicket)
            .where(DelegationTicket.task_id == task_id)
            .order_by(DelegationTicket.depth.asc(), DelegationTicket.created_at.asc())
        ).all()
    )
    parsed_result = json.loads(task.result_json) if task.result_json else {}

    return {
        "task": {
            "id": task.id,
            "source_pack_id": task.source_pack_id,
            "title": task.title,
            "root_intent_hash": task.root_intent_hash,
            "status": task.status,
            "quality_verdict": task.quality_verdict,
            "current_worker_id": task.current_worker_id,
            "failover_count": task.failover_count,
            "cancel_requested": bool(task.cancel_requested),
            "created_at": task.created_at,
            "updated_at": task.updated_at,
        },
        "policy_envelope": json.loads(task.policy_envelope_json) if task.policy_envelope_json and task.policy_envelope_json != "{}" else None,
        "liability_verdict": derive_liability_verdict(db, task=task),
        "discovery_receipts": [
            {
                "id": r.id,
                "role": r.role,
                "selected_agent_id": r.selected_agent_id,
                "candidates": json.loads(r.candidates_json),
                "rejected": json.loads(r.rejected_json),
                "requester_signature_hex": r.requester_signature_hex,
            }
            for r in receipts
        ],
        "delegation_tickets": [
            {
                "ticket_id": t.id,
                "task_id": t.task_id,
                "parent_ticket_id": t.parent_ticket_id,
                "depth": t.depth,
                "root_intent_hash": t.root_intent_hash,
                "policy_envelope_hash": t.policy_envelope_hash,
                "issuer_id": t.issuer_id,
                "assignee_id": t.assignee_id,
                "allowed_scope": t.allowed_scope,
                "allowed_scopes": json.loads(t.allowed_scopes_json) if t.allowed_scopes_json else [t.allowed_scope],
                "used": bool(t.used),
                "revoked": bool(t.revoked),
                "expires_at": t.expires_at.isoformat(),
                "signature_hex": t.signature_hex,
            }
            for t in tickets
        ],
        "failover_events": parsed_result.get("failover_events", []),
        "plan": parsed_result.get("plan"),
        "brief": parsed_result.get("brief"),
        "audit": parsed_result.get("audit"),
        "receipt_ids": parsed_result.get("receipt_ids", []),
        "engine_used": parsed_result.get("engine_used"),
    }


@router.get("/tasks/{task_id}/evidence-bundle", tags=["tasks"])
def export_evidence_bundle(
    task_id: str,
    download: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Export self-contained Witness-signed Forensic Evidence Bundle JSON."""
    bundle = build_evidence_bundle(db, task_id=task_id)
    headers = (
        {"Content-Disposition": f'attachment; filename="veriguild-evidence-{task_id[:8]}.json"'}
        if download
        else {}
    )
    return JSONResponse(content=bundle, headers=headers)


@router.post("/tasks/{task_id}/abort", response_model=dict, tags=["tasks"])
def abort_task(
    task_id: str,
    request: Request,
    operator_id: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict:
    """Signal a running task to abort immediately at its next step/slice check."""
    task = db.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found")
    task.cancel_requested = 1
    task.updated_at = datetime.now(UTC)
    db.commit()
    record_audit_log(
        db,
        actor_type="HUMAN",
        actor_id=operator_id,
        action="TASK_ABORT_REQUESTED",
        reason=f"Operator '{operator_id}' requested immediate abort for task '{task_id[:8]}'.",
        metadata={"task_id": task_id},
        client_ip=get_client_ip(request),
    )
    return {"task_id": task_id, "cancel_requested": True}


@router.post("/reviews", response_model=dict, status_code=status.HTTP_201_CREATED, tags=["reviews"])
def create_review(
    payload: ReviewSubmitRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> dict:
    """Submit a canonical Ed25519-signed peer review bound to a valid task receipt."""
    review, new_rep = submit_signed_review(
        db,
        receipt_id=payload.receipt_id,
        reviewer_agent_id=payload.reviewer_agent_id,
        target_agent_id=payload.target_agent_id,
        raw_rating=payload.raw_rating,
        nonce=payload.nonce,
        timestamp_utc=payload.timestamp_utc,
        signature_hex=payload.signature_hex,
        defenses_enabled=True,
        client_ip=get_client_ip(request),
    )
    db.commit()
    return {
        "review": {
            "id": review.id,
            "receipt_id": review.receipt_id,
            "raw_rating": review.raw_rating,
            "effective_weight": review.effective_weight,
            "reputation_delta": review.reputation_delta,
        },
        "new_reputation": new_rep,
    }


@router.post("/attacks/{attack_type}", response_model=AttackResultResponse, tags=["attacks"])
def run_attack(
    attack_type: Literal[
        "impersonation",
        "fake-reviews",
        "bad-work",
        "scope-escalation",
        "manifest-rug-pull",
        "sleeper-cascading-poison",
        "policy-laundering",
    ],
    request: Request,
    payload: AttackTriggerRequest | None = None,
    _operator_id: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> AttackResultResponse:
    """Run one of the 7 adversarial attacks with Defenses ON or OFF."""
    defenses = payload.defenses_enabled if payload is not None else True
    ip = get_client_ip(request)
    dispatch = {
        "impersonation": simulate_impersonation_attack,
        "fake-reviews": simulate_fake_reviews_attack,
        "bad-work": simulate_bad_work_attack,
        "scope-escalation": simulate_scope_escalation_attack,
        "manifest-rug-pull": simulate_manifest_rug_pull_attack,
        "sleeper-cascading-poison": simulate_sleeper_cascading_poison_attack,
        "policy-laundering": simulate_policy_laundering_attack,
    }
    res = dispatch[attack_type](db, defenses_enabled=defenses, client_ip=ip)
    return AttackResultResponse(**res)


@router.post("/admin/canary-probe", response_model=dict, tags=["admin"])
def trigger_canary_probe(
    payload: CanaryProbeRequest,
    request: Request,
    operator_id: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict:
    """Run a Stealth Canary / Honeypot probe on a selected agent."""
    return run_canary_probe(
        db,
        agent_id=payload.agent_id,
        operator_id=operator_id,
        defenses_enabled=payload.defenses_enabled,
        client_ip=get_client_ip(request),
    )


@router.post("/admin/reset", response_model=dict, tags=["admin"])
def reset_demo_state(
    request: Request,
    operator_id: str = Depends(require_operator),
    db: Session = Depends(get_db),
) -> dict:
    """Reset database cleanly to the 10-agent seeded baseline and reset rate limits."""
    seed_network(db, force_reset=True)
    reset_rate_limits()
    record_audit_log(
        db,
        actor_type="HUMAN",
        actor_id=operator_id,
        action="DEMO_STATE_RESET",
        reason=f"Operator '{operator_id}' reset database to clean 10-agent seeded baseline.",
        metadata={},
        client_ip=get_client_ip(request),
    )
    return {"status": "reset", "agents_seeded": 10}


@router.get("/audit-logs", response_model=AuditLogListResponse, tags=["audit"])
def list_audit_logs(
    limit: int = Query(default=60, ge=1, le=300),
    action: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> AuditLogListResponse:
    """Return chronological hash-chained 'what and why' audit trail."""
    stmt = select(AuditLog).order_by(desc(AuditLog.id)).limit(limit)
    if action:
        stmt = select(AuditLog).where(AuditLog.action.contains(action)).order_by(desc(AuditLog.id)).limit(limit)
    logs = list(db.scalars(stmt).all())
    return AuditLogListResponse(
        logs=[
            AuditLogEntry(
                id=entry.id,
                actor_type=entry.actor_type,  # type: ignore[arg-type]
                actor_id=entry.actor_id,
                actor_ip_hash=entry.actor_ip_hash,
                action=entry.action,
                reason=entry.reason,
                metadata=json.loads(entry.metadata_json),
                prev_hash=entry.prev_hash,
                entry_hash=entry.entry_hash,
                created_at_iso=entry.created_at_iso,
            )
            for entry in logs
        ]
    )


@router.get("/audit/verify", response_model=AuditVerifyResponse, tags=["audit"])
def verify_audit_log_chain(db: Session = Depends(get_db)) -> AuditVerifyResponse:
    """Verify SHA-256 hash chain integrity across all audit_logs rows."""
    return AuditVerifyResponse(**verify_audit_chain(db))
