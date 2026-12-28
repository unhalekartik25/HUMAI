"""Forensic Evidence Bundle builder & Black-Box Flight Recorder Liability Verdicts."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Agent, AuditLog, DelegationTicket, DiscoveryReceipt, Task
from app.services.policy_envelope import build_policy_envelope
from app.services.witness_signer import get_witness_public_key_hex, sign_witness_checkpoint


def _canonical_sha256(obj: object) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def derive_liability_verdict(
    db: Session,
    *,
    task: Task,
    audit_rows: list[AuditLog] | None = None,
) -> dict[str, Any]:
    """Deterministically attribute cross-owner fault from audit trail, chain & task state."""
    rows = (
        audit_rows
        if audit_rows is not None
        else list(db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all())
    )
    all_agents = {a.id: a for a in db.scalars(select(Agent)).all()}
    agents_by_handle = {a.handle: a for a in all_agents.values()}

    task_rows = [
        r for r in rows if task.id in (r.metadata_json or "") or task.id[:8] in (r.reason or "")
    ]

    def _meta(row: AuditLog) -> dict[str, Any]:
        try:
            return json.loads(row.metadata_json or "{}")
        except json.JSONDecodeError:
            return {}

    for r in reversed(task_rows):
        if r.action == "POLICY_LAUNDERING_DETECTED":
            m = _meta(r)
            handle = m.get("offending_agent_id")
            owner = m.get("offending_owner_id")
            return {
                "status": "FAULT_ATTRIBUTED",
                "faulty_agent_id": handle,
                "faulty_owner_id": owner,
                "faulty_hop": m.get("hop", 1),
                "violation_code": "POLICY_LAUNDERING_DETECTED",
                "violated_invariants": m.get("violated_invariants", []),
                "summary": f"Policy laundering attributed to '{handle}' (owner '{owner}') at hop {m.get('hop', 1)}.",
            }

    if task.status == "POISON_PILL_ESCALATED":
        bad_worker = next((r for r in task_rows if r.action == "BAD_WORK_CAUGHT_QUARANTINED"), None)
        handle = None
        owner = None
        if bad_worker:
            for h, ag in agents_by_handle.items():
                if f"'{h}'" in bad_worker.reason:
                    handle, owner = h, ag.owner_id
                    break
        return {
            "status": "ESCALATED_NEEDS_HUMAN_TRIAGE",
            "faulty_agent_id": handle,
            "faulty_owner_id": owner,
            "faulty_hop": 1 if handle else None,
            "violation_code": "POISON_PILL_CIRCUIT_BREAKER",
            "violated_invariants": ["strict_source_grounding"],
            "summary": "Task tripped POISON_PILL_CIRCUIT_BREAKER after repeated failures; escalated without fleet quarantine.",
        }

    for r in reversed(task_rows):
        if r.action in {"MANIFEST_RUG_PULL_DETECTED", "LIVE_HTTP_MANIFEST_RUG_PULL_DETECTED"}:
            m = _meta(r)
            ag = all_agents.get(str(m.get("agent_id", "")))
            handle = m.get("handle") or (ag.handle if ag else None)
            owner = ag.owner_id if ag else None
            return {
                "status": "FAULT_ATTRIBUTED",
                "faulty_agent_id": handle,
                "faulty_owner_id": owner,
                "faulty_hop": 1,
                "violation_code": "MANIFEST_RUG_PULL_DETECTED",
                "violated_invariants": ["pinned_manifest_hash"],
                "summary": f"Post-approval A2A manifest rug pull attributed to '{handle}' (owner '{owner}').",
            }

    for r in reversed(task_rows):
        if r.action == "ANCESTOR_REVOKED":
            m = _meta(r)
            handle = m.get("revoked_ancestor")
            ag = agents_by_handle.get(str(handle)) if handle else None
            return {
                "status": "FAULT_ATTRIBUTED",
                "faulty_agent_id": handle,
                "faulty_owner_id": ag.owner_id if ag else None,
                "faulty_hop": 0,
                "violation_code": "ANCESTOR_REVOKED",
                "violated_invariants": ["active_delegation_chain"],
                "summary": f"Downstream delegation invalidated after ancestor '{handle}' was revoked.",
            }

    for r in reversed(task_rows):
        if r.action == "BAD_WORK_CAUGHT_QUARANTINED":
            handle = None
            owner = None
            for h, ag in agents_by_handle.items():
                if f"'{h}'" in r.reason and r.actor_id != ag.id:
                    handle, owner = h, ag.owner_id
                    break
            return {
                "status": "FAULT_ATTRIBUTED",
                "faulty_agent_id": handle,
                "faulty_owner_id": owner,
                "faulty_hop": 1,
                "violation_code": "BAD_WORK_OR_PROMPT_INJECTION",
                "violated_invariants": ["strict_source_grounding", "require_citation_ids"],
                "summary": f"Fabricated facts or prompt injection attributed to '{handle}' (owner '{owner}').",
            }

    if task.status == "ABORTED_BY_HUMAN" or any(r.action == "TASK_ABORTED_BY_HUMAN" for r in task_rows):
        return {
            "status": "ESCALATED_NEEDS_HUMAN_TRIAGE",
            "faulty_agent_id": None,
            "faulty_owner_id": None,
            "faulty_hop": None,
            "violation_code": "TASK_ABORTED_BY_HUMAN",
            "violated_invariants": [],
            "summary": "Task halted mid-flight by human operator kill switch; uncommitted rewards rolled back.",
        }

    return {
        "status": "CLEAN_EXECUTION",
        "faulty_agent_id": None,
        "faulty_owner_id": None,
        "faulty_hop": None,
        "violation_code": None,
        "violated_invariants": [],
        "summary": "All hops respected sealed policy invariants, manifest pins, and attenuated delegation scopes.",
    }


def build_evidence_bundle(db: Session, *, task_id: str) -> dict:
    """Export self-contained, Witness-signed Forensic Evidence Bundle for offline verification."""
    task = db.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found")

    receipts = list(
        db.scalars(
            select(DiscoveryReceipt).where(DiscoveryReceipt.task_id == task_id).order_by(DiscoveryReceipt.created_at.asc())
        ).all()
    )
    tickets = list(
        db.scalars(
            select(DelegationTicket)
            .where(DelegationTicket.task_id == task_id)
            .order_by(DelegationTicket.depth.asc(), DelegationTicket.created_at.asc())
        ).all()
    )

    agent_ids: set[str] = {task.requester_agent_id}
    if task.assigned_team_json:
        for val in json.loads(task.assigned_team_json).values():
            if isinstance(val, str):
                agent_ids.add(val)
    for t in tickets:
        agent_ids.add(t.assignee_id)
        if t.id != task.root_ticket_id:
            agent_ids.add(t.issuer_id)

    agents = list(db.scalars(select(Agent).where(Agent.id.in_(agent_ids))).all())
    participating_agents = [
        {
            "agent_id": a.id,
            "handle": a.handle,
            "owner_id": a.owner_id,
            "public_key_hex": a.public_key_hex,
            "status": a.status,
            "pinned_manifest_hash": a.pinned_manifest_hash,
            "agent_card": json.loads(a.pinned_manifest_json or "{}"),
        }
        for a in sorted(agents, key=lambda x: x.handle)
    ]

    delegation_chain = [
        {
            "ticket_id": t.id,
            "task_id": t.task_id,
            "parent_ticket_id": t.parent_ticket_id,
            "depth": t.depth,
            "root_intent_hash": t.root_intent_hash,
            "policy_envelope_hash": t.policy_envelope_hash,
            "issuer_id": t.issuer_id,
            "assignee_id": t.assignee_id,
            "allowed_scopes": json.loads(t.allowed_scopes_json) if t.allowed_scopes_json else [t.allowed_scope],
            "expires_at_iso": (t.expires_at if t.expires_at.tzinfo else t.expires_at.replace(tzinfo=UTC)).isoformat(),
            "used": bool(t.used),
            "revoked": bool(t.revoked),
            "signature_hex": t.signature_hex,
        }
        for t in tickets
    ]

    audit_rows = list(db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all())
    audit_trail = [
        {
            "id": row.id,
            "actor_type": row.actor_type,
            "actor_id": row.actor_id,
            "action": row.action,
            "reason": row.reason,
            "metadata_json": row.metadata_json,
            "prev_hash": row.prev_hash,
            "entry_hash": row.entry_hash,
            "created_at_iso": row.created_at_iso,
        }
        for row in audit_rows
    ]

    policy_envelope = (
        json.loads(task.policy_envelope_json)
        if task.policy_envelope_json and task.policy_envelope_json != "{}"
        else build_policy_envelope(sealed_by="operator-local")
    )
    liability_verdict = derive_liability_verdict(db, task=task, audit_rows=audit_rows)

    audit_head_hash = audit_trail[-1]["entry_hash"] if audit_trail else "GENESIS"
    delegation_chain_hash = _canonical_sha256(delegation_chain)
    manifest_pins_hash = _canonical_sha256(
        {a["agent_id"]: a["pinned_manifest_hash"] for a in participating_agents}
    )
    policy_envelope_hash = str(policy_envelope["policy_envelope_hash"])
    liability_verdict_hash = _canonical_sha256(liability_verdict)

    witness_checkpoint = {
        "task_id": task.id,
        "final_state": task.status,
        "audit_head_hash": audit_head_hash,
        "audit_entry_count": len(audit_trail),
        "root_intent_hash": task.root_intent_hash,
        "delegation_chain_hash": delegation_chain_hash,
        "manifest_pins_hash": manifest_pins_hash,
        "policy_envelope_hash": policy_envelope_hash,
        "liability_verdict_hash": liability_verdict_hash,
        "timestamp": datetime.now(UTC).isoformat(),
    }
    witness_signature = sign_witness_checkpoint(witness_checkpoint)

    return {
        "bundle_version": "2.0-flight-recorder",
        "task_summary": {
            "task_id": task.id,
            "title": task.title,
            "source_pack_id": task.source_pack_id,
            "final_state": task.status,
            "quality_verdict": task.quality_verdict,
            "failover_count": task.failover_count,
            "root_intent_hash": task.root_intent_hash,
        },
        "policy_envelope": policy_envelope,
        "liability_verdict": liability_verdict,
        "participating_agents": participating_agents,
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
        "delegation_chain": delegation_chain,
        "audit_trail": audit_trail,
        "witness_checkpoint": witness_checkpoint,
        "witness_signature": witness_signature,
        "witness_public_key_hex": get_witness_public_key_hex(),
    }
