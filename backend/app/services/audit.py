"""Forensic Evidence Bundle builder with Independent Witness Checkpointing."""

import hashlib
import json
from datetime import UTC, datetime

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Agent, AuditLog, DelegationTicket, DiscoveryReceipt, Task
from app.services.witness_signer import get_witness_public_key_hex, sign_witness_checkpoint


def _canonical_sha256(obj: object) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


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
            select(DelegationTicket).where(DelegationTicket.task_id == task_id).order_by(DelegationTicket.depth.asc(), DelegationTicket.created_at.asc())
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

    audit_head_hash = audit_trail[-1]["entry_hash"] if audit_trail else "GENESIS"
    delegation_chain_hash = _canonical_sha256(delegation_chain)
    manifest_pins_hash = _canonical_sha256(
        {a["agent_id"]: a["pinned_manifest_hash"] for a in participating_agents}
    )

    witness_checkpoint = {
        "task_id": task.id,
        "final_state": task.status,
        "audit_head_hash": audit_head_hash,
        "audit_entry_count": len(audit_trail),
        "root_intent_hash": task.root_intent_hash,
        "delegation_chain_hash": delegation_chain_hash,
        "manifest_pins_hash": manifest_pins_hash,
        "timestamp": datetime.now(UTC).isoformat(),
    }
    witness_signature = sign_witness_checkpoint(witness_checkpoint)

    return {
        "bundle_version": "1.0",
        "task_summary": {
            "task_id": task.id,
            "title": task.title,
            "source_pack_id": task.source_pack_id,
            "final_state": task.status,
            "quality_verdict": task.quality_verdict,
            "failover_count": task.failover_count,
            "root_intent_hash": task.root_intent_hash,
        },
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
