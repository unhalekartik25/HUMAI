"""Intent-bound attenuated multi-hop Delegation Chains (OWASP ASI03)."""

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models import Agent, DelegationTicket, Task
from app.services.agent_signer import sign_delegation_ticket
from app.services.crypto_auth import record_audit_log
from app.services.witness_signer import sign_operator_root_ticket


def compute_root_intent_hash(*, source_pack_id: str, task_type: str, topic: str) -> str:
    """Compute SHA-256 intent commitment bound to every hop in the delegation tree."""
    canonical = json.dumps(
        {"source_pack_id": source_pack_id, "task_type": task_type, "topic": topic},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def mint_root_intent_ticket(
    db: Session,
    *,
    task: Task,
    operator_id: str,
    planner: Agent,
    ttl_seconds: int = 600,
    client_ip: str = "127.0.0.1",
) -> DelegationTicket:
    """Mint Hop-0 Root Intent Ticket signed by Control Plane Notary for planner-alpha."""
    ticket_id = str(uuid.uuid4())
    expires_at = datetime.now(UTC) + timedelta(seconds=ttl_seconds)
    allowed_scopes = ["plan", "research:submit", "audit:submit"]
    sig_hex = sign_operator_root_ticket(
        ticket_id=ticket_id,
        task_id=task.id,
        root_intent_hash=task.root_intent_hash,
        issuer_id=operator_id,
        assignee_id=planner.id,
        allowed_scopes=allowed_scopes,
        expires_at_iso=expires_at.isoformat(),
    )
    ticket = DelegationTicket(
        id=ticket_id,
        task_id=task.id,
        parent_ticket_id=None,
        depth=0,
        root_intent_hash=task.root_intent_hash,
        policy_envelope_hash=task.policy_envelope_hash,
        issuer_id=operator_id,
        assignee_id=planner.id,
        allowed_scope="plan",
        allowed_scopes_json=json.dumps(sorted(allowed_scopes)),
        expires_at=expires_at,
        used=0,
        revoked=0,
        signature_hex=sig_hex,
        created_at=datetime.now(UTC),
    )
    db.add(ticket)
    db.flush()
    record_audit_log(
        db,
        actor_type="HUMAN",
        actor_id=operator_id,
        action="ROOT_INTENT_TICKET_MINTED",
        reason=(
            f"Operator '{operator_id}' minted Hop-0 Root Ticket '{ticket.id[:8]}' "
            f"for '{planner.handle}' (intent={task.root_intent_hash[:12]}...)."
        ),
        metadata={"ticket_id": ticket.id, "task_id": task.id, "depth": 0, "scopes": allowed_scopes},
        client_ip=client_ip,
    )
    return ticket


def mint_attenuated_child_ticket(
    db: Session,
    *,
    task_id: str,
    parent_ticket: DelegationTicket | None,
    issuer: Agent,
    assignee: Agent,
    allowed_scopes: list[str],
    root_intent_hash: str | None = None,
    ttl_seconds: int = 300,
    client_ip: str = "127.0.0.1",
) -> DelegationTicket:
    """Mint Hop-1+ child ticket enforcing monotonic scope attenuation & TTL ceiling."""
    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=ttl_seconds)

    if parent_ticket is not None:
        parent_scopes = set(
            json.loads(parent_ticket.allowed_scopes_json)
            if parent_ticket.allowed_scopes_json
            else [parent_ticket.allowed_scope]
        )
        child_scopes = set(allowed_scopes)
        if not child_scopes or not (child_scopes < parent_scopes):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"ATTENUATION_VIOLATION: Child scopes {sorted(child_scopes)} must be a strict "
                    f"subset of parent scopes {sorted(parent_scopes)}"
                ),
            )
        parent_exp = (
            parent_ticket.expires_at
            if parent_ticket.expires_at.tzinfo
            else parent_ticket.expires_at.replace(tzinfo=UTC)
        )
        if expires_at > parent_exp:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="ATTENUATION_VIOLATION: Child TTL cannot exceed parent ticket TTL",
            )
        expected_intent = parent_ticket.root_intent_hash
        if root_intent_hash and root_intent_hash != expected_intent:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="INTENT_HASH_MISMATCH: Child ticket cannot alter root_intent_hash",
            )
        depth = parent_ticket.depth + 1
        parent_id: str | None = parent_ticket.id
        intent_hash = expected_intent
        policy_hash = parent_ticket.policy_envelope_hash
    else:
        depth = 0
        parent_id = None
        intent_hash = root_intent_hash or ""
        policy_hash = ""

    ticket_id = str(uuid.uuid4())
    sorted_scopes = sorted(allowed_scopes)
    sig_hex = sign_delegation_ticket(
        issuer_handle=issuer.handle,
        ticket_id=ticket_id,
        task_id=task_id,
        parent_ticket_id=parent_id,
        depth=depth,
        root_intent_hash=intent_hash,
        issuer_id=issuer.id,
        assignee_id=assignee.id,
        allowed_scopes=sorted_scopes,
        expires_at_iso=expires_at.isoformat(),
    )
    ticket = DelegationTicket(
        id=ticket_id,
        task_id=task_id,
        parent_ticket_id=parent_id,
        depth=depth,
        root_intent_hash=intent_hash,
        policy_envelope_hash=policy_hash,
        issuer_id=issuer.id,
        assignee_id=assignee.id,
        allowed_scope=sorted_scopes[0],
        allowed_scopes_json=json.dumps(sorted_scopes),
        expires_at=expires_at,
        used=0,
        revoked=0,
        signature_hex=sig_hex,
        created_at=now,
    )
    db.add(ticket)
    db.flush()

    record_audit_log(
        db,
        actor_type="AGENT",
        actor_id=issuer.id,
        action="DELEGATION_TICKET_MINTED",
        reason=(
            f"'{issuer.handle}' minted Hop-{depth} ticket '{ticket.id[:8]}' for '{assignee.handle}' "
            f"(scopes={sorted_scopes}, ttl={ttl_seconds}s)."
        ),
        metadata={
            "ticket_id": ticket.id,
            "parent_ticket_id": parent_id,
            "depth": depth,
            "task_id": task_id,
            "assignee": assignee.handle,
            "scopes": sorted_scopes,
        },
        client_ip=client_ip,
    )
    return ticket
