"""Server-side Ed25519 envelope verification, X-Operator-Token/Id auth, and serialized hash-chain logs."""

import hashlib
import hmac
import json
import threading
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

from fastapi import Header, HTTPException, Request, status
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey
from sqlalchemy import delete, desc, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import SessionLocal
from app.models import Agent, AuditLog, DelegationTicket, Nonce, Task
from app.services.witness_signer import get_witness_public_key_hex

NONCE_RETENTION_SECONDS = 180
_AUDIT_CHAIN_LOCK = threading.Lock()


def hash_ip(raw_ip: str) -> str:
    """Return salted SHA-256 hex digest (CHAR(64)) for Privacy Column Parity."""
    salt = get_settings().ip_hash_salt
    return hashlib.sha256(f"{salt}:{raw_ip}".encode()).hexdigest()


def get_client_ip(request: Request) -> str:
    """Extract client IP safely for salted hashing."""
    return request.client.host if request.client else "127.0.0.1"


def require_operator(
    x_operator_token: str | None = Header(default=None, alias="X-Operator-Token"),
    x_operator_id: str | None = Header(default=None, alias="X-Operator-Id"),
) -> str:
    """Verify dedicated human operator token and attribute action to X-Operator-Id."""
    expected = get_settings().operator_token
    if not x_operator_token or not hmac.compare_digest(x_operator_token, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OPERATOR_AUTH_REQUIRED: Valid X-Operator-Token header required",
        )
    cleaned_id = (x_operator_id or "operator-local").strip()
    return cleaned_id[:64] if cleaned_id else "operator-local"


def canonical_json_hash(body: dict | None) -> str:
    """Compute SHA-256 hex digest of canonical JSON body."""
    serialized = json.dumps(body or {}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def canonical_sorted_query(query_params: dict | list[tuple[str, str]] | str | None) -> str:
    """Normalize and sort query parameters deterministically for Ed25519 signing."""
    if not query_params:
        return ""
    if isinstance(query_params, str):
        pairs = [
            tuple(part.split("=", 1)) if "=" in part else (part, "")
            for part in query_params.lstrip("?").split("&")
            if part
        ]
    elif isinstance(query_params, dict):
        pairs = [(str(k), str(v)) for k, v in query_params.items() if v is not None]
    else:
        pairs = [(str(k), str(v)) for k, v in query_params]
    return urlencode(sorted(pairs))


def build_canonical_message(
    *,
    method: str,
    path: str,
    query_params: dict | list[tuple[str, str]] | str | None = None,
    agent_id: str,
    timestamp_utc: str,
    nonce: str,
    body: dict | None,
) -> bytes:
    """Canonical string: METHOD\\nPATH\\nCANONICAL_SORTED_QUERY\\nAGENT_ID\\nTIMESTAMP\\nNONCE\\nSHA256(BODY)."""
    c_query = canonical_sorted_query(query_params)
    body_hash = canonical_json_hash(body)
    return f"{method.upper()}\n{path}\n{c_query}\n{agent_id}\n{timestamp_utc}\n{nonce}\n{body_hash}".encode()


def prune_expired_nonces(db: Session) -> None:
    """Prune nonces older than NONCE_RETENTION_SECONDS (180s > ±60s skew window)."""
    cutoff = datetime.now(UTC) - timedelta(seconds=NONCE_RETENTION_SECONDS)
    db.execute(delete(Nonce).where(Nonce.expires_at < cutoff))


def verify_signed_envelope(
    db: Session,
    *,
    agent_id: str,
    method: str,
    path: str,
    timestamp_utc: str,
    nonce: str,
    body: dict | None,
    signature_hex: str,
    query_params: dict | list[tuple[str, str]] | str | None = None,
    allow_probation: bool = False,
) -> Agent:
    """Verify agent status, ±60s timestamp, Ed25519 signature (DB pubkey only), and atomic 180s nonce."""
    agent = db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

    allowed_statuses = {"ACTIVE", "PROBATION"} if allow_probation else {"ACTIVE"}
    if agent.status not in allowed_statuses:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"AGENT_NOT_ACTIVE: Agent '{agent.handle}' is {agent.status}",
        )

    try:
        ts = datetime.fromisoformat(timestamp_utc.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid timestamp_utc") from exc

    now = datetime.now(UTC)
    if abs((now - ts).total_seconds()) > 60:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SIGNATURE_EXPIRED: Timestamp outside ±60s window",
        )

    message = build_canonical_message(
        method=method,
        path=path,
        query_params=query_params,
        agent_id=agent_id,
        timestamp_utc=timestamp_utc,
        nonce=nonce,
        body=body,
    )
    try:
        verify_key = VerifyKey(bytes.fromhex(agent.public_key_hex))
        verify_key.verify(message, bytes.fromhex(signature_hex))
    except (BadSignatureError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="INVALID_SIGNATURE: Ed25519 signature verification failed",
        ) from exc

    prune_expired_nonces(db)
    # Atomic replay protection via PRIMARY KEY (agent_id, nonce) IntegrityError
    try:
        with db.begin_nested():
            db.add(
                Nonce(
                    agent_id=agent_id,
                    nonce=nonce,
                    expires_at=now + timedelta(seconds=NONCE_RETENTION_SECONDS),
                )
            )
            db.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="REPLAY_DETECTED: Nonce already used for this agent",
        ) from exc

    return agent


def verify_delegation_ticket(
    db: Session,
    *,
    ticket_id: str,
    task_id: str,
    acting_agent_id: str,
    required_scope: str,
    consume: bool = True,
) -> DelegationTicket:
    """Verify Delegation Ticket + walk entire ancestor chain for cascading revocation & intent integrity."""
    ticket = db.get(DelegationTicket, ticket_id)
    if ticket is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Delegation ticket not found")

    if ticket.revoked != 0:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="ANCESTOR_REVOKED: Delegation ticket was revoked",
        )

    if ticket.used != 0:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TICKET_REUSED: Delegation ticket already consumed",
        )

    expires_at = ticket.expires_at if ticket.expires_at.tzinfo else ticket.expires_at.replace(tzinfo=UTC)
    if datetime.now(UTC) > expires_at:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TICKET_EXPIRED: Delegation ticket TTL elapsed",
        )

    if ticket.task_id != task_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TICKET_TASK_MISMATCH: Ticket does not belong to this task",
        )

    if ticket.assignee_id != acting_agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TICKET_ASSIGNEE_MISMATCH: Ticket belongs to a different agent",
        )

    ticket_scopes = json.loads(ticket.allowed_scopes_json) if ticket.allowed_scopes_json else [ticket.allowed_scope]
    if not ticket_scopes:
        ticket_scopes = [ticket.allowed_scope]
    if required_scope not in ticket_scopes:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"SCOPE_VIOLATION: Ticket allows '{ticket_scopes}', cannot perform '{required_scope}'",
        )

    task = db.get(Task, task_id)
    if task and task.root_intent_hash and ticket.root_intent_hash and ticket.root_intent_hash != task.root_intent_hash:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="INTENT_HASH_MISMATCH: Ticket root_intent_hash diverges from task",
        )

    # Walk ancestor chain up to Hop 0 verifying signatures & cascading issuer revocation
    curr: DelegationTicket | None = ticket
    seen: set[str] = set()
    while curr is not None:
        if curr.id in seen:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="TICKET_CYCLE_DETECTED")
        seen.add(curr.id)

        if curr.revoked != 0:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"ANCESTOR_REVOKED: Ancestor ticket '{curr.id[:8]}' is revoked",
            )

        curr_exp = curr.expires_at if curr.expires_at.tzinfo else curr.expires_at.replace(tzinfo=UTC)
        if datetime.now(UTC) > curr_exp:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="TICKET_EXPIRED: Ancestor ticket TTL elapsed",
            )

        issuer_agent = db.get(Agent, curr.issuer_id)
        if issuer_agent is None:
            if curr.depth == 0 and curr.parent_ticket_id is None:
                verify_pub_hex = get_witness_public_key_hex()
            else:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Ticket issuer not found")
        else:
            if issuer_agent.status not in {"ACTIVE", "PROBATION"}:
                record_audit_log(
                    db,
                    actor_type="SYSTEM",
                    actor_id="delegation-chain-guard",
                    action="ANCESTOR_REVOKED",
                    reason=(
                        f"Cascading revocation blocked ticket '{ticket.id[:8]}': "
                        f"ancestor issuer '{issuer_agent.handle}' is {issuer_agent.status}."
                    ),
                    metadata={"ticket_id": ticket.id, "revoked_ancestor": issuer_agent.handle},
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"ANCESTOR_REVOKED: Ancestor issuer '{issuer_agent.handle}' is {issuer_agent.status}",
                )
            verify_pub_hex = issuer_agent.public_key_hex

        curr_scopes = json.loads(curr.allowed_scopes_json) if curr.allowed_scopes_json else [curr.allowed_scope]
        scopes_str = json.dumps(sorted(curr_scopes), separators=(",", ":"))
        parent_str = curr.parent_ticket_id or "ROOT"
        msg = (
            f"{curr.id}|{curr.task_id}|{parent_str}|{curr.depth}|{curr.root_intent_hash}|"
            f"{curr.issuer_id}|{curr.assignee_id}|{scopes_str}|{curr_exp.isoformat()}"
        ).encode()
        try:
            VerifyKey(bytes.fromhex(verify_pub_hex)).verify(msg, bytes.fromhex(curr.signature_hex))
        except (BadSignatureError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="INVALID_TICKET_SIGNATURE: Issuer signature verification failed",
            ) from exc

        curr = db.get(DelegationTicket, curr.parent_ticket_id) if curr.parent_ticket_id else None

    if consume:
        ticket.used = 1
        db.flush()
    return ticket


def compute_audit_entry_hash(
    *,
    prev_hash: str,
    created_at_iso: str,
    actor_id: str,
    action: str,
    reason: str,
    metadata_json: str,
) -> str:
    """Compute SHA-256 hash-chain digest for an audit log row."""
    raw = f"{prev_hash}|{created_at_iso}|{actor_id}|{action}|{reason}|{metadata_json}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def record_audit_log(
    db: Session | None,
    *,
    actor_type: str,
    actor_id: str,
    action: str,
    reason: str,
    metadata: dict | None = None,
    client_ip: str = "127.0.0.1",
) -> AuditLog:
    """Serialize hash-chained audit inserts with _AUDIT_CHAIN_LOCK + BEGIN IMMEDIATE to prevent WAL forks."""
    with _AUDIT_CHAIN_LOCK:
        target_db = db if db is not None else SessionLocal()
        owns_session = db is None
        try:
            if not target_db.in_transaction():
                target_db.connection().exec_driver_sql("BEGIN IMMEDIATE")
            last = target_db.scalar(select(AuditLog).order_by(desc(AuditLog.id)).limit(1))
            prev_hash = last.entry_hash if last is not None else "GENESIS"
            now = datetime.now(UTC)
            created_at_iso = now.isoformat()
            metadata_json = json.dumps(metadata or {}, sort_keys=True)
            entry_hash = compute_audit_entry_hash(
                prev_hash=prev_hash,
                created_at_iso=created_at_iso,
                actor_id=actor_id,
                action=action,
                reason=reason,
                metadata_json=metadata_json,
            )
            entry = AuditLog(
                actor_type=actor_type,
                actor_id=actor_id,
                actor_ip_hash=hash_ip(client_ip),
                action=action,
                reason=reason,
                metadata_json=metadata_json,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
                created_at_iso=created_at_iso,
                created_at=now,
            )
            target_db.add(entry)
            target_db.commit()
            target_db.refresh(entry)
            return entry
        except Exception:
            target_db.rollback()
            raise
        finally:
            if owns_session:
                target_db.close()


def verify_audit_chain(db: Session) -> dict:
    """Recompute every audit_logs hash sequentially to detect tampering."""
    entries = list(db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all())
    expected_prev = "GENESIS"
    head_hash = "GENESIS"
    for entry in entries:
        if entry.prev_hash != expected_prev:
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_id": entry.id,
                "head_hash": head_hash,
            }
        expected_hash = compute_audit_entry_hash(
            prev_hash=entry.prev_hash,
            created_at_iso=entry.created_at_iso,
            actor_id=entry.actor_id,
            action=entry.action,
            reason=entry.reason,
            metadata_json=entry.metadata_json,
        )
        if entry.entry_hash != expected_hash:
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_id": entry.id,
                "head_hash": head_hash,
            }
        expected_prev = entry.entry_hash
        head_hash = entry.entry_hash

    return {
        "valid": True,
        "total_entries": len(entries),
        "broken_at_id": None,
        "head_hash": head_hash,
    }
