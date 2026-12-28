"""SQLAlchemy 2.0 ORM models for VeriGuild v3 Zero-Trust Control Plane."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    CHAR,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Agent(Base):
    """Registered AI agent with Ed25519 key, A2A v1.0 manifest pin, lease, and confidence trust."""

    __tablename__ = "agents"
    __table_args__ = (
        Index("idx_agents_status", "status"),
        Index("idx_agents_owner", "owner_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    handle: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    owner_id: Mapped[str] = mapped_column(String(64), nullable=False)
    public_key_hex: Mapped[str] = mapped_column(CHAR(64), unique=True, nullable=False)
    capabilities_json: Mapped[str] = mapped_column(Text, nullable=False)
    allowed_scopes_json: Mapped[str] = mapped_column(Text, nullable=False)
    pinned_manifest_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    pinned_manifest_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False, default="")
    live_manifest_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    external_url: Mapped[str | None] = mapped_column(String(256), nullable=True, default=None)
    reputation_score: Mapped[float] = mapped_column(Float, nullable=False, default=50.0)
    trust_wins: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    trust_trials: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    is_trust_anchor: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="ACTIVE")
    max_tasks_per_hour: Mapped[int] = mapped_column(Integer, nullable=False, default=20)
    tasks_used_this_hour: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AgentKeyHistory(Base):
    """Historical Ed25519 public keys preserved across key rotations for forensic verification."""

    __tablename__ = "agent_key_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    public_key_hex: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    rotation_reason: Mapped[str] = mapped_column(Text, nullable=False)
    rotation_signature_hex: Mapped[str] = mapped_column(CHAR(128), nullable=False)
    rotated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class Task(Base):
    """Step-gated collaborative EdTech task state machine with intent hash & poison-pill circuit breaker."""

    __tablename__ = "tasks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    source_pack_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    prompt: Mapped[str] = mapped_column(Text, nullable=False)
    root_intent_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False, default="")
    root_ticket_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    policy_invariants_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    policy_envelope_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False, default="")
    policy_envelope_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    requester_agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agents.id", ondelete="RESTRICT"), nullable=False
    )
    assigned_team_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    current_worker_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="QUEUED")
    cancel_requested: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    auto_failover: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    max_failovers: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    failover_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    result_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    quality_verdict: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class DiscoveryReceipt(Base):
    """Signed decision receipt recording all candidates, manifest pins, scores, and rejections."""

    __tablename__ = "discovery_receipts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    task_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False
    )
    requester_agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    required_capabilities_json: Mapped[str] = mapped_column(Text, nullable=False)
    candidates_json: Mapped[str] = mapped_column(Text, nullable=False)
    rejected_json: Mapped[str] = mapped_column(Text, nullable=False)
    selected_agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    requester_signature_hex: Mapped[str] = mapped_column(CHAR(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class DelegationTicket(Base):
    """Intent-bound, attenuated multi-hop Delegation Ticket tree (Root Hop 0 -> Child Hop 1+)."""

    __tablename__ = "delegation_tickets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    task_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False
    )
    parent_ticket_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("delegation_tickets.id", ondelete="CASCADE"), nullable=True
    )
    depth: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    root_intent_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False, default="")
    policy_envelope_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False, default="")
    issuer_id: Mapped[str] = mapped_column(String(64), nullable=False)
    assignee_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    allowed_scope: Mapped[str] = mapped_column(String(64), nullable=False)
    allowed_scopes_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    revoked: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    signature_hex: Mapped[str] = mapped_column(CHAR(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class TaskReceipt(Base):
    """Cryptographic receipt proving a worker completed a task for a reviewer."""

    __tablename__ = "task_receipts"
    __table_args__ = (
        UniqueConstraint("task_id", "worker_agent_id", "reviewer_agent_id", name="uq_receipt_triplet"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    task_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False
    )
    worker_agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    reviewer_agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    receipt_hash: Mapped[str] = mapped_column(CHAR(64), unique=True, nullable=False)
    is_reviewed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class Review(Base):
    """Sybil-weighted peer review bound to a unique task receipt."""

    __tablename__ = "reviews"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    receipt_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("task_receipts.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    reviewer_agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    target_agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    raw_rating: Mapped[int] = mapped_column(Integer, nullable=False)
    effective_weight: Mapped[float] = mapped_column(Float, nullable=False)
    reputation_delta: Mapped[float] = mapped_column(Float, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AuditLog(Base):
    """Tamper-evident hash-chained 'what and why' trace serialized with BEGIN IMMEDIATE."""

    __tablename__ = "audit_logs"
    __table_args__ = (Index("idx_audit_created_at", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_ip_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    created_at_iso: Mapped[str] = mapped_column(String(40), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class Nonce(Base):
    """Atomic replay-protection table with composite PRIMARY KEY (agent_id, nonce)."""

    __tablename__ = "nonces"

    agent_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    nonce: Mapped[str] = mapped_column(String(64), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
