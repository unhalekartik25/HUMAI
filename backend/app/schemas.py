"""Pydantic v2 request and response schemas for VeriGuild v3."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Liveness and configuration status."""

    status: str
    db: str
    demo_mode: bool


class AgentProfile(BaseModel):
    """Public agent profile with A2A v1.0 manifest pin, lease, and confidence trust."""

    id: str
    handle: str
    owner_id: str
    public_key_hex: str
    capabilities: list[str]
    allowed_scopes: list[str]
    pinned_manifest_hash: str
    manifest_pin_valid: bool
    external_url: str | None = None
    agent_card: dict[str, Any]
    reputation_score: float
    confidence_trust: float
    trust_trials: int
    is_trust_anchor: bool
    status: Literal["ACTIVE", "PROBATION", "PAUSED", "REVOKED", "QUARANTINED"]
    max_tasks_per_hour: int
    tasks_used_this_hour: int
    created_at: datetime


class AgentCreateRequest(BaseModel):
    """Register a new agent with Ed25519 public key, A2A description, and lease."""

    handle: str = Field(min_length=3, max_length=64, pattern=r"^[a-z0-9-]+$")
    owner_id: str = Field(min_length=2, max_length=64)
    public_key_hex: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-fA-F]{64}$")
    capabilities: list[str] = Field(min_length=1)
    allowed_scopes: list[str] = Field(min_length=1)
    description: str = Field(default="Registered VeriGuild agent", max_length=300)
    max_tasks_per_hour: int = Field(default=20, ge=1, le=200)


class AgentKeyRotateRequest(BaseModel):
    """Signed key rotation payload signed by the agent's CURRENT (old) private key."""

    new_public_key_hex: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-fA-F]{64}$")
    reason: str = Field(min_length=3, max_length=200)
    rotated_at: str
    nonce: str = Field(min_length=8, max_length=64)
    timestamp_utc: str
    signature_hex: str = Field(min_length=128, max_length=128)


class AgentControlRequest(BaseModel):
    """Human control payload to pause, revoke, or restore an agent."""

    status: Literal["ACTIVE", "PROBATION", "PAUSED", "REVOKED", "QUARANTINED"]
    reason: str = Field(min_length=3, max_length=300)


class AgentListResponse(BaseModel):
    """List of agent profiles."""

    agents: list[AgentProfile]


class TaskRunRequest(BaseModel):
    """Trigger autonomous discovery + 3-agent EdTech Study Brief & Quiz task."""

    source_pack_id: str = Field(default="photosynthesis", min_length=2, max_length=64)
    auto_failover: bool = True
    max_failovers: int = Field(default=1, ge=0, le=3)
    simulate_rogue_worker: bool = False
    simulate_poison_pill: bool = False
    simulate_policy_laundering: bool = False
    policy_invariants: dict[str, Any] | None = None
    use_demo_fallback: bool = False
    step_delay_ms: int = Field(default=0, ge=0, le=5000)


class ExternalAgentRegisterRequest(BaseModel):
    """Register and pin a live external A2A v1.0 agent over loopback HTTP."""

    base_url: str = Field(default="http://127.0.0.1:8001", min_length=10, max_length=256)


class CanaryProbeRequest(BaseModel):
    """Trigger a Stealth Canary / Honeypot probe on a specific agent."""

    agent_id: str
    defenses_enabled: bool = True


class ReviewSubmitRequest(BaseModel):
    """Canonical Ed25519-signed peer review bound to a completed task receipt."""

    receipt_id: str
    reviewer_agent_id: str
    target_agent_id: str
    raw_rating: int = Field(ge=1, le=5)
    nonce: str = Field(min_length=8, max_length=64)
    timestamp_utc: str
    signature_hex: str = Field(min_length=128, max_length=128)


class AttackTriggerRequest(BaseModel):
    """Attack simulator payload with Defenses ON/OFF toggle."""

    defenses_enabled: bool = True


class AttackSubResult(BaseModel):
    """Individual sub-vector outcome within an attack simulation."""

    vector: str
    blocked: bool
    detail: str


class AttackResultResponse(BaseModel):
    """Structured report for a simulated adversarial attack."""

    attack_type: str
    owasp_id: str = "ASI00"
    defenses_enabled: bool
    bad_agent: str
    attempted: str
    network_response: str
    blocked: bool
    reputation_before: float
    reputation_after: float
    sub_results: list[AttackSubResult] = []
    honest_boundary: str | None = None


class AuditLogEntry(BaseModel):
    """Tamper-evident hash-chained audit log entry."""

    id: int
    actor_type: Literal["AGENT", "HUMAN", "SYSTEM"]
    actor_id: str
    actor_ip_hash: str
    action: str
    reason: str
    metadata: dict
    prev_hash: str
    entry_hash: str
    created_at_iso: str


class AuditLogListResponse(BaseModel):
    """Chronological list of audit logs."""

    logs: list[AuditLogEntry]


class AuditVerifyResponse(BaseModel):
    """Hash-chain verification output."""

    valid: bool
    total_entries: int
    broken_at_id: int | None
    head_hash: str
