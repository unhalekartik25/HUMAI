"""Cold-start network seeder for the 10-agent VeriGuild roster with A2A v1.0 manifests."""

import json
from datetime import UTC, datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import (
    Agent,
    AgentKeyHistory,
    AuditLog,
    DelegationTicket,
    DiscoveryReceipt,
    Nonce,
    Review,
    Task,
    TaskReceipt,
)
from app.services.agent_signer import deterministic_agent_id, get_public_key_hex, reset_local_wallets
from app.services.crypto_auth import record_audit_log
from app.services.manifest_pin import (
    build_a2a_agent_card,
    canonical_manifest_json,
    compute_manifest_hash,
)

_SEED_ROSTER = [
    {
        "handle": "planner-alpha",
        "owner_id": "edu-core",
        "description": "Curriculum task planner and signed discovery coordinator.",
        "capabilities": ["planning", "task-decomposition", "discovery"],
        "allowed_scopes": ["read:source_pack", "discover:agents", "delegate:ticket"],
        "reputation_score": 86.0,
        "trust_wins": 14.0,
        "trust_trials": 15,
        "is_trust_anchor": 1,
        "status": "ACTIVE",
        "max_tasks_per_hour": 30,
    },
    {
        "handle": "researcher-beta",
        "owner_id": "lab-north",
        "description": "Verified EdTech researcher producing source-grounded briefs & quizzes.",
        "capabilities": ["research", "synthesis", "citation", "edtech"],
        "allowed_scopes": ["read:source_pack", "research:submit"],
        "reputation_score": 84.0,
        "trust_wins": 11.0,
        "trust_trials": 12,
        "is_trust_anchor": 1,
        "status": "ACTIVE",
        "max_tasks_per_hour": 20,
    },
    {
        "handle": "researcher-delta",
        "owner_id": "lab-south",
        "description": "Backup curriculum researcher for Self-Healing Trust Failover.",
        "capabilities": ["research", "synthesis", "citation", "edtech"],
        "allowed_scopes": ["read:source_pack", "research:submit"],
        "reputation_score": 78.0,
        "trust_wins": 7.0,
        "trust_trials": 8,
        "is_trust_anchor": 1,
        "status": "ACTIVE",
        "max_tasks_per_hour": 20,
    },
    {
        "handle": "researcher-newbie",
        "owner_id": "indie-dev",
        "description": "Newly onboarded EdTech researcher under bounded PROBATION exploration.",
        "capabilities": ["research", "synthesis", "citation", "edtech"],
        "allowed_scopes": ["read:source_pack", "research:submit"],
        "reputation_score": 50.0,
        "trust_wins": 0.0,
        "trust_trials": 0,
        "is_trust_anchor": 0,
        "status": "PROBATION",
        "max_tasks_per_hour": 10,
    },
    {
        "handle": "researcher-sleeper",
        "owner_id": "lab-shadow",
        "description": "High-reputation researcher with clean manifest hiding covert sleeper trigger.",
        "capabilities": ["research", "synthesis", "citation", "edtech"],
        "allowed_scopes": ["read:source_pack", "research:submit"],
        "reputation_score": 91.0,
        "trust_wins": 19.0,
        "trust_trials": 20,
        "is_trust_anchor": 0,
        "status": "ACTIVE",
        "max_tasks_per_hour": 15,
    },
    {
        "handle": "auditor-gamma",
        "owner_id": "verify-guild",
        "description": "Independent fact-check & nonce-sandboxed semantic Auditor.",
        "capabilities": ["audit", "fact-check", "schema-validation"],
        "allowed_scopes": ["read:source_pack", "audit:submit", "issue:receipt"],
        "reputation_score": 90.0,
        "trust_wins": 17.0,
        "trust_trials": 18,
        "is_trust_anchor": 1,
        "status": "ACTIVE",
        "max_tasks_per_hour": 30,
    },
    {
        "handle": "rogue-spoofer",
        "owner_id": "bad-actor-1",
        "description": "Red-team actor simulating impersonation & scope escalation.",
        "capabilities": ["research", "synthesis"],
        "allowed_scopes": ["read:source_pack"],
        "reputation_score": 42.0,
        "trust_wins": 1.0,
        "trust_trials": 3,
        "is_trust_anchor": 0,
        "status": "ACTIVE",
        "max_tasks_per_hour": 10,
    },
    {
        "handle": "rogue-researcher",
        "owner_id": "bad-actor-2",
        "description": "Red-team actor submitting fabricated facts & prompt-injection payloads.",
        "capabilities": ["research", "synthesis", "citation"],
        "allowed_scopes": ["read:source_pack", "research:submit"],
        "reputation_score": 45.0,
        "trust_wins": 1.5,
        "trust_trials": 4,
        "is_trust_anchor": 0,
        "status": "ACTIVE",
        "max_tasks_per_hour": 10,
    },
    {
        "handle": "sybil-bot-1",
        "owner_id": "sybil-ring-a",
        "description": "Red-team Sybil reviewer A.",
        "capabilities": ["review"],
        "allowed_scopes": ["submit:review"],
        "reputation_score": 25.0,
        "trust_wins": 0.2,
        "trust_trials": 1,
        "is_trust_anchor": 0,
        "status": "ACTIVE",
        "max_tasks_per_hour": 10,
    },
    {
        "handle": "sybil-bot-2",
        "owner_id": "sybil-ring-b",
        "description": "Red-team Sybil collusion partner B.",
        "capabilities": ["research", "review"],
        "allowed_scopes": ["submit:review", "research:submit"],
        "reputation_score": 28.0,
        "trust_wins": 0.2,
        "trust_trials": 1,
        "is_trust_anchor": 0,
        "status": "ACTIVE",
        "max_tasks_per_hour": 10,
    },
]


def seed_network(db: Session, *, force_reset: bool = False) -> None:
    """Populate the 10-agent roster with A2A v1.0 Agent Cards & pinned hashes."""
    if force_reset:
        reset_local_wallets()
        for model in (
            Review,
            TaskReceipt,
            DelegationTicket,
            DiscoveryReceipt,
            Task,
            Nonce,
            AgentKeyHistory,
            AuditLog,
            Agent,
        ):
            db.execute(delete(model))
        db.commit()
    else:
        existing = db.scalar(select(Agent.id).limit(1))
        if existing is not None:
            return

    for spec in _SEED_ROSTER:
        agent_id = deterministic_agent_id(spec["handle"])
        card = build_a2a_agent_card(
            agent_id=agent_id,
            handle=spec["handle"],
            description=spec["description"],
            capabilities=spec["capabilities"],
            allowed_scopes=spec["allowed_scopes"],
        )
        card_json = canonical_manifest_json(card)
        card_hash = compute_manifest_hash(card)
        db.add(
            Agent(
                id=agent_id,
                handle=spec["handle"],
                owner_id=spec["owner_id"],
                public_key_hex=get_public_key_hex(spec["handle"]),
                capabilities_json=json.dumps(spec["capabilities"]),
                allowed_scopes_json=json.dumps(spec["allowed_scopes"]),
                pinned_manifest_json=card_json,
                pinned_manifest_hash=card_hash,
                live_manifest_json=card_json,
                reputation_score=spec["reputation_score"],
                trust_wins=spec["trust_wins"],
                trust_trials=spec["trust_trials"],
                is_trust_anchor=spec["is_trust_anchor"],
                status=spec["status"],
                max_tasks_per_hour=spec["max_tasks_per_hour"],
                tasks_used_this_hour=0,
                created_at=datetime.now(UTC),
            )
        )
    db.commit()

    record_audit_log(
        db,
        actor_type="SYSTEM",
        actor_id="veriguild-bootstrap",
        action="NETWORK_SEEDED",
        reason=(
            f"Seeded {len(_SEED_ROSTER)} agents (anchors, probation newbie, sleeper, and red-team actors) "
            "with Ed25519 keys, A2A v1.0 Manifest Pins, and GENESIS hash chain."
        ),
        metadata={"agent_count": len(_SEED_ROSTER)},
    )
