"""Agent-driven partner discovery with Manifest Pinning, Wilson/Bayesian trust, & Delegation Tickets."""

import json
import math
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Agent, DelegationTicket, DiscoveryReceipt, Task
from app.services.agent_signer import sign_agent_request
from app.services.crypto_auth import record_audit_log, verify_signed_envelope
from app.services.delegation import mint_attenuated_child_ticket
from app.services.manifest_pin import check_manifest_pin_non_raising


def compute_confidence_trust(agent: Agent) -> tuple[float, float]:
    """Return (bayesian_trust, wilson_lower_bound) in [0.0, 1.0]."""
    trials = max(0, agent.trust_trials)
    wins = max(0.0, min(float(trials), agent.trust_wins))
    rep_norm = max(0.0, min(1.0, agent.reputation_score / 100.0))

    bayesian = ((rep_norm * trials) + (0.55 * 3.0)) / (trials + 3.0)
    if trials == 0:
        wilson = 0.25
    else:
        z = 1.96
        p = wins / trials
        denom = 1.0 + (z * z) / trials
        center = p + (z * z) / (2.0 * trials)
        spread = z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * trials)) / trials)
        wilson = max(0.0, (center - spread) / denom)

    blended = round((0.55 * bayesian) + (0.45 * wilson), 4)
    return blended, round(wilson, 4)


def score_candidate(
    agent: Agent,
    required_capabilities: list[str],
    *,
    allow_probation_boost: bool = True,
) -> dict:
    """Compute transparent deterministic discovery score components for an agent."""
    agent_caps = set(json.loads(agent.capabilities_json))
    req_set = set(required_capabilities)
    overlap = len(agent_caps & req_set) / max(len(req_set), 1)
    confidence_trust, wilson_lb = compute_confidence_trust(agent)
    headroom = max(0.0, (agent.max_tasks_per_hour - agent.tasks_used_this_hour) / max(agent.max_tasks_per_hour, 1))
    probation_bonus = (
        0.20
        if (allow_probation_boost and agent.status == "PROBATION" and agent.trust_trials == 0 and overlap > 0)
        else 0.0
    )

    total = round((0.40 * overlap) + (0.45 * confidence_trust) + (0.15 * headroom) + probation_bonus, 4)
    return {
        "agent_id": agent.id,
        "handle": agent.handle,
        "owner_id": agent.owner_id,
        "status": agent.status,
        "pinned_manifest_hash": agent.pinned_manifest_hash,
        "capability_overlap": round(overlap, 3),
        "confidence_trust": confidence_trust,
        "wilson_lower_bound": wilson_lb,
        "lease_headroom": round(headroom, 3),
        "probation_bonus": probation_bonus,
        "total_score": total,
    }


def discover_partner_signed(
    db: Session,
    *,
    task_id: str,
    requester: Agent,
    role: str,
    required_capabilities: list[str],
    excluded_agent_ids: set[str] | None = None,
    prefer_handle: str | None = None,
    defenses_enabled: bool = True,
    client_ip: str = "127.0.0.1",
) -> tuple[Agent, DiscoveryReceipt]:
    """Planner-driven signed discovery with Pre-Discovery Manifest Pinning & Signed Decision Receipt."""
    excluded = excluded_agent_ids or set()
    req_body = {
        "task_id": task_id,
        "role": role,
        "required_capabilities": sorted(required_capabilities),
        "excluded_ids": sorted(excluded),
    }
    envelope = sign_agent_request(
        signer_handle=requester.handle,
        method="POST",
        path="/api/discovery/select",
        agent_id=requester.id,
        body=req_body,
    )
    verify_signed_envelope(
        db,
        agent_id=requester.id,
        method="POST",
        path="/api/discovery/select",
        timestamp_utc=envelope["timestamp_utc"],
        nonce=envelope["nonce"],
        body=req_body,
        signature_hex=envelope["signature_hex"],
    )

    all_agents = list(db.scalars(select(Agent)).all())
    eligible_scored: list[tuple[dict, Agent]] = []
    rejected: list[dict] = []

    for cand in all_agents:
        if cand.id == requester.id:
            continue
        if cand.id in excluded:
            rejected.append({"handle": cand.handle, "reason": "EXCLUDED: Failed or already assigned in this task"})
            continue
        if cand.status not in {"ACTIVE", "PROBATION"}:
            rejected.append({"handle": cand.handle, "reason": f"INELIGIBLE_STATUS: Agent is {cand.status}"})
            continue
        if cand.tasks_used_this_hour >= cand.max_tasks_per_hour:
            rejected.append({"handle": cand.handle, "reason": "LEASE_EXHAUSTED: Hourly task cap reached"})
            continue

        # Pre-Discovery Manifest Pin Gate (ASI04)
        pin_ok, changed_fields = check_manifest_pin_non_raising(
            db, cand, defenses_enabled=defenses_enabled, client_ip=client_ip
        )
        if not pin_ok:
            rejected.append({
                "handle": cand.handle,
                "reason": f"MANIFEST_RUG_PULL_DETECTED: Mutated {changed_fields}; quarantined",
            })
            continue

        scored = score_candidate(cand, required_capabilities)
        if scored["capability_overlap"] <= 0:
            rejected.append({"handle": cand.handle, "reason": "NO_CAPABILITY_MATCH: Missing required skills"})
            continue
        eligible_scored.append((scored, cand))

    if not eligible_scored:
        raise ValueError(f"No eligible agents found for role '{role}'.")

    eligible_scored.sort(key=lambda item: (item[0]["total_score"], item[1].reputation_score), reverse=True)

    winner_tuple = eligible_scored[0]
    if prefer_handle:
        for item in eligible_scored:
            if item[1].handle == prefer_handle:
                winner_tuple = item
                break

    winner_score, winner = winner_tuple
    for scored, cand in eligible_scored:
        if cand.id != winner.id:
            rejected.append({
                "handle": cand.handle,
                "reason": f"OUTRANKED: score {scored['total_score']} < selected {winner_score['total_score']}",
            })

    receipt = DiscoveryReceipt(
        task_id=task_id,
        requester_agent_id=requester.id,
        role=role,
        required_capabilities_json=json.dumps(required_capabilities),
        candidates_json=json.dumps([s for s, _ in eligible_scored]),
        rejected_json=json.dumps(rejected),
        selected_agent_id=winner.id,
        requester_signature_hex=envelope["signature_hex"],
        created_at=datetime.now(UTC),
    )
    db.add(receipt)
    db.flush()

    record_audit_log(
        db,
        actor_type="AGENT",
        actor_id=requester.id,
        action="DISCOVER_PARTNER",
        reason=(
            f"'{requester.handle}' (signed request) selected '{winner.handle}' for '{role}' "
            f"(score={winner_score['total_score']}, trust={winner_score['confidence_trust']}); "
            f"excluded {len(rejected)} candidates."
        ),
        metadata={"task_id": task_id, "role": role, "receipt_id": receipt.id, "selected": winner.handle},
        client_ip=client_ip,
    )
    return winner, receipt


def mint_delegation_ticket(
    db: Session,
    *,
    task_id: str,
    issuer: Agent,
    assignee: Agent,
    allowed_scope: str,
    parent_ticket: DelegationTicket | None = None,
    ttl_seconds: int = 300,
    client_ip: str = "127.0.0.1",
) -> DelegationTicket:
    """Backward-compatible wrapper minting an attenuated child Delegation Ticket."""
    task = db.get(Task, task_id)
    if parent_ticket is None and task is not None and task.root_ticket_id:
        parent_ticket = db.get(DelegationTicket, task.root_ticket_id)

    intent_hash = task.root_intent_hash if task else ""
    return mint_attenuated_child_ticket(
        db,
        task_id=task_id,
        parent_ticket=parent_ticket,
        issuer=issuer,
        assignee=assignee,
        allowed_scopes=[allowed_scope],
        root_intent_hash=intent_hash,
        ttl_seconds=ttl_seconds,
        client_ip=client_ip,
    )
