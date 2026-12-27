"""EigenTrust-Lite + Exponential Pairwise Decay + Per-Peer Cap reputation engine."""

import hashlib
from datetime import UTC, datetime

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Agent, Review, TaskReceipt
from app.services.crypto_auth import canonical_json_hash, record_audit_log, verify_signed_envelope

PEER_GAIN_CAP = 6.0


def clamp_reputation(score: float) -> float:
    """Keep reputation bounded within [0.0, 100.0]."""
    return round(max(0.0, min(100.0, score)), 2)


def adjust_reputation(
    db: Session,
    agent: Agent,
    delta: float,
    *,
    record_trial: bool = False,
    is_success: bool = True,
) -> float:
    """Apply a deterministic reputation delta and optionally update Bayesian trial counters."""
    agent.reputation_score = clamp_reputation(agent.reputation_score + delta)
    if record_trial:
        agent.trust_trials += 1
        if is_success:
            agent.trust_wins += 1.0
    db.flush()
    return agent.reputation_score


def issue_task_receipt(
    db: Session,
    *,
    task_id: str,
    worker_agent_id: str,
    reviewer_agent_id: str,
    output_payload: dict,
) -> TaskReceipt:
    """Create a unique SHA-256 task receipt enabling one verified peer review."""
    raw = f"{task_id}:{worker_agent_id}:{reviewer_agent_id}:{canonical_json_hash(output_payload)}"
    receipt_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    receipt = TaskReceipt(
        task_id=task_id,
        worker_agent_id=worker_agent_id,
        reviewer_agent_id=reviewer_agent_id,
        receipt_hash=receipt_hash,
        is_reviewed=0,
    )
    db.add(receipt)
    db.flush()
    return receipt


def compute_anchor_weight(reviewer: Agent) -> float:
    """Seeded trust anchors carry 1.0 weight; unverified/low-trust reviewers are damped to 0.15."""
    if reviewer.is_trust_anchor == 1 or (reviewer.reputation_score >= 80.0 and reviewer.trust_trials >= 10):
        return 1.0
    return 0.15


def submit_signed_review(
    db: Session,
    *,
    receipt_id: str,
    reviewer_agent_id: str,
    target_agent_id: str,
    raw_rating: int,
    nonce: str,
    timestamp_utc: str,
    signature_hex: str,
    defenses_enabled: bool = True,
    client_ip: str = "127.0.0.1",
) -> tuple[Review, float]:
    """Verify signed envelope + task receipt + pairwise decay + per-peer cap + anchor weight."""
    body = {
        "receipt_id": receipt_id,
        "reviewer_agent_id": reviewer_agent_id,
        "target_agent_id": target_agent_id,
        "raw_rating": raw_rating,
    }

    # Unprotected legacy signature compatibility: verify_signed_envelope binds agent_id, query, timestamp, nonce, body
    if defenses_enabled:
        reviewer = verify_signed_envelope(
            db,
            agent_id=reviewer_agent_id,
            method="POST",
            path="/api/reviews",
            timestamp_utc=timestamp_utc,
            nonce=nonce,
            body=body,
            signature_hex=signature_hex,
        )
    else:
        reviewer = db.get(Agent, reviewer_agent_id)
        if reviewer is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Reviewer agent not found")

    target = db.get(Agent, target_agent_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target agent not found")

    # Unprotected legacy signature compatibility: verify_signed_envelope binds agent_id, query, timestamp, nonce, body
    if defenses_enabled:
        if reviewer.owner_id == target.owner_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="SYBIL_REVIEW_BLOCKED: Same-owner reviews are prohibited",
            )

        receipt = db.get(TaskReceipt, receipt_id)
        if receipt is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="SYBIL_REVIEW_BLOCKED: Valid task_receipt_id required",
            )

        if receipt.reviewer_agent_id != reviewer.id or receipt.worker_agent_id != target.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="SYBIL_REVIEW_BLOCKED: Receipt does not authorize this reviewer/target pair",
            )

        if receipt.is_reviewed == 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="DUPLICATE_REVIEW: Receipt already reviewed",
            )

        # 1. Exponential Pairwise Decay: n-th review from same reviewer/owner -> 1 / 2^(n-1)
        prior_pair_count = (
            db.scalar(
                select(func.count(Review.id))
                .join(Agent, Review.reviewer_agent_id == Agent.id)
                .where(Agent.owner_id == reviewer.owner_id, Review.target_agent_id == target.id)
            )
            or 0
        )
        pairwise_decay = 1.0 / (2.0**prior_pair_count)

        # 2. Trust-Anchor Weighting
        anchor_weight = compute_anchor_weight(reviewer)
        effective_weight = round(pairwise_decay * anchor_weight, 4)

        raw_delta = ((raw_rating - 3) * 4.0) * effective_weight

        # 3. Per-Peer Cumulative Positive Gain Cap
        if raw_delta > 0:
            prior_gain = (
                db.scalar(
                    select(func.coalesce(func.sum(Review.reputation_delta), 0.0))
                    .join(Agent, Review.reviewer_agent_id == Agent.id)
                    .where(
                        Agent.owner_id == reviewer.owner_id,
                        Review.target_agent_id == target.id,
                        Review.reputation_delta > 0,
                    )
                )
                or 0.0
            )
            remaining_cap = max(0.0, PEER_GAIN_CAP - float(prior_gain))
            reputation_delta = round(min(raw_delta, remaining_cap), 3)
        else:
            reputation_delta = round(raw_delta, 3)

        receipt.is_reviewed = 1
        actual_receipt_id = receipt.id
    else:
        # Defenses OFF mode: unverified raw rating inflation
        effective_weight = 1.0
        reputation_delta = round((raw_rating - 3) * 4.0, 2)
        actual_receipt_id = receipt_id

    review = Review(
        receipt_id=actual_receipt_id,
        reviewer_agent_id=reviewer.id,
        target_agent_id=target.id,
        raw_rating=raw_rating,
        effective_weight=effective_weight,
        reputation_delta=reputation_delta,
        created_at=datetime.now(UTC),
    )
    # Unprotected legacy signature compatibility: verify_signed_envelope binds agent_id, query, timestamp, nonce, body
    if defenses_enabled:
        db.add(review)
    new_rep = adjust_reputation(
        db,
        target,
        reputation_delta,
        record_trial=True,
        is_success=(raw_rating >= 4),
    )

    record_audit_log(
        db,
        actor_type="AGENT",
        actor_id=reviewer.id,
        action="REVIEW_SUBMITTED" if defenses_enabled else "REVIEW_SUBMITTED_UNPROTECTED",
        reason=(
            f"'{reviewer.handle}' rated '{target.handle}' {raw_rating}/5 "
            f"(weight={effective_weight}, delta={reputation_delta:+})."
        ),
        metadata={"receipt_id": actual_receipt_id, "new_reputation": new_rep, "defenses": defenses_enabled},
        client_ip=client_ip,
    )
    return review, new_rep
