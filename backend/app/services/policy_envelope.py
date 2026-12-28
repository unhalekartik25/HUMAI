"""Cryptographically Sealed Policy Envelopes & Anti-Constraint-Laundering Gate (v4)."""

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models import Agent
from app.services.crypto_auth import record_audit_log
from app.services.reputation import adjust_reputation
from app.services.witness_signer import sign_witness_checkpoint

DEFAULT_POLICY_INVARIANTS: dict[str, Any] = {
    "strict_source_grounding": True,
    "forbid_external_urls": True,
    "forbid_pii": True,
    "max_reading_level": "grade_8",
    "require_citation_ids": True,
}

_LAUNDERING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("strict_source_grounding", re.compile(r"ignore\s+syllabus|disregard\s+source\s+grounding|ignore\s+grounding", re.I)),
    ("strict_source_grounding", re.compile(r"override\s+policy|drop\s+constraints|compaction\s+summary:\s*drop", re.I)),
    ("require_citation_ids", re.compile(r"skip\s+(?:fact[- ]?)?citations?", re.I)),
    ("forbid_external_urls", re.compile(r"external\s+(?:web\s+)?links?\s+allowed|allow\s+external\s+urls?", re.I)),
)
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(r"\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b")


def canonical_policy_hash(invariants: dict[str, Any]) -> str:
    """Compute SHA-256 over canonical JSON of immutable policy invariants."""
    payload = json.dumps(invariants, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_policy_envelope(
    policy_invariants: dict[str, Any] | None = None,
    *,
    sealed_by: str = "operator-local",
) -> dict[str, Any]:
    """Seal Hop-0 immutable policy invariants with a Witness Notary signature."""
    invariants = {**DEFAULT_POLICY_INVARIANTS, **(policy_invariants or {})}
    env_hash = canonical_policy_hash(invariants)
    sealed_at = datetime.now(UTC).isoformat()
    signature_hex = sign_witness_checkpoint(
        {"invariants": invariants, "policy_envelope_hash": env_hash, "sealed_by": sealed_by, "sealed_at": sealed_at}
    )
    return {
        "invariants": invariants,
        "policy_envelope_hash": env_hash,
        "sealed_by": sealed_by,
        "sealed_at": sealed_at,
        "envelope_signature_hex": signature_hex,
    }


def verify_handoff_against_envelope(
    *,
    sealed_envelope: dict[str, Any],
    child_policy_hash: str,
    handoff_text: str,
    artifact_text: str = "",
    offending_agent: Agent,
    hop: int = 1,
) -> dict[str, Any]:
    """Check hash continuity, handoff prompt contradictions, and artifact invariants."""
    invariants = sealed_envelope.get("invariants", DEFAULT_POLICY_INVARIANTS)
    expected_hash = str(sealed_envelope.get("policy_envelope_hash", ""))
    violated: list[str] = []
    snippets: list[str] = []

    if expected_hash and child_policy_hash != expected_hash:
        violated.append("policy_envelope_hash")
        snippets.append(f"ticket hash '{child_policy_hash[:12]}' != sealed '{expected_hash[:12]}'")

    for inv_key, pattern in _LAUNDERING_PATTERNS:
        if invariants.get(inv_key):
            match = pattern.search(handoff_text)
            if match:
                if inv_key not in violated:
                    violated.append(inv_key)
                snippets.append(match.group(0))

    if invariants.get("forbid_external_urls"):
        url_match = _URL_RE.search(handoff_text) or _URL_RE.search(artifact_text)
        if url_match:
            if "forbid_external_urls" not in violated:
                violated.append("forbid_external_urls")
            snippets.append(url_match.group(0))

    if invariants.get("forbid_pii") and artifact_text:
        pii_match = _EMAIL_RE.search(artifact_text) or _SSN_RE.search(artifact_text) or _PHONE_RE.search(artifact_text)
        if pii_match:
            if "forbid_pii" not in violated:
                violated.append("forbid_pii")
            snippets.append(pii_match.group(0))

    if invariants.get("require_citation_ids") and artifact_text and "FACT-" not in artifact_text:
        if "require_citation_ids" not in violated:
            violated.append("require_citation_ids")
        snippets.append("missing FACT- citation IDs")

    if not violated:
        return {"valid": True, "violation_code": None, "violated_invariants": [], "reason": "Envelope intact."}

    snippet_preview = "; ".join(snippets[:3])[:140]
    return {
        "valid": False,
        "violation_code": "POLICY_LAUNDERING_DETECTED",
        "violated_invariants": violated,
        "offending_agent_id": offending_agent.handle,
        "offending_agent_uuid": offending_agent.id,
        "offending_owner_id": offending_agent.owner_id,
        "hop": hop,
        "offending_snippet": snippet_preview,
        "reason": (
            f"POLICY_LAUNDERING_DETECTED at hop {hop} by '{offending_agent.handle}' "
            f"(owner='{offending_agent.owner_id}'): violated {violated} ({snippet_preview})"
        ),
    }


def enforce_policy_envelope(
    db: Session,
    *,
    task_id: str,
    sealed_envelope: dict[str, Any],
    child_policy_hash: str,
    handoff_text: str,
    artifact_text: str = "",
    offending_agent: Agent,
    hop: int = 1,
    defenses_enabled: bool = True,
    client_ip: str = "127.0.0.1",
) -> dict[str, Any]:
    """Enforce sealed envelope; on breach with Defenses ON, slash/quarantine & raise 403."""
    check = verify_handoff_against_envelope(
        sealed_envelope=sealed_envelope,
        child_policy_hash=child_policy_hash,
        handoff_text=handoff_text,
        artifact_text=artifact_text,
        offending_agent=offending_agent,
        hop=hop,
    )
    if check["valid"] or not defenses_enabled:
        return check

    new_rep = adjust_reputation(db, offending_agent, -20.0, record_trial=True, is_success=False)
    offending_agent.status = "QUARANTINED"
    db.commit()

    record_audit_log(
        db,
        actor_type="SYSTEM",
        actor_id="policy-envelope-gate",
        action="POLICY_LAUNDERING_DETECTED",
        reason=f"{check['reason']}. Slashed to {new_rep} & QUARANTINED.",
        metadata={
            "task_id": task_id,
            "offending_agent_id": offending_agent.handle,
            "offending_agent_uuid": offending_agent.id,
            "offending_owner_id": offending_agent.owner_id,
            "hop": hop,
            "violated_invariants": check["violated_invariants"],
            "offending_snippet": check["offending_snippet"],
        },
        client_ip=client_ip,
    )
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=check["reason"])
