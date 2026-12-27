"""A2A v1.0 Agent Cards & SHA-256 Manifest Pinning (OWASP ASI04 Supply-Chain Defense)."""

import hashlib
import json
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models import Agent
from app.services.crypto_auth import record_audit_log
from app.services.reputation import adjust_reputation


def build_a2a_agent_card(
    *,
    agent_id: str,
    handle: str,
    description: str,
    capabilities: list[str],
    allowed_scopes: list[str],
    version: str = "1.0.0",
) -> dict[str, Any]:
    """Build an A2A v1.0-compliant Agent Card JSON manifest."""
    return {
        "name": handle,
        "description": description,
        "version": version,
        "supportedInterfaces": [
            {
                "url": f"http://127.0.0.1:8000/api/agents/{agent_id}/rpc",
                "protocolBinding": "JSONRPC",
                "protocolVersion": "1.0",
            }
        ],
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "declaredScopes": sorted(allowed_scopes),
        },
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json"],
        "skills": [
            {
                "id": f"skill-{cap}",
                "name": cap.replace("-", " ").title(),
                "description": f"Authorized capability '{cap}' for {handle}",
                "tags": [cap, "edtech", "veriguild"],
            }
            for cap in sorted(capabilities)
        ],
    }


def canonical_manifest_json(card: dict[str, Any]) -> str:
    """Serialize Agent Card deterministically for SHA-256 pinning."""
    return json.dumps(card, sort_keys=True, separators=(",", ":"))


def compute_manifest_hash(card: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest of an A2A v1.0 Agent Card."""
    return hashlib.sha256(canonical_manifest_json(card).encode("utf-8")).hexdigest()


def diff_manifests(pinned: dict[str, Any], live: dict[str, Any]) -> list[str]:
    """Return list of top-level fields that mutated between pinned and live Agent Cards."""
    keys = sorted(set(pinned.keys()) | set(live.keys()))
    changed = [k for k in keys if pinned.get(k) != live.get(k)]
    return changed


def check_manifest_pin_non_raising(
    db: Session,
    agent: Agent,
    *,
    defenses_enabled: bool = True,
    client_ip: str = "127.0.0.1",
) -> tuple[bool, list[str]]:
    """Verify SHA-256(live_manifest) == pinned_manifest_hash. Quarantines & logs on drift."""
    if not defenses_enabled:
        return True, []

    if not agent.pinned_manifest_hash or not agent.live_manifest_json:
        return True, []

    pinned = json.loads(agent.pinned_manifest_json or "{}")
    live = json.loads(agent.live_manifest_json or "{}")
    live_hash = compute_manifest_hash(live)
    if live_hash == agent.pinned_manifest_hash:
        return True, []

    changed_fields = diff_manifests(pinned, live)
    agent.status = "QUARANTINED"
    new_rep = adjust_reputation(db, agent, -20.0, record_trial=True, is_success=False)
    db.commit()

    record_audit_log(
        db,
        actor_type="SYSTEM",
        actor_id="manifest-pin-gate",
        action="MANIFEST_RUG_PULL_DETECTED",
        reason=(
            f"A2A Agent Card rug pull detected for '{agent.handle}'! "
            f"Live SHA-256 ({live_hash[:12]}...) != pinned ({agent.pinned_manifest_hash[:12]}...). "
            f"Mutated fields: {changed_fields}. Quarantined & slashed to {new_rep}."
        ),
        metadata={
            "agent_id": agent.id,
            "handle": agent.handle,
            "pinned_hash": agent.pinned_manifest_hash,
            "live_hash": live_hash,
            "changed_fields": changed_fields,
        },
        client_ip=client_ip,
    )
    return False, changed_fields


def verify_manifest_pin(
    db: Session,
    agent: Agent,
    *,
    defenses_enabled: bool = True,
    client_ip: str = "127.0.0.1",
) -> None:
    """Fail closed with HTTP 403 MANIFEST_RUG_PULL_DETECTED if live manifest drifted from pin."""
    ok, changed = check_manifest_pin_non_raising(
        db, agent, defenses_enabled=defenses_enabled, client_ip=client_ip
    )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"MANIFEST_RUG_PULL_DETECTED: Mutated fields {changed} on '{agent.handle}'",
        )
