"""Isolated client-side agent wallet store & Ed25519 request/ticket signer.

Server verification code (crypto_auth.py) NEVER imports this module.
Private keys live in backend/.agent_wallets/ (gitignored) so rotation and signing stay purely client-side.
"""

import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlencode

from nacl.signing import SigningKey

_WALLET_DIR = Path(__file__).resolve().parents[2] / ".agent_wallets"

_KNOWN_HANDLES: set[str] = {
    "planner-alpha",
    "researcher-beta",
    "researcher-delta",
    "researcher-newbie",
    "researcher-sleeper",
    "auditor-gamma",
    "rogue-spoofer",
    "rogue-researcher",
    "sybil-bot-1",
    "sybil-bot-2",
}


def deterministic_agent_id(handle: str) -> str:
    """Return a deterministic UUIDv5 for seeded test agent handles."""
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"veriguild.agent.{handle}"))


def _wallet_path(handle: str) -> Path:
    return _WALLET_DIR / f"{handle}.json"


def _ensure_wallet_file(handle: str) -> bytes:
    """Load private key seed from .agent_wallets/<handle>.json or initialize deterministic test seed."""
    _WALLET_DIR.mkdir(parents=True, exist_ok=True)
    path = _wallet_path(handle)
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        return bytes.fromhex(data["private_seed_hex"])

    if handle not in _KNOWN_HANDLES:
        raise KeyError(f"No simulated wallet for agent handle '{handle}'")

    seed_bytes = hashlib.sha256(f"veriguild-test-wallet:{handle}".encode()).digest()
    path.write_text(
        json.dumps({"handle": handle, "private_seed_hex": seed_bytes.hex()}, indent=2),
        encoding="utf-8",
    )
    return seed_bytes


def reset_local_wallets() -> None:
    """Reset local .agent_wallets/ directory back to deterministic seed state."""
    if _WALLET_DIR.exists():
        for file in _WALLET_DIR.glob("*.json"):
            file.unlink(missing_ok=True)
    for handle in sorted(_KNOWN_HANDLES):
        _ensure_wallet_file(handle)


def get_signing_key(handle: str) -> SigningKey:
    """Return the simulated client-side Ed25519 SigningKey for an agent handle."""
    return SigningKey(_ensure_wallet_file(handle))


def get_public_key_hex(handle: str) -> str:
    """Return the 64-hex Ed25519 public key from the client wallet."""
    return get_signing_key(handle).verify_key.encode().hex()


def rotate_local_wallet(handle: str, new_seed_bytes: bytes | None = None) -> tuple[SigningKey, str]:
    """Generate and persist a new Ed25519 wallet seed, returning (old_signing_key, new_public_key_hex)."""
    old_key = get_signing_key(handle)
    next_seed = new_seed_bytes or hashlib.sha256(f"rotated:{handle}:{uuid.uuid4().hex}".encode()).digest()
    new_key = SigningKey(next_seed)
    _WALLET_DIR.mkdir(parents=True, exist_ok=True)
    _wallet_path(handle).write_text(
        json.dumps({"handle": handle, "private_seed_hex": next_seed.hex()}, indent=2),
        encoding="utf-8",
    )
    return old_key, new_key.verify_key.encode().hex()


def canonical_json_hash(body: dict | None) -> str:
    """Compute SHA-256 hex digest of canonical JSON body."""
    serialized = json.dumps(body or {}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def canonical_sorted_query(query_params: dict | list[tuple[str, str]] | str | None) -> str:
    """Sort and URL-encode query parameters deterministically for request signing."""
    if not query_params:
        return ""
    if isinstance(query_params, str):
        pairs = [tuple(part.split("=", 1)) if "=" in part else (part, "") for part in query_params.lstrip("?").split("&") if part]
    elif isinstance(query_params, dict):
        pairs = [(str(k), str(v)) for k, v in query_params.items() if v is not None]
    else:
        pairs = [(str(k), str(v)) for k, v in query_params]
    return urlencode(sorted(pairs))


def build_canonical_envelope_string(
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
    canonical = f"{method.upper()}\n{path}\n{c_query}\n{agent_id}\n{timestamp_utc}\n{nonce}\n{body_hash}"
    return canonical.encode("utf-8")


def sign_agent_request(
    *,
    signer_handle: str,
    method: str,
    path: str,
    body: dict | None = None,
    query_params: dict | list[tuple[str, str]] | str | None = None,
    agent_id: str | None = None,
    nonce: str | None = None,
    timestamp_utc: str | None = None,
    signing_key_override: SigningKey | None = None,
) -> dict[str, str]:
    """Sign a canonical HTTP/agent envelope using the simulated client wallet."""
    ts = timestamp_utc or datetime.now(UTC).isoformat()
    req_nonce = nonce or f"n-{uuid.uuid4().hex[:16]}"
    bound_agent_id = agent_id or deterministic_agent_id(signer_handle)
    msg = build_canonical_envelope_string(
        method=method,
        path=path,
        query_params=query_params,
        agent_id=bound_agent_id,
        timestamp_utc=ts,
        nonce=req_nonce,
        body=body,
    )
    sk = signing_key_override or get_signing_key(signer_handle)
    sig_hex = sk.sign(msg).signature.hex()
    return {
        "agent_id": bound_agent_id,
        "timestamp_utc": ts,
        "nonce": req_nonce,
        "query": canonical_sorted_query(query_params),
        "body_sha256": canonical_json_hash(body),
        "signature_hex": sig_hex,
    }


def sign_delegation_ticket(
    *,
    issuer_handle: str,
    ticket_id: str,
    task_id: str,
    parent_ticket_id: str | None,
    depth: int,
    root_intent_hash: str,
    issuer_id: str,
    assignee_id: str,
    allowed_scopes: list[str],
    expires_at_iso: str,
) -> str:
    """Sign an attenuated Delegation Ticket payload with the issuer's private key."""
    scopes_str = json.dumps(sorted(allowed_scopes), separators=(",", ":"))
    parent_str = parent_ticket_id or "ROOT"
    msg = (
        f"{ticket_id}|{task_id}|{parent_str}|{depth}|{root_intent_hash}|"
        f"{issuer_id}|{assignee_id}|{scopes_str}|{expires_at_iso}"
    ).encode()
    return get_signing_key(issuer_handle).sign(msg).signature.hex()
