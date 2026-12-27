"""Independent Witness / Notary Ed25519 keypair isolated from agent wallets & orchestrator."""

import hashlib
import json

from nacl.signing import SigningKey

# Isolated independent Witness Notary seed (separate from .agent_wallets/ and operator token)
_WITNESS_SEED = hashlib.sha256(b"veriguild-independent-witness-notary-v3").digest()
_WITNESS_SIGNING_KEY = SigningKey(_WITNESS_SEED)


def get_witness_public_key_hex() -> str:
    """Return the Witness Notary's 64-hex Ed25519 public key."""
    return _WITNESS_SIGNING_KEY.verify_key.encode().hex()


def sign_witness_checkpoint(statement: dict) -> str:
    """Sign a canonical JSON Witness Checkpoint Statement."""
    canonical = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _WITNESS_SIGNING_KEY.sign(canonical).signature.hex()


def sign_operator_root_ticket(
    *,
    ticket_id: str,
    task_id: str,
    root_intent_hash: str,
    issuer_id: str,
    assignee_id: str,
    allowed_scopes: list[str],
    expires_at_iso: str,
) -> str:
    """Sign Hop-0 Root Intent Ticket using the Control Plane Notary key."""
    scopes_str = json.dumps(sorted(allowed_scopes), separators=(",", ":"))
    msg = (
        f"{ticket_id}|{task_id}|ROOT|0|{root_intent_hash}|"
        f"{issuer_id}|{assignee_id}|{scopes_str}|{expires_at_iso}"
    ).encode()
    return _WITNESS_SIGNING_KEY.sign(msg).signature.hex()
