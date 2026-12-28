"""Standalone zero-DB offline Forensic Evidence Bundle & Flight Recorder verifier.

Uses ZERO SQLite, SQLAlchemy, or FastAPI imports—only stdlib + PyNaCl.
Executable via: python -m app.verify_bundle <path_to_bundle.json>
"""

import hashlib
import json
import sys
from pathlib import Path

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey


def _canonical_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _canonical_sha256(obj: object) -> str:
    return hashlib.sha256(_canonical_json(obj).encode("utf-8")).hexdigest()


def verify_evidence_bundle_dict(bundle: dict) -> tuple[bool, list[str]]:
    """Independently verify Witness signature, hash chain, manifest pins, delegation chain, & Flight Recorder."""
    checks: list[str] = []

    try:
        checkpoint = bundle["witness_checkpoint"]
        witness_sig = bundle["witness_signature"]
        witness_pub = bundle["witness_public_key_hex"]
        task_summary = bundle["task_summary"]
        agents = bundle["participating_agents"]
        delegation_chain = bundle["delegation_chain"]
        audit_trail = bundle["audit_trail"]
        policy_envelope = bundle["policy_envelope"]
        liability_verdict = bundle["liability_verdict"]
    except KeyError as exc:
        return False, [f"FAIL: Missing required bundle field {exc}"]

    # 1. Verify Witness Ed25519 signature & summary binding
    try:
        VerifyKey(bytes.fromhex(witness_pub)).verify(
            _canonical_json(checkpoint).encode("utf-8"),
            bytes.fromhex(witness_sig),
        )
        checks.append("PASS [1/5]: Witness Ed25519 signature verified.")
    except (BadSignatureError, ValueError):
        return False, checks + ["FAIL [1/5]: witness_signature invalid (Witness Checkpoint tampered)."]

    if (
        checkpoint.get("task_id") != task_summary.get("task_id")
        or checkpoint.get("final_state") != task_summary.get("final_state")
        or checkpoint.get("root_intent_hash") != task_summary.get("root_intent_hash")
    ):
        return False, checks + ["FAIL [1/5]: task_summary diverges from signed witness_checkpoint."]

    # 2. Verify SHA-256 hash-chained audit_trail
    expected_prev = "GENESIS"
    head_hash = "GENESIS"
    for row in audit_trail:
        if row.get("prev_hash") != expected_prev:
            return False, checks + [f"FAIL [2/5]: Audit chain broken at prev_hash for id={row.get('id')}."]
        raw = (
            f"{row['prev_hash']}|{row['created_at_iso']}|{row['actor_id']}|"
            f"{row['action']}|{row['reason']}|{row['metadata_json']}"
        )
        computed = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        if computed != row.get("entry_hash"):
            return False, checks + [f"FAIL [2/5]: Audit entry_hash mismatch (tampered row) at id={row.get('id')}."]
        expected_prev = computed
        head_hash = computed

    if len(audit_trail) != checkpoint.get("audit_entry_count") or head_hash != checkpoint.get("audit_head_hash"):
        return False, checks + ["FAIL [2/5]: Audit trail count or head_hash mismatches witness_checkpoint."]
    checks.append(f"PASS [2/5]: Audit hash chain verified ({len(audit_trail)} entries, head={head_hash[:12]}...).")

    # 3. Verify A2A Agent Card SHA-256 Manifest Pinning
    pin_map: dict[str, str] = {}
    agent_pubs: dict[str, str] = {}
    for a in agents:
        computed_pin = _canonical_sha256(a.get("agent_card", {}))
        if computed_pin != a.get("pinned_manifest_hash"):
            return False, checks + [
                f"FAIL [3/5]: Manifest pin mismatch on agent '{a.get('handle')}' (agent_card tampered)."
            ]
        pin_map[a["agent_id"]] = a["pinned_manifest_hash"]
        agent_pubs[a["agent_id"]] = a["public_key_hex"]

    if _canonical_sha256(pin_map) != checkpoint.get("manifest_pins_hash"):
        return False, checks + ["FAIL [3/5]: manifest_pins_hash mismatches witness_checkpoint."]
    checks.append(f"PASS [3/5]: All {len(agents)} A2A Agent Card manifest pins verified.")

    # 4. Verify Delegation Chain (signatures, root_intent_hash, parent links, monotonic attenuation)
    if _canonical_sha256(delegation_chain) != checkpoint.get("delegation_chain_hash"):
        return False, checks + ["FAIL [4/5]: delegation_chain_hash mismatches witness_checkpoint."]

    by_id = {t["ticket_id"]: t for t in delegation_chain}
    for t in delegation_chain:
        if t.get("root_intent_hash") != task_summary.get("root_intent_hash"):
            return False, checks + [f"FAIL [4/5]: Ticket '{t['ticket_id'][:8]}' root_intent_hash mismatch."]
        parent_id = t.get("parent_ticket_id")
        if parent_id is not None:
            parent = by_id.get(parent_id)
            if parent is None:
                return False, checks + [f"FAIL [4/5]: Missing parent ticket '{parent_id}'."]
            if t["depth"] != parent["depth"] + 1:
                return False, checks + [f"FAIL [4/5]: Invalid depth on ticket '{t['ticket_id'][:8]}'."]
            if not (set(t["allowed_scopes"]) < set(parent["allowed_scopes"])):
                return False, checks + [f"FAIL [4/5]: Scope attenuation violated on '{t['ticket_id'][:8]}'."]

        issuer_id = t["issuer_id"]
        is_root_operator = t["depth"] == 0 and parent_id is None and issuer_id not in agent_pubs
        pub_hex = witness_pub if is_root_operator else agent_pubs.get(issuer_id, "")
        scopes_str = json.dumps(sorted(t["allowed_scopes"]), separators=(",", ":"))
        parent_str = parent_id or "ROOT"
        msg = (
            f"{t['ticket_id']}|{t['task_id']}|{parent_str}|{t['depth']}|{t['root_intent_hash']}|"
            f"{issuer_id}|{t['assignee_id']}|{scopes_str}|{t['expires_at_iso']}"
        ).encode()
        try:
            VerifyKey(bytes.fromhex(pub_hex)).verify(msg, bytes.fromhex(t["signature_hex"]))
        except (BadSignatureError, ValueError):
            return False, checks + [f"FAIL [4/5]: Invalid Ed25519 signature on ticket '{t['ticket_id'][:8]}'."]

    checks.append(f"PASS [4/5]: Delegation chain verified ({len(delegation_chain)} ticket(s), attenuated & intent-bound).")

    # 5. Verify Policy Envelope & Black-Box Flight Recorder Liability Verdict Integrity
    env_hash = _canonical_sha256(policy_envelope.get("invariants", {}))
    if env_hash != policy_envelope.get("policy_envelope_hash"):
        return False, checks + ["FAIL [5/5]: policy_envelope.invariants hash mismatches policy_envelope_hash."]
    if env_hash != checkpoint.get("policy_envelope_hash"):
        return False, checks + ["FAIL [5/5]: policy_envelope_hash mismatches witness_checkpoint."]
    for t in delegation_chain:
        if t.get("policy_envelope_hash") != env_hash:
            return False, checks + [
                f"FAIL [5/5]: Ticket '{t['ticket_id'][:8]}' policy_envelope_hash downgraded/mismatched."
            ]
    if _canonical_sha256(liability_verdict) != checkpoint.get("liability_verdict_hash"):
        return False, checks + ["FAIL [5/5]: liability_verdict hash mismatches witness_checkpoint (tampered)."]

    checks.append("PASS [5/5]: Policy envelope & Flight Recorder liability verdict verified.")
    return True, checks


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python -m app.verify_bundle <path_to_bundle.json>", file=sys.stderr)
        return 2

    bundle_path = Path(sys.argv[1])
    if not bundle_path.is_file():
        print(f"ERROR: File not found: {bundle_path}", file=sys.stderr)
        return 2

    try:
        data = json.loads(bundle_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"ERROR: Invalid JSON in bundle: {exc}", file=sys.stderr)
        return 1

    valid, report = verify_evidence_bundle_dict(data)
    for line in report:
        print(line)

    lv = data.get("liability_verdict", {})
    print("\n+--- FLIGHT RECORDER LIABILITY VERDICT -----------------------+")
    print(f"| Status              : {lv.get('status')}")
    print(f"| Faulty Agent        : {lv.get('faulty_agent_id')}")
    print(f"| Faulty Owner        : {lv.get('faulty_owner_id')}")
    print(f"| Faulty Hop          : {lv.get('faulty_hop')}")
    print(f"| Violation Code      : {lv.get('violation_code')}")
    print(f"| Violated Invariants : {lv.get('violated_invariants')}")
    print(f"| Summary             : {lv.get('summary')}")
    print("+------------------------------------------------------------+")
    print("\nRESULT:", "VALID" if valid else "TAMPERED")
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
