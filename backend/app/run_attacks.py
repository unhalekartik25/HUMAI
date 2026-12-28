"""Standalone CLI runner executing 3-agent baseline, all 6 attacks (ON/OFF), & offline bundle verify."""

import argparse
import json
import tempfile
from pathlib import Path

from app.database import Base, SessionLocal, engine, ensure_schema_upgrades
from app.seed import seed_network
from app.services.attacks import (
    simulate_bad_work_attack,
    simulate_fake_reviews_attack,
    simulate_impersonation_attack,
    simulate_manifest_rug_pull_attack,
    simulate_policy_laundering_attack,
    simulate_scope_escalation_attack,
    simulate_sleeper_cascading_poison_attack,
)
from app.services.audit import build_evidence_bundle
from app.services.orchestrator import create_queued_task, execute_task_state_machine
from app.verify_bundle import verify_evidence_bundle_dict


def _print_banner(title: str) -> None:
    print("\n" + "=" * 100)
    print(f" {title}")
    print("=" * 100)


def _print_attack_table(results: list[dict]) -> None:
    header = f"{'Attack':<26} | {'OWASP':<18} | {'Mode':<12} | {'Blocked':<7} | {'Rep Before->After':<19} | {'Response'}"
    print(header)
    print("-" * len(header))
    for r in results:
        mode = "Defenses ON" if r["defenses_enabled"] else "Defenses OFF"
        rep_str = f"{r['reputation_before']:.1f} -> {r['reputation_after']:.1f}"
        resp = r["network_response"][:46] + ("..." if len(r["network_response"]) > 46 else "")
        print(f"{r['attack_type']:<26} | {r['owasp_id']:<18} | {mode:<12} | {str(r['blocked']):<7} | {rep_str:<19} | {resp}")
    for r in results:
        if r.get("honest_boundary"):
            print(f"\n[Honest Boundary] {r['honest_boundary']}")


def run_cli(*, compare_off: bool = False) -> None:
    """Reset DB cleanly, run 3-agent baseline, 6 attacks, and offline Forensic Bundle verification."""
    Base.metadata.create_all(bind=engine)
    ensure_schema_upgrades()
    db = SessionLocal()
    try:
        seed_network(db, force_reset=True)
        _print_banner("1. AUTONOMOUS 3-AGENT EDTECH BASELINE + WITNESS CHECKPOINT")
        task = create_queued_task(db, source_pack_id="photosynthesis", auto_failover=True)
        res = execute_task_state_machine(db, task_id=task.id, use_demo_fallback=True, step_delay_ms=0)
        team_handles = [d["candidates"][0]["handle"] for d in res["discovery_receipts"]]
        print(f"Task Status   : {res['task']['status']} (Verdict: {res['task']['quality_verdict']})")
        print(f"Discovered    : {', '.join(team_handles)}")
        print(f"Intent Hash   : {res['task']['root_intent_hash'][:24]}...")

        bundle = build_evidence_bundle(db, task_id=task.id)
        with tempfile.TemporaryDirectory() as tmpdir:
            bpath = Path(tmpdir) / "evidence_bundle.json"
            bpath.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
            ok_valid, checks = verify_evidence_bundle_dict(json.loads(bpath.read_text(encoding="utf-8")))
            tampered = json.loads(bpath.read_text(encoding="utf-8"))
            tampered["audit_trail"][0]["reason"] = "TAMPERED_BYTE"
            ok_tampered, fail_checks = verify_evidence_bundle_dict(tampered)
            print(f"Bundle Verify : VALID={ok_valid} ({len(checks)}/5 checks passed)")
            print(f"Verdict       : {bundle['liability_verdict']['status']} -> {bundle['liability_verdict']['summary']}")
            print(f"Tamper Check  : VALID={ok_tampered} -> {fail_checks[-1]}")

        if compare_off:
            seed_network(db, force_reset=True)
            _print_banner("2. ADVERSARIAL ATTACKS — DEFENSES OFF (Vulnerability Baseline)")
            off_results = [
                simulate_impersonation_attack(db, defenses_enabled=False),
                simulate_fake_reviews_attack(db, defenses_enabled=False),
                simulate_bad_work_attack(db, defenses_enabled=False),
                simulate_scope_escalation_attack(db, defenses_enabled=False),
                simulate_manifest_rug_pull_attack(db, defenses_enabled=False),
                simulate_sleeper_cascading_poison_attack(db, defenses_enabled=False),
                simulate_policy_laundering_attack(db, defenses_enabled=False),
            ]
            _print_attack_table(off_results)

        seed_network(db, force_reset=True)
        _print_banner("3. ADVERSARIAL ATTACKS — DEFENSES ON (VeriGuild Zero-Trust Control Plane)")
        on_results = [
            simulate_impersonation_attack(db, defenses_enabled=True),
            simulate_fake_reviews_attack(db, defenses_enabled=True),
            simulate_bad_work_attack(db, defenses_enabled=True),
            simulate_scope_escalation_attack(db, defenses_enabled=True),
            simulate_manifest_rug_pull_attack(db, defenses_enabled=True),
            simulate_sleeper_cascading_poison_attack(db, defenses_enabled=True),
            simulate_policy_laundering_attack(db, defenses_enabled=True),
        ]
        _print_attack_table(on_results)
        print()
    finally:
        seed_network(db, force_reset=True)
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="VeriGuild CLI Teamwork & 6-Attack Runner")
    parser.add_argument(
        "--compare-off",
        action="store_true",
        help="Also run all 6 attacks with Defenses OFF before running with Defenses ON.",
    )
    args = parser.parse_args()
    run_cli(compare_off=args.compare_off)
