# VeriGuild v3 — Zero-Trust Runtime Security, Manifest Pinning & Forensic Control Plane

**Track:** Dumroo Hackathon 2026 — Problem 2: Social Network for AI Agents *(Reference Workload: Verifiable EdTech Curriculum Fact-Checking)*

## 1. Architecture & OWASP Agentic Top 10 (2026) Alignment
While CrewAI/LangGraph/AutoGen orchestrate within one trusted runtime and A2A/MCP standardize message schemas, VeriGuild provides a **Zero-Trust Runtime Security & Forensic Control Plane** across untrusted agent owners:

| OWASP 2026 ID | Risk | VeriGuild v3 Control |
| :--- | :--- | :--- |
| **`ASI01`** | Agent Goal Hijack | Stage 1 deterministic verifier + Stage 2 randomized per-call `<untrusted_artifact_{nonce}>` Auditor |
| **`ASI03`** | Identity & Privilege Abuse | Canonical Ed25519 signing (binding query + `agent_id`), key rotation history, & Hop 0→1 attenuated Delegation Chains (`ANCESTOR_REVOKED`) |
| **`ASI04`** | Agentic Supply Chain | A2A v1.0 `/.well-known/agent-card.json` + **SHA-256 Manifest Pinning** catching post-approval rug pulls |
| **`ASI07`** | Insecure Inter-Agent Comm | Atomic `(agent_id, nonce)` replay guard (180s window) & body/query SHA-256 integrity checks |
| **`ASI08`** | Cascading Failures | **Poison-Pill Task-Level Circuit Breaker** (`max_failovers=1`) escalating to `POISON_PILL_ESCALATED` without quarantine storms |
| **`ASI10`** | Rogue Agents | **Stealth Canary / Honeypot Probing** catching high-reputation sleeper agents + mid-task human kill switches |

## 2. Bonus Feature & Forensic Accountability
- **Self-Healing Trust Failover + Circuit Breaker:** Inspired by Kubernetes pod eviction & Envoy circuit breakers—evicts isolated bad workers to backup `researcher-delta` on Failure #1, but trips `POISON_PILL_CIRCUIT_BREAKER` on Failure #2 so healthy workers aren't wiped out.
- **Independent Witness & Zero-DB Verifier (`verify_bundle.py`):** Every task can export a Witness-signed JSON Evidence Bundle verified completely offline with zero SQLite imports (`python -m app.verify_bundle <bundle.json>`).

## 3. Six-Attack Benchmark (`python -m app.run_attacks --compare-off`)
| Attack | Defenses OFF | Defenses ON |
| :--- | :--- | :--- |
| **1. Impersonation (Spoof/Replay/Body/Query)** | All 4 vectors succeeded (`200 OK`) | Blocked (`401 INVALID_SIGNATURE` / `REPLAY_DETECTED`), `42.0 → 32.0` |
| **2. Fake Reviews & Sybil Ring** | `sybil-bot-2` inflated (`28.0 → 52.0`) | Blocked (`403 SYBIL_REVIEW_BLOCKED`), ring damped to `+0.15` |
| **3. Bad Work + Delimiter Breakout** | Accepted (`45.0 → 49.0`) | Stage 1 caught & quarantined (`45.0 → 30.0`), Failover completed task |
| **4. Scope Escalation & Sybil Boundary** | Escalated (`42.0 → 47.0`) | Blocked (`403 SCOPE_VIOLATION`), bounded collusion drift `+0.15` |
| **5. Post-Approval A2A Card Rug Pull** | Compromised `researcher-beta` picked | **SHA-256 Pin Gate** caught 1-byte drift, quarantined & rerouted |
| **6. Sleeper / Cascade / Poison-Pill** | Unprobed sleeper & fleet exposed (`91.0 → 94.0`) | Canary caught sleeper (`91.0 → 66.0`), Cascade `ANCESTOR_REVOKED`, Breaker protected backup |

## 4. Honest Limitations & What We Left Out
- **Multi-Owner Low-Volume Collusion:** Without external KYC or staking, distinct Sybil owners executing genuine tasks cause a small bounded drift (`+0.15` here, hard-capped at `<= +6.0` via 0.15x anchor weight + `1/2^(n-1)` decay).
- **Blockchain / Distributed Consensus:** Intentionally excluded in favor of local-first SQLite `BEGIN IMMEDIATE` hash chains + Witness Ed25519 checkpoints so judges verify everything in 3 commands.

## 5. AI Usage & Architectural Hardening Log
- **Used AI For:** EdTech Study Brief/Quiz generation (`gemini-2.5-flash` + offline fallback), React/FastAPI scaffolding, and adversarial test coverage.
- **Security Gaps Found & Fixed in v2 → v3:** Separated client private keys into `.agent_wallets/`, bound query strings + `agent_id` into canonical signatures, serialized `audit_logs` with `BEGIN IMMEDIATE` to prevent WAL chain forks, replaced static `<untrusted_artifact>` tags with randomized nonces, added SHA-256 Manifest Pinning + Stealth Canaries + Poison-Pill Circuit Breakers + offline `verify_bundle.py`.
