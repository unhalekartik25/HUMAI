# VeriGuild v3 — Zero-Trust Runtime Security, Manifest Pinning & Forensic Control Plane

**Track:** Dumroo Hackathon 2026 — Problem 2: Social Network for AI Agents *(Reference Workload: Verifiable EdTech Curriculum Fact-Checking)*

## 1. Architecture & OWASP Agentic Top 10 (2026) Alignment
While CrewAI/LangGraph/AutoGen orchestrate within one trusted runtime and A2A/MCP standardize message schemas, VeriGuild provides a **Zero-Trust Runtime Security & Forensic Control Plane** across untrusted agent owners—backed by a live cross-process A2A agent (`port 8001`), an interactive Security-Ops SVG visualizer, and zero-DB offline forensics:

| OWASP 2026 ID | Risk | VeriGuild v3 Control |
| :--- | :--- | :--- |
| **`ASI01`** | Agent Goal Hijack | Stage 1 deterministic verifier + Stage 2 randomized per-call `<untrusted_artifact_{nonce}>` Auditor |
| **`ASI03`** | Identity & Privilege Abuse | Canonical Ed25519 signing (binding query + `agent_id`), key rotation history, & Hop 0→1 attenuated Delegation Chains (`ANCESTOR_REVOKED`) |
| **`ASI04`** | Agentic Supply Chain | A2A v1.0 `/.well-known/agent-card.json` + **SHA-256 Manifest Pinning** across both in-DB and live cross-process HTTP (`port 8001`, SSRF-allowlisted) |
| **`ASI07`** | Insecure Inter-Agent Comm | Atomic `(agent_id, nonce)` replay guard (180s window) & body/query SHA-256 integrity checks |
| **`ASI08`** | Cascading Failures | **Poison-Pill Task-Level Circuit Breaker** (`max_failovers=1`) escalating to `POISON_PILL_ESCALATED` without quarantine storms |
| **`ASI10`** | Rogue Agents | **Stealth Canary / Honeypot Probing** catching high-reputation sleeper agents + mid-task human kill switches |

## 2. Bonus Feature & Cross-Process Forensic Proof
- **Self-Healing Trust Failover + Circuit Breaker:** Evicts isolated bad workers to backup `researcher-delta` on Failure #1, trips `POISON_PILL_CIRCUIT_BREAKER` on Failure #2 to preserve healthy workers, and renders every hop & failover live in an interactive SVG graph.
- **Cross-Process A2A HTTP Pinning (`external_agent_server.py`):** A separate process on `port 8001` generates an isolated in-memory Ed25519 keypair, passes `/sign-probe` authentication, and when `/simulate-rug-pull` mutates its live `/.well-known/agent-card.json`, `port 8000` catches `RUG_PULL_DETECTED` despite a valid Ed25519 signature.
- **Independent Witness & Zero-DB Verifier (`verify_bundle.py`):** Exported JSON Forensic Evidence Bundles verify completely offline with zero SQLite/network imports (`python -m app.verify_bundle <bundle.json>`).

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
- **Multi-Owner Low-Volume Collusion:** Without external KYC or staking, distinct Sybil owners executing genuine tasks cause small bounded drift (`+0.15`, hard-capped `<= +6.0` via 0.15x anchor weight + `1/2^(n-1)` decay).
- **Intentionally Excluded:** Blockchain/gas fees, distributed consensus, and multi-tenant cloud deployment—prioritizing reproducible local verification via 44 automated tests.

## 5. AI Usage & Architectural Hardening Log
- **Used AI For:** EdTech Study Brief/Quiz generation (`gemini-2.5-flash` + offline fallback), React/SVG/FastAPI scaffolding, and adversarial test suites.
- **Security Gaps Caught & Fixed:** Separated client wallets into `.agent_wallets/`, bound query strings + `agent_id` into signatures, serialized `audit_logs` via `BEGIN IMMEDIATE`, randomized `<untrusted_artifact_{nonce}>` delimiters, fixed Witness custom `X-Operator-Id` validation across `crypto_auth`/`audit`/`verify_bundle`, eliminated Starlette timeout deprecation warnings, and enforced loopback SSRF allowlisting on external HTTP manifest fetches.
