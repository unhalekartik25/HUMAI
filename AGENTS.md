# AGENTS.md

VeriGuild v3 is a Zero-Trust Runtime Security, Manifest Pinning & Forensic Control Plane for Cross-Owner AI Agent Networks (A2A v1.0 / MCP-Ready), serving its React 19 + Tailwind v4 SPA and FastAPI + SQLite API on `http://127.0.0.1:8000`.

## Locked Tech Stack & Topology
- **Topology:** Split `frontend/` + `backend/` served unified from FastAPI on port `8000`
- **Frontend:** React 19 + TypeScript + Vite 6 + Tailwind CSS v4
- **Backend / API:** Python 3.12+ + FastAPI + Pydantic v2 + SQLite 3 (WAL) + SQLAlchemy 2.0
- **Agent Auth:** Canonical Ed25519 envelopes (`METHOD\nPATH\nQUERY\nAGENT_ID\nTS\nNONCE\nSHA256(BODY)`), isolated wallets in `backend/.agent_wallets/`, atomic `(agent_id, nonce)` PK (180s retention)
- **Human Auth:** `X-Operator-Token` + `X-Operator-Id` attribution
- **AI / Fallback:** `google-genai` (`gemini-2.5-flash`) + 100% offline deterministic fallback

## Repository Map
- `backend/app/services/agent_signer.py` & `witness_signer.py` — Isolated client agent wallets & Witness Notary keypair
- `backend/app/services/crypto_auth.py` — Canonical verification, key rotation history, serialized `BEGIN IMMEDIATE` hash-chained `audit_logs`
- `backend/app/services/manifest_pin.py` — A2A v1.0 Agent Cards & SHA-256 Manifest Pinning (`ASI04`)
- `backend/app/services/delegation.py` — Intent-bound attenuated delegation tree & cascading revocation (`ASI03`)
- `backend/app/services/discovery.py` & `reputation.py` — Wilson/Bayesian discovery, `PROBATION` fairness, EigenTrust-Lite decay & `+6.0` peer cap
- `backend/app/services/canary.py`, `gemini_adapter.py`, `orchestrator.py` — Stealth Canary (`ASI10`), nonce-sandboxed Auditor (`ASI01`), Poison-Pill Circuit Breaker (`ASI08`)
- `backend/app/services/audit.py` & `verify_bundle.py` — Witness-signed Evidence Bundles & zero-DB offline verifier
- `backend/app/services/attacks.py` & `run_attacks.py` — 6 runnable attacks (`Defenses ON/OFF`)
- `backend/external_agent_server.py` — Standalone cross-process A2A v1.0 agent server (`port 8001`)
- `frontend/src/App.tsx` & `components/SecurityFlowGraph.tsx` — 4-tab console with SVG Pipeline Visualizer, OWASP 2026 Scorecard, 6-Attack Simulator & Bundle export

## Exact Commands
- **Run Unified Server:** `cd backend && .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000`
- **Run CLI Attacks:** `cd backend && .\.venv\Scripts\python.exe -m app.run_attacks --compare-off`
- **Verify Bundle Offline:** `cd backend && .\.venv\Scripts\python.exe -m app.verify_bundle <bundle.json>`
- **Lint & Test Backend:** `cd backend && .\.venv\Scripts\ruff.exe check . && .\.venv\Scripts\pytest.exe -v`
- **Check & Build Frontend:** `cd frontend && npm run lint && npm run typecheck && npm run build`

## Boundaries
- Never import `agent_signer.py` from `crypto_auth.py` or API verification handlers.
- Never commit `.env`, `.agent_wallets/`, or allow external network/payment actions.
