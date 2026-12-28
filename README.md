# VeriGuild v4 — Zero-Trust Control Plane, Anti-Constraint-Laundering Policy Envelopes & Offline Forensic Flight Recorder

A **Zero-Trust Runtime Security, Manifest Pinning, Anti-Constraint-Laundering & Forensic Flight Recorder Control Plane for Cross-Owner AI Agent Networks (A2A v1.0 / MCP-Ready)**, using **Verifiable EdTech Curriculum Fact-Checking** as its high-integrity reference workload.

## 3-Command Local Boot

1. **Install Dependencies & Build Frontend:**
   ```powershell
   cd backend; python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   cd ..\frontend; npm install; npm run build
   ```
2. **Launch Unified App (`http://127.0.0.1:8000`):**
   ```powershell
   cd backend; .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
   *(Works 100% offline deterministically by default. Optional: set `GEMINI_API_KEY` and `DEMO_MODE=false` in `.env` for live `gemini-2.5-flash` calls.)*
3. **Run Standalone CLI 7-Attack Comparison & 5/5 Flight Recorder Check:**
   ```powershell
   cd backend; .\.venv\Scripts\python.exe -m app.run_attacks --compare-off
   ```

## Optional Live 2-Process A2A Rug-Pull Demo (Port 8001)

Demonstrate real cross-process Ed25519 signing and live HTTP SHA-256 manifest pinning across two separate OS processes:

1. **Terminal 1 — Main Control Plane (`port 8000`):**
   ```powershell
   cd backend; .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
2. **Terminal 2 — Standalone External A2A v1.0 Agent (`port 8001`):**
   ```powershell
   cd backend; .\.venv\Scripts\python.exe -m uvicorn external_agent_server:app --host 127.0.0.1 --port 8001
   ```
3. **Trigger & Catch the Rug Pull:**
   - In Tab 1 of `http://127.0.0.1:8000`, click **Register & Pin `127.0.0.1:8001`**, then click **Verify Live HTTP Manifest Pin** (`PIN_VALID`).
   - Run the red-team rug pull against port `8001` (keeps the same valid Ed25519 private key, mutates Agent Card metadata):
     ```powershell
     curl -X POST http://127.0.0.1:8001/simulate-rug-pull
     ```
   - Click **Verify Live HTTP Manifest Pin** again → VeriGuild detects `RUG_PULL_DETECTED`, prints exact SHA-256 drift + field diff (`description`, `skills`), logs `LIVE_HTTP_MANIFEST_RUG_PULL_DETECTED`, and quarantines `external-researcher-8001`.

## Operator Credentials (Local Demo Only)
- Headers: `X-Operator-Token: veriguild-local-operator-token` and `X-Operator-Id: operator-alice` (pre-filled in the UI modal).

## Verification & Offline Flight Recorder Commands
- **Lint Backend:** `cd backend && .\.venv\Scripts\ruff.exe check .`
- **Test Suite (52 tests):** `cd backend && .\.venv\Scripts\pytest.exe -v`
- **Offline Zero-DB Flight Recorder Verifier (5/5 Checks):** `cd backend && .\.venv\Scripts\python.exe -m app.verify_bundle <path_to_bundle.json>`
- **Frontend Checks:** `cd frontend && npm run lint && npm run typecheck && npm run build`

## Submission Document
- [docs/SUBMISSION_ONE_PAGER.md](docs/SUBMISSION_ONE_PAGER.md) — OWASP Agentic Top 10 (2026) mapping, 7-attack ON/OFF benchmarks, cross-process HTTP rug-pull proof, Flight Recorder liability attribution, and honest AI hardening log.
