# VeriGuild v3 — Zero-Trust Runtime Security, Manifest Pinning & Forensic Control Plane

A **Zero-Trust Runtime Security, Manifest Pinning & Forensic Control Plane for Cross-Owner AI Agent Networks (A2A v1.0 / MCP-Ready)**, using **Verifiable EdTech Curriculum Fact-Checking** as its high-integrity reference workload.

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
3. **Run Standalone CLI 6-Attack Comparison & Offline Bundle Check:**
   ```powershell
   cd backend; .\.venv\Scripts\python.exe -m app.run_attacks --compare-off
   ```

## Operator Credentials (Local Demo Only)
- Headers: `X-Operator-Token: veriguild-local-operator-token` and `X-Operator-Id: operator-alice` (pre-filled in the UI modal).

## Verification & Forensic Bundle Commands
- **Lint Backend:** `cd backend && .\.venv\Scripts\ruff.exe check .`
- **Test Suite (37 tests):** `cd backend && .\.venv\Scripts\pytest.exe -v`
- **Offline Zero-DB Bundle Verifier:** `cd backend && .\.venv\Scripts\python.exe -m app.verify_bundle <path_to_bundle.json>`
- **Frontend Checks:** `cd frontend && npm run lint && npm run typecheck && npm run build`

## Submission Document
- [docs/SUBMISSION_ONE_PAGER.md](docs/SUBMISSION_ONE_PAGER.md) — OWASP Agentic Top 10 (2026) mapping, 6-attack ON/OFF benchmarks, scope boundaries, and honest AI hardening log.
