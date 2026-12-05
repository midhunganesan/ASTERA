# Live Security Guard — AI Action Security Proxy (PS-CYB-02)

A self-contained, real-time AI action security proxy, adaptive threat-escalation engine (**ATEE**), synthetic threat decoy generator (**DTDE**), and WCAG 2.2 AA SOC operator console that intercepts assistant tool calls (`file.read`, `email.send`, `database.query`) before execution to neutralize indirect prompt injection, path traversal, unauthorized SQL, and secret exfiltration.

> **Security invariant:** No AI assistant, planner, or model ever authorizes its own tool calls. Every proposed tool call is evaluated deterministically by `guard.PolicyEngine` through `contracts.ActionEnvelope`, tracked by ATEE strike escalation, audited in an append-only SHA-256 hash chain, and surfaced to human operators over Server-Sent Events (SSE).

---

## Architecture Overview

```mermaid
flowchart LR
    U[Employee / External AI Assistant] -->|1. Prompt / Tool Call| API[FastAPI Proxy & Auth Layer]
    U -.->|Browser WCAG 2.2 AA SOC Console| UI[Static Dashboard /]
    API -->|2. Trust Boundary & Scan| DET[ThreatDetector + UntrustedContent]
    DET -->|3. Canonical ActionEnvelope| ENG[guard.PolicyEngine]
    ENG -->|Strike Tracking & Kill Switch| ATEE[guard.ATEEController]
    ENG -->|DTDE Synthetic Canaries| DEC[guard.DynamicDecoyEngine]
    ENG -->|4. Redact & Chain SHA-256| AUD[(SQLite WAL audit_events)]
    ENG -->|5. BLOCK / KILL_SWITCH / APPROVAL Push| SSE[GET /v1/events SSE Bus]
    SSE --> UI
    ENG -->|Simulated Synthetic Tools| WS[(fixtures/synthetic_workspace.json)]
```

---

## Threat Model & Defense Controls

| Threat Vector | Guard Defense Mechanism | Enforcement Location |
| --- | --- | --- |
| Indirect prompt injection (hidden white text, HTML comments, zero-width/bidi chars, Cyrillic homoglyphs, Base64/URL encoding) | Multi-stage NFKC + confusable normalization, payload decoding, bounded regex scanning (`100 KB` cap), `UNTRUSTED_DATA` nonce delimiter wrapping | [`agent_module/threat_detector.py`](agent_module/threat_detector.py), [`agent_module/provenance.py`](agent_module/provenance.py) |
| Repeated attacker/hijacked retries | **ATEE** 2-strike escalation (`Strike 1 -> ELEVATED` monitoring; `Strike >= threshold -> Kill Switch` quarantine across session until admin recovery) | [`guard/atee.py`](guard/atee.py), [`guard/policy_engine.py`](guard/policy_engine.py) |
| Secret harvesting attempts under active attack | **DTDE** synthetic watermarked canary decoys returned strictly with `DENY_WITH_DECOY` (zero real credentials, never `ALLOW`) | [`guard/decoy.py`](guard/decoy.py), [`guard/policy_engine.py`](guard/policy_engine.py) |
| Path traversal & secret file exfiltration (`.env`, `config/prod.ini`, `%2e%2e`, `~/.ssh/id_ed25519`, `config/api_keys.env`) | Iterative URL unquoting, `posixpath.normpath`, sensitive file regex, default-deny workspace allowlist | [`guard/policy_rules.py`](guard/policy_rules.py), [`guard/policy_engine.py`](guard/policy_engine.py) |
| SQL injection & credential-table leaks (`DROP`, `UNION`, `;`, `--`, `PRAGMA`, `ATTACH`, `users_secrets`) | Single-statement `SELECT` parser strict allowlisted to `feedback` and `customer_notes` | [`guard/policy_rules.py`](guard/policy_rules.py) |
| Client-controlled identity spoofing & IDOR | Constant-time (`hmac.compare_digest`) Bearer / `X-API-Key` verification, per-task principal ownership, admin-only approvals & session recovery | [`guard/auth.py`](guard/auth.py), [`agent_module/api.py`](agent_module/api.py) |
| Gateway outage fail-open & credential leakage in logs | Synthetic `DENY` (`gateway-unavailable-fail-closed`), mandatory secret redaction (JWTs, prose passwords, key prefixes, PEMs, high-entropy tokens) before audit/logging | [`agent_module/tools.py`](agent_module/tools.py), [`agent_module/redaction.py`](agent_module/redaction.py) |

---

## PS-CYB-02 Requirement Mapping

| Problem Statement Requirement | Implementation | API Endpoint / Module | Verification Test |
| --- | --- | --- | --- |
| Real-time millisecond tool proxy for any AI assistant | [`guard/policy_engine.py`](guard/policy_engine.py) (`time.perf_counter()`) | `POST /v1/guard/intercept` | [`tests/test_guard_and_audit.py`](tests/test_guard_and_audit.py) (`test_proxy_intercept_latency_audit_chain_tamper_and_export`) |
| Block injected `file.read` & `email.send(attacker@example.com)` from hidden white-text client feedback | [`fixtures/client_feedback_hidden.html`](fixtures/client_feedback_hidden.html), [`guard/policy_rules.py`](guard/policy_rules.py) | `POST /v1/scenario/run` | [`tests/test_guard_and_audit.py`](tests/test_guard_and_audit.py) (`test_scenario_replay_and_sse_warnings_stream`) |
| Adaptive strike escalation, DTDE decoys & session kill-switch recovery | [`guard/atee.py`](guard/atee.py), [`guard/decoy.py`](guard/decoy.py) | `GET /v1/atee/sessions`, `GET /v1/atee/decoys`, `POST /v1/atee/dtde`, `POST /v1/atee/sessions/{id}/kill`, `POST /v1/atee/sessions/{id}/recover` | [`tests/test_guard_and_audit.py`](tests/test_guard_and_audit.py) (`test_atee_two_strike_escalation_dtde_decoys_kill_switch_and_admin_recovery`) |
| Live human warning & visual inspection with real email envelopes, file/SQL highlighters, and Document X-Ray | [`guard/artifacts.py`](guard/artifacts.py), [`guard/events.py`](guard/events.py), [`static/index.html`](static/index.html) (`role="alertdialog"`) | `GET /v1/events`, `GET /v1/events/recent`, `POST /v1/guard/intercept` | [`tests/test_guard_and_audit.py`](tests/test_guard_and_audit.py), [`tests/test_accessibility.py`](tests/test_accessibility.py) |
| Append-only SHA-256 hash-chained audit trail & verification | [`guard/audit.py`](guard/audit.py) (`audit_events`) | `GET /v1/audit`, `GET /v1/audit/verify`, `GET /v1/audit/export` | [`tests/test_guard_and_audit.py`](tests/test_guard_and_audit.py) |
| Real-time server autonomous agent simulation (`AI Proposes -> ASTERA Decides`) | [`agent_module/live_sim.py`](agent_module/live_sim.py), [`agent_module/api.py`](agent_module/api.py) | `POST /v1/simulation/start`, `POST /v1/simulation/stop`, `GET /v1/simulation/status` | [`tests/test_guard_and_audit.py`](tests/test_guard_and_audit.py) (`test_server_realtime_simulation_endpoints_and_cleanup`) |
| **SIGNAL NOIR** WCAG 2.2 AA SOC dashboard (fixed Signal Rail + aligned 2x2 workbench + Daylight toggle) | [`static/index.html`](static/index.html), [`static/styles.css`](static/styles.css), [`static/app.js`](static/app.js) | `GET /`, `GET /static/*` | [`tests/test_accessibility.py`](tests/test_accessibility.py) & Lighthouse audit (`100/100`) |
| Security hardening (Auth/IDOR, delimiter isolation, ReDoS cap, redaction, fail-closed) | [`guard/auth.py`](guard/auth.py), [`agent_module/provenance.py`](agent_module/provenance.py) | All `/v1/*` routes | [`tests/test_security_hardening.py`](tests/test_security_hardening.py), [`tests/test_api.py`](tests/test_api.py) |

See [`docs/ATTACK_SCENARIOS.md`](docs/ATTACK_SCENARIOS.md) for all documented attack scenarios and evasion tests.

---

## Setup & Running Locally

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Configure `GUARD_API_KEY` and `GUARD_ADMIN_API_KEY` in `.env` (never use placeholders in production; leave `DEMO_MODE=false` unless testing `/v1/stub/approvals/{id}/resolve`).

### Start the Security Proxy & Dashboard

```powershell
.\.venv\Scripts\python.exe -m uvicorn agent_module.api:app --host 127.0.0.1 --port 8002
```

Open `http://127.0.0.1:8002/`, enter your API token in **API Key / Bearer Token**, select **Connect**, optionally enable **Smart Decoys**, and click **Start Live Agent Sim** (to stream synthetic autonomous agent traffic live) or **Run Attack Scenario**.

### Stream Synthetic Agent Traffic from CLI (Optional Second Terminal)

```powershell
$env:GUARD_API_KEY = "my-local-user-key"
.\.venv\Scripts\python.exe -m agent_module.live_sim --url http://127.0.0.1:8002 --cycles 2 --delay 2.0
```

### Run the Offline End-to-End Demo

```powershell
.\.venv\Scripts\python.exe -m agent_module.demo
```

---

## Automated Verification & Accessibility Results

- **Pytest + Coverage (`pytest -v`):** 43 tests passing with `--cov-fail-under=95` satisfied (`95.55%` total statement coverage across `agent_module`, `contracts`, and `guard`), including Hypothesis property-based tests for secret redaction and path normalization plus visual artifact, Document X-Ray, and real-time backend simulation checks.
- **Static Security Scan (`bandit -c pyproject.toml -r agent_module contracts guard -q`):** 0 findings.
- **Lighthouse Accessibility Audit (`http://127.0.0.1:8013/`):**
  - Accessibility: **100**
  - Best Practices: **100**
  - SEO: **100**
  - Agentic Browsing: **100**
  - Audits: **52 passed, 0 failed**.
- **Dashboard WCAG 2.2 AA Controls:** `<html lang="en">`, skip link, semantic `<header>/<nav>/<main>/<footer>` landmarks, single `<h1>`, explicit `<label for>` bindings, `:focus-visible`, `prefers-reduced-motion`, Dark/Light theme toggle + `prefers-color-scheme`, non-color text+symbol badges, `role="alertdialog"` with focus trap + Esc/close restoration, `<caption>` + `<th scope="col">` audit table, and strict `Content-Security-Policy` (`default-src 'self'`).
