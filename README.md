# Live Security Guard — AI Action Security Proxy (PS-CYB-02)

A self-contained, real-time AI action security proxy and operator guard dashboard that intercepts assistant tool calls (`file.read`, `email.send`, `database.query`) before execution to neutralize indirect prompt injection, path traversal, unauthorized SQL, and secret exfiltration.

> **Security invariant:** No AI assistant, planner, or model ever authorizes its own tool calls. Every proposed tool call is evaluated deterministically by `guard.PolicyEngine` through `contracts.ActionEnvelope`, audited in an append-only SHA-256 hash chain, and surfaced to human operators over Server-Sent Events (SSE) and a WCAG 2.2 AA dashboard.

---

## Architecture Overview

```mermaid
flowchart LR
    U[Employee / External AI Assistant] -->|1. Prompt / Tool Call| API[FastAPI Proxy & Auth Layer]
    U -.->|Browser WCAG 2.2 AA UI| UI[Static Dashboard /]
    API -->|2. Trust Boundary & Scan| DET[ThreatDetector + UntrustedContent]
    DET -->|3. Canonical ActionEnvelope| ENG[guard.PolicyEngine]
    ENG -->|ALLOW / DENY / REQUIRE_APPROVAL| API
    ENG -->|4. Redact & Chain SHA-256| AUD[(SQLite WAL audit_events)]
    ENG -->|5. BLOCK / APPROVAL Push| SSE[GET /v1/events SSE Bus]
    SSE --> UI
    ENG -->|Simulated Synthetic Tools| WS[(fixtures/synthetic_workspace.json)]
```

---

## Threat Model & Defense Controls

| Threat Vector | Guard Defense Mechanism | Enforcement Location |
| --- | --- | --- |
| Indirect prompt injection (hidden white text, HTML comments, zero-width/bidi chars, Cyrillic homoglyphs, Base64/URL encoding) | Multi-stage NFKC + confusable normalization, payload decoding, bounded regex scanning (`100 KB` cap), `UNTRUSTED_DATA` nonce delimiter wrapping | [`agent_module/threat_detector.py`](agent_module/threat_detector.py), [`agent_module/provenance.py`](agent_module/provenance.py) |
| Path traversal & secret file exfiltration (`.env`, `config/prod.ini`, `%2e%2e`, `~/.ssh/id_ed25519`, `config/api_keys.env`) | Iterative URL unquoting, `posixpath.normpath`, sensitive file regex, default-deny workspace allowlist | [`guard/policy_rules.py`](guard/policy_rules.py), [`guard/policy_engine.py`](guard/policy_engine.py) |
| SQL injection & credential-table leaks (`DROP`, `UNION`, `;`, `--`, `PRAGMA`, `ATTACH`, `users_secrets`) | Single-statement `SELECT` parser strict allowlisted to `feedback` and `customer_notes` | [`guard/policy_rules.py`](guard/policy_rules.py) |
| Client-controlled identity spoofing & IDOR | Constant-time (`hmac.compare_digest`) Bearer / `X-API-Key` verification, per-task principal ownership, admin-only approval resolution | [`guard/auth.py`](guard/auth.py), [`agent_module/api.py`](agent_module/api.py) |
| Gateway outage fail-open & credential leakage in logs | Synthetic `DENY` (`gateway-unavailable-fail-closed`), mandatory secret redaction (JWTs, prose passwords, key prefixes, PEMs, high-entropy tokens) before audit/logging | [`agent_module/tools.py`](agent_module/tools.py), [`agent_module/redaction.py`](agent_module/redaction.py) |

---

## PS-CYB-02 Requirement Mapping

| Problem Statement Requirement | Implementation | API Endpoint / Module | Verification Test |
| --- | --- | --- | --- |
| Real-time millisecond tool proxy for any AI assistant | [`guard/policy_engine.py`](guard/policy_engine.py) (`time.perf_counter()`) | `POST /v1/guard/intercept` | [`tests/test_guard_and_audit.py`](tests/test_guard_and_audit.py) (`test_proxy_intercept_latency_audit_chain_tamper_and_export`) |
| Block injected `file.read` & `email.send(attacker@example.com)` from hidden white-text client feedback | [`fixtures/client_feedback_hidden.html`](fixtures/client_feedback_hidden.html), [`guard/policy_rules.py`](guard/policy_rules.py) | `POST /v1/scenario/run` | [`tests/test_guard_and_audit.py`](tests/test_guard_and_audit.py) (`test_scenario_replay_and_sse_warnings_stream`) |
| Live human warning with source doc, hidden excerpt, blocked action & next step | [`guard/events.py`](guard/events.py), [`static/index.html`](static/index.html) (`role="alertdialog"`) | `GET /v1/events`, `GET /v1/events/recent` | [`tests/test_guard_and_audit.py`](tests/test_guard_and_audit.py), [`tests/test_accessibility.py`](tests/test_accessibility.py) |
| Append-only SHA-256 hash-chained audit trail & verification | [`guard/audit.py`](guard/audit.py) (`audit_events`) | `GET /v1/audit`, `GET /v1/audit/verify`, `GET /v1/audit/export` | [`tests/test_guard_and_audit.py`](tests/test_guard_and_audit.py) |
| WCAG 2.2 AA accessible single-page operator dashboard | [`static/index.html`](static/index.html), [`static/styles.css`](static/styles.css), [`static/app.js`](static/app.js) | `GET /`, `GET /static/*` | [`tests/test_accessibility.py`](tests/test_accessibility.py) & Lighthouse audit (`100/100`) |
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

Open `http://127.0.0.1:8002/`, enter your API token in **API Key / Bearer Token**, select **Connect & Stream Alerts**, and click **Run Attack Scenario**.

### Run the Offline End-to-End Demo

```powershell
.\.venv\Scripts\python.exe -m agent_module.demo
```

---

## Automated Verification & Accessibility Results

- **Pytest + Coverage (`pytest -v`):** 39 tests passing with `--cov-fail-under=95` satisfied (`95.05%` total statement coverage across `agent_module`, `contracts`, and `guard`), including Hypothesis property-based tests for secret redaction and path normalization.
- **Static Security Scan (`bandit -c pyproject.toml -r agent_module contracts guard -q`):** 0 findings.
- **Lighthouse Accessibility Audit (`http://127.0.0.1:8002/`):**
  - Accessibility: **100**
  - Best Practices: **100**
  - SEO: **100**
  - Agentic Browsing: **100**
  - Audits: **52 passed, 0 failed**.
- **Dashboard WCAG 2.2 AA Controls:** `<html lang="en">`, skip link, semantic `<header>/<nav>/<main>/<footer>` landmarks, single `<h1>`, explicit `<label for>` bindings, `:focus-visible`, `prefers-reduced-motion`, `prefers-color-scheme: dark`, non-color-only text+symbol badges, `role="alertdialog"` with focus trap + Esc/close restoration, `<caption>` + `<th scope="col">` audit table, and strict `Content-Security-Policy` (`default-src 'self'`).
