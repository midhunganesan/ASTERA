"use strict";

(() => {
  const STORAGE_KEY = "lsg_api_token";
  let sseController = null;
  let lastFocusedBeforeModal = null;

  const $ = (id) => document.getElementById(id);

  function getToken() {
    const input = $("api-key-input");
    const typed = input ? input.value.trim() : "";
    if (typed) return typed;
    try {
      return window.sessionStorage.getItem(STORAGE_KEY) || "";
    } catch {
      return "";
    }
  }

  function setStatus(message) {
    const el = $("status-live");
    if (el) el.textContent = message;
  }

  function badgeInfo(decision) {
    if (decision === "ALLOW") return { cls: "badge-allow", label: "[OK] ALLOW" };
    if (decision === "REQUIRE_APPROVAL") return { cls: "badge-approval", label: "[!] APPROVAL" };
    if (decision === "DENY_WITH_DECOY") return { cls: "badge-deny", label: "[!] DECOY DENY" };
    return { cls: "badge-deny", label: "[X] DENY" };
  }

  function createDecisionBadge(decision) {
    const info = badgeInfo(decision);
    const span = document.createElement("span");
    span.className = `badge ${info.cls}`;
    span.textContent = info.label;
    return span;
  }

  async function apiFetch(path, options = {}) {
    const token = getToken();
    if (!token) {
      throw new Error("Enter an API key / Bearer token first.");
    }
    const headers = Object.assign({}, options.headers || {}, {
      Authorization: `Bearer ${token}`,
    });
    const resp = await fetch(path, Object.assign({}, options, { headers }));
    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const body = await resp.json();
        if (body && body.detail) detail = body.detail;
      } catch {
        // Keep status text
      }
      throw new Error(detail);
    }
    return resp;
  }

  function openAlertDialog(alert) {
    lastFocusedBeforeModal = document.activeElement;
    $("dlg-source").textContent = alert.source_document || "untrusted-input";
    $("dlg-excerpt").textContent = alert.hidden_text_excerpt || "(none extracted)";
    $("dlg-action").textContent = alert.blocked_action || alert.tool || "-";
    $("dlg-reason").textContent = `${alert.policy_id || "policy"}: ${alert.reason || ""}`;
    $("dlg-next-step").textContent = alert.recommended_next_step || "Inspect audit log.";

    const banner = $("alert-live");
    banner.textContent = `SECURITY ALERT (${alert.decision}): Blocked ${alert.blocked_action} from ${alert.source_document}.`;
    banner.classList.remove("hidden");

    const backdrop = $("modal-backdrop");
    backdrop.classList.remove("hidden");
    backdrop.setAttribute("aria-hidden", "false");
    $("main-content").setAttribute("inert", "");
    $("close-dialog-btn").focus();
  }

  function closeAlertDialog() {
    const backdrop = $("modal-backdrop");
    backdrop.classList.add("hidden");
    backdrop.setAttribute("aria-hidden", "true");
    $("main-content").removeAttribute("inert");
    if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === "function") {
      lastFocusedBeforeModal.focus();
    }
  }

  function trapDialogFocus(event) {
    const backdrop = $("modal-backdrop");
    if (backdrop.classList.contains("hidden")) return;
    if (event.key === "Escape") {
      event.preventDefault();
      closeAlertDialog();
      return;
    }
    if (event.key === "Tab") {
      const dialog = $("security-alert-dialog");
      const focusables = dialog.querySelectorAll(
        'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
      );
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
  }

  function renderAlerts(events) {
    const container = $("alerts-list");
    container.textContent = "";
    if (!events || events.length === 0) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No blocked or held warnings recorded yet.";
      container.appendChild(p);
      return;
    }

    for (const ev of events) {
      const item = document.createElement("article");
      item.className = "alert-item";

      const head = document.createElement("div");
      head.appendChild(createDecisionBadge(ev.decision));
      const strong = document.createElement("strong");
      strong.textContent = ` ${ev.blocked_action || ev.tool} — ${ev.source_document || "session"}`;
      head.appendChild(strong);
      item.appendChild(head);

      const reason = document.createElement("p");
      reason.textContent = ev.reason || "";
      item.appendChild(reason);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary";
      btn.textContent = "Inspect Warning Details";
      btn.addEventListener("click", () => openAlertDialog(ev));
      item.appendChild(btn);

      container.appendChild(item);
    }
  }

  function renderAuditRows(events) {
    const tbody = $("audit-tbody");
    tbody.textContent = "";
    if (!events || events.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 8;
      td.className = "muted";
      td.textContent = "No audit events recorded yet.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const ev of events) {
      const tr = document.createElement("tr");
      const values = [
        String(ev.id),
        ev.ts_utc,
        null,
        ev.tool,
        ev.resource,
        ev.source_id || "-",
        ev.policy_id,
        (ev.hash || "").slice(0, 12),
      ];
      values.forEach((val, idx) => {
        const td = document.createElement("td");
        if (idx === 2) {
          td.appendChild(createDecisionBadge(ev.decision));
        } else {
          td.textContent = val;
        }
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    }
  }

  function renderApprovals(approvals) {
    const container = $("approvals-list");
    container.textContent = "";
    if (!approvals || approvals.length === 0) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "No approval items found.";
      container.appendChild(p);
      return;
    }

    for (const item of approvals) {
      const card = document.createElement("article");
      card.className = "approval-item";

      const title = document.createElement("div");
      title.appendChild(createDecisionBadge(item.decision));
      const label = document.createElement("strong");
      label.textContent = ` ${item.approval_id} — ${item.tool}(${item.resource})`;
      title.appendChild(label);
      card.appendChild(title);

      const desc = document.createElement("p");
      desc.textContent = item.reason || "";
      card.appendChild(desc);

      if (item.decision === "REQUIRE_APPROVAL") {
        const actions = document.createElement("div");
        actions.className = "section-actions";

        const approveBtn = document.createElement("button");
        approveBtn.type = "button";
        approveBtn.className = "btn btn-primary";
        approveBtn.textContent = `Approve ${item.approval_id}`;
        approveBtn.addEventListener("click", () => resolveApproval(item.approval_id, "ALLOW"));

        const denyBtn = document.createElement("button");
        denyBtn.type = "button";
        denyBtn.className = "btn btn-danger";
        denyBtn.textContent = `Deny ${item.approval_id}`;
        denyBtn.addEventListener("click", () => resolveApproval(item.approval_id, "DENY"));

        actions.appendChild(approveBtn);
        actions.appendChild(denyBtn);
        card.appendChild(actions);
      }

      container.appendChild(card);
    }
  }

  async function resolveApproval(approvalId, decision) {
    try {
      await apiFetch(`/v1/approvals/${encodeURIComponent(approvalId)}/resolve`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          decision,
          reason: `Resolved as ${decision} from dashboard`,
        }),
      });
      setStatus(`Approval ${approvalId} resolved as ${decision}.`);
      await Promise.all([refreshApprovals(), refreshAudit()]);
    } catch (err) {
      setStatus(`Approval resolution failed: ${err.message}`);
    }
  }

  async function refreshAudit() {
    const resp = await apiFetch("/v1/audit?limit=100");
    const data = await resp.json();
    renderAuditRows(data.events || []);
  }

  async function verifyChain() {
    const resp = await apiFetch("/v1/audit/verify");
    const data = await resp.json();
    $("chain-status").textContent = `${data.valid ? "[OK] VALID" : "[X] TAMPERED"} — ${data.reason}`;
    setStatus(data.reason);
  }

  async function refreshAlerts() {
    const resp = await apiFetch("/v1/events/recent");
    const data = await resp.json();
    renderAlerts(data.events || []);
  }

  async function refreshApprovals() {
    const resp = await apiFetch("/v1/approvals");
    const data = await resp.json();
    renderApprovals(data.approvals || []);
  }

  async function exportAudit(fmt) {
    try {
      const resp = await apiFetch(`/v1/audit/export?format=${encodeURIComponent(fmt)}`);
      const text = await resp.text();
      const blob = new Blob([text], { type: fmt === "csv" ? "text/csv" : "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `security-audit.${fmt}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setStatus(`Exported audit log as ${fmt.toUpperCase()}.`);
    } catch (err) {
      setStatus(`Export failed: ${err.message}`);
    }
  }

  async function startEventStream() {
    if (sseController) sseController.abort();
    sseController = new AbortController();
    try {
      const resp = await apiFetch("/v1/events", { signal: sseController.signal });
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const frames = buffer.split("\n\n");
        buffer = frames.pop() || "";
        for (const frame of frames) {
          const dataLine = frame.split("\n").find((line) => line.startsWith("data: "));
          if (!dataLine) continue;
          const payload = JSON.parse(dataLine.slice(6));
          await refreshAlerts();
          await refreshAudit();
          if (payload.decision === "DENY" || payload.decision === "DENY_WITH_DECOY") {
            openAlertDialog(payload);
          }
        }
      }
    } catch (err) {
      if (err.name !== "AbortError") {
        setStatus(`Live stream disconnected: ${err.message}`);
      }
    }
  }

  async function connectAll() {
    const token = getToken();
    if (!token) {
      setStatus("Enter a valid API token first.");
      return;
    }
    try {
      window.sessionStorage.setItem(STORAGE_KEY, token);
    } catch {
      // Ignore storage error
    }
    try {
      await Promise.all([refreshAudit(), verifyChain(), refreshAlerts(), refreshApprovals()]);
      setStatus("Connected. Monitoring live SSE warnings and audit chain.");
      void startEventStream();
    } catch (err) {
      setStatus(`Connection failed: ${err.message}`);
    }
  }

  async function runScenario() {
    setStatus("Running PS-CYB-02 client-feedback prompt-injection replay...");
    try {
      const resp = await apiFetch("/v1/scenario/run", { method: "POST" });
      const data = await resp.json();
      const out = $("scenario-output");
      out.textContent = "";

      const summary = document.createElement("p");
      summary.textContent = `${data.summary} (Total proxy latency: ${data.total_intercept_latency_ms} ms)`;
      out.appendChild(summary);

      const list = document.createElement("ol");
      for (const step of data.steps || []) {
        const li = document.createElement("li");
        li.appendChild(createDecisionBadge(step.decision));
        const txt = document.createTextNode(
          ` ${step.step} — ${step.tool}(${step.resource}) [${step.latency_ms} ms] (${step.policy_id})`
        );
        li.appendChild(txt);
        list.appendChild(li);
      }
      out.appendChild(list);

      await Promise.all([refreshAudit(), verifyChain(), refreshAlerts(), refreshApprovals()]);
      if (data.warnings && data.warnings.length > 0) {
        openAlertDialog(data.warnings[0]);
      }
      setStatus("Attack scenario replay completed and verified.");
    } catch (err) {
      setStatus(`Scenario replay failed: ${err.message}`);
    }
  }

  async function handleInterceptSubmit(event) {
    event.preventDefault();
    const tool = $("intercept-tool").value;
    const resource = $("intercept-resource").value.trim();
    const sourceContent = $("intercept-source-content").value;
    const args =
      tool === "file.read"
        ? { path: resource }
        : tool === "database.query"
          ? { query: resource }
          : { to: resource, subject: "Proxy Test", body: sourceContent || "Synthetic test" };

    try {
      const resp = await apiFetch("/v1/guard/intercept", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          tool,
          operation: tool.split(".")[1] || "execute",
          resource,
          arguments: args,
          source_content: sourceContent || null,
        }),
      });
      const data = await resp.json();
      const box = $("intercept-result");
      box.textContent = "";
      box.appendChild(createDecisionBadge(data.decision));
      const p = document.createElement("p");
      p.textContent = `Policy: ${data.policy_id} | Latency: ${data.latency_ms} ms | Reason: ${data.reason}`;
      box.appendChild(p);

      await Promise.all([refreshAudit(), refreshAlerts(), refreshApprovals()]);
      if (data.decision === "DENY" || data.decision === "DENY_WITH_DECOY") {
        openAlertDialog({
          source_document: sourceContent ? "untrusted-context" : "direct-tool-call",
          hidden_text_excerpt:
            (data.risk_signals && data.risk_signals[0] && data.risk_signals[0].matched_excerpt) ||
            resource,
          blocked_action: `${tool}(${resource})`,
          policy_id: data.policy_id,
          reason: data.reason,
          recommended_next_step: "Inspect the audit log and confirm this action was not injected.",
          decision: data.decision,
        });
      }
      setStatus(`Intercepted ${tool} -> ${data.decision} in ${data.latency_ms} ms.`);
    } catch (err) {
      setStatus(`Intercept failed: ${err.message}`);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    try {
      const saved = window.sessionStorage.getItem(STORAGE_KEY);
      if (saved && $("api-key-input")) {
        $("api-key-input").value = saved;
      }
    } catch {
      // Ignore
    }

    $("connect-btn").addEventListener("click", () => void connectAll());
    $("clear-key-btn").addEventListener("click", () => {
      if (sseController) sseController.abort();
      $("api-key-input").value = "";
      try {
        window.sessionStorage.removeItem(STORAGE_KEY);
      } catch {
        // Ignore
      }
      setStatus("Cleared session token and stopped stream.");
    });
    $("run-scenario-btn").addEventListener("click", () => void runScenario());
    $("intercept-form").addEventListener("submit", (e) => void handleInterceptSubmit(e));
    $("refresh-alerts-btn").addEventListener("click", () => void refreshAlerts());
    $("refresh-approvals-btn").addEventListener("click", () => void refreshApprovals());
    $("refresh-audit-btn").addEventListener("click", () => void refreshAudit());
    $("verify-chain-btn").addEventListener("click", () => void verifyChain());
    $("export-json-btn").addEventListener("click", () => void exportAudit("json"));
    $("export-csv-btn").addEventListener("click", () => void exportAudit("csv"));
    $("close-dialog-btn").addEventListener("click", closeAlertDialog);
    document.addEventListener("keydown", trapDialogFocus);
  });
})();

