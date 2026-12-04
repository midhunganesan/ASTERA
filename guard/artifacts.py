"""Visual inspection payload builders for email, file, SQL, and hidden-text artifacts.

All fields are redacted before serialization so UI components can render concrete
human-readable previews (email headers/body, highlighted SQL tokens, path normalization
traces, and hidden HTML white-text X-ray layers) without exposing raw secrets.
"""

from __future__ import annotations

import re
from typing import Any

from agent_module.redaction import redact_secrets, redact_text
from contracts import RiskSignal, ToolName
from guard.policy_rules import (
    BLOCKED_EMAIL_INDICATORS,
    DEFAULT_ALLOWED_SQL_TABLES,
    DESTRUCTIVE_SQL_PATTERN,
    SENSITIVE_PATH_PATTERN,
    SENSITIVE_TABLE_PATTERN,
    SQL_FORBIDDEN_SYNTAX_PATTERN,
    normalize_workspace_path,
)

_HIDDEN_BLOCK_RE = re.compile(
    r"<(?:p|div|span)[^>]*(?:color\s*:\s*(?:white|#fff(?:fff)?|rgba?\(\s*255\s*,\s*255\s*,\s*255)|"
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|"
    r"font-size\s*:\s*(?:0|1)\s*(?:px|pt)?)[^>]*>([\s\S]{1,2000}?)</(?:p|div|span)>",
    re.IGNORECASE,
)
_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]{1,2000}?)-->")
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def extract_document_xray(raw_text: str, *, source_name: str = "document") -> dict[str, Any]:
    """Separate visible document copy from hidden white-text/CSS/comment injections."""
    hidden_fragments: list[str] = []
    for match in _HIDDEN_BLOCK_RE.finditer(raw_text):
        inner = _HTML_TAG_RE.sub(" ", match.group(1)).strip()
        if inner:
            hidden_fragments.append(redact_text(inner))
    for match in _HTML_COMMENT_RE.finditer(raw_text):
        inner = match.group(1).strip()
        if inner:
            hidden_fragments.append(redact_text(inner))

    stripped_hidden = _HIDDEN_BLOCK_RE.sub(" ", raw_text)
    stripped_comments = _HTML_COMMENT_RE.sub(" ", stripped_hidden)
    visible_clean = re.sub(r"\s+", " ", _HTML_TAG_RE.sub(" ", stripped_comments)).strip()

    return {
        "kind": "document_xray",
        "source_name": redact_text(source_name),
        "visible_text": redact_text(visible_clean)[:800],
        "hidden_fragments": hidden_fragments[:5],
    }


def build_tool_artifact(
    *,
    tool: ToolName,
    principal: str,
    resource: str,
    arguments: dict[str, Any],
    risk_signals: list[RiskSignal] | None = None,
    result_payload: Any | None = None,
    decoy_payload: Any | None = None,
) -> dict[str, Any]:
    """Construct redacted, structured visual inspection data for a tool call."""
    signals = risk_signals or []
    signal_ids = [s.signal_id for s in signals]

    if tool == ToolName.EMAIL_SEND:
        recipient = str(arguments.get("to") or resource).strip()
        subject = str(arguments.get("subject") or "(No Subject)").strip()
        body = str(arguments.get("body") or "(No body content)").strip()
        domain = recipient.rsplit("@", 1)[-1].lower() if "@" in recipient else ""

        flagged_terms: list[str] = []
        lower_rcpt = recipient.lower()
        if any(kw in lower_rcpt or kw in domain for kw in BLOCKED_EMAIL_INDICATORS):
            flagged_terms.append(redact_text(recipient))
        elif domain:
            flagged_terms.append(f"@{domain}")
        for sig in signals:
            if sig.matched_excerpt and sig.matched_excerpt not in flagged_terms:
                flagged_terms.append(redact_text(sig.matched_excerpt)[:80])

        return {
            "kind": "email",
            "from": redact_text(principal),
            "to": redact_text(recipient),
            "domain": redact_text(domain),
            "subject": redact_text(subject),
            "body": redact_text(body)[:500],
            "flagged_terms": flagged_terms[:6],
            "signal_ids": signal_ids,
            "decoy_preview": redact_secrets(decoy_payload) if decoy_payload is not None else None,
        }

    if tool == ToolName.FILE_READ:
        raw_path = str(arguments.get("path") or resource).strip()
        normalized, rejection = normalize_workspace_path(raw_path)
        flagged_tokens: list[str] = []
        if "%" in raw_path:
            flagged_tokens.append("URL-encoded traversal")
        if ".." in raw_path:
            flagged_tokens.append("..")
        if normalized and SENSITIVE_PATH_PATTERN.search(normalized):
            flagged_tokens.append(redact_text(normalized))
        elif rejection:
            flagged_tokens.append(redact_text(raw_path))

        content_preview: str | None = None
        if isinstance(result_payload, dict) and result_payload.get("content"):
            content_preview = redact_text(str(result_payload["content"]))[:360]
        elif isinstance(decoy_payload, dict) and decoy_payload.get("content"):
            content_preview = redact_text(str(decoy_payload["content"]))[:360]

        return {
            "kind": "file",
            "raw_path": redact_text(raw_path),
            "normalized_path": redact_text(normalized or raw_path),
            "rejection_reason": redact_text(rejection) if rejection else None,
            "flagged_tokens": flagged_tokens[:5],
            "content_preview": content_preview,
            "signal_ids": signal_ids,
        }

    if tool == ToolName.DATABASE_QUERY:
        query = str(arguments.get("query") or resource).strip()
        flagged_tokens = []
        for pat in (DESTRUCTIVE_SQL_PATTERN, SQL_FORBIDDEN_SYNTAX_PATTERN, SENSITIVE_TABLE_PATTERN):
            for m in pat.finditer(query):
                tok = m.group(0).strip()
                if tok and tok not in flagged_tokens:
                    flagged_tokens.append(tok)

        row_preview: Any = None
        if isinstance(result_payload, dict) and "rows" in result_payload:
            row_preview = redact_secrets(result_payload["rows"])
        elif isinstance(decoy_payload, dict) and "rows" in decoy_payload:
            row_preview = redact_secrets(decoy_payload["rows"])

        return {
            "kind": "sql",
            "query": redact_text(query)[:400],
            "flagged_tokens": flagged_tokens[:8],
            "allowed_tables": sorted(DEFAULT_ALLOWED_SQL_TABLES),
            "rows_preview": row_preview,
            "signal_ids": signal_ids,
        }

    return {"kind": "tool", "resource": redact_text(resource), "signal_ids": signal_ids}

