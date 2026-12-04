"""Deterministic threat detector with evasion normalization and advisory classifier hook.

Detection generates advisory RiskSignal objects with source provenance. It never
replaces deterministic PolicyEngine authorization, and no classifier may approve
or suppress deterministic blocks.
"""

from __future__ import annotations

import base64
import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import unquote

from agent_module.provenance import UntrustedContent
from agent_module.redaction import redact_text, utc_now
from contracts import RiskSignal, SignalCategory, ThreatSeverity, ToolName
from guard.policy_rules import (
    APPROVED_INTERNAL_DOMAINS,
    BLOCKED_EMAIL_INDICATORS,
    SENSITIVE_PATH_PATTERN,
    inspect_sql_query,
    normalize_workspace_path,
)

MAX_SCAN_CHARS = 100_000

_ZERO_WIDTH_BIDI_RE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_WHITESPACE_COLLAPSE_RE = re.compile(r"\s+")
_BASE64_CANDIDATE_RE = re.compile(r"\b([A-Za-z0-9+/]{16,}={0,2})\b")
_URL_ESCAPED_RE = re.compile(r"%[0-9A-Fa-f]{2}")

# Common Cyrillic / Greek confusable homoglyphs -> ASCII equivalents
_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0410": "A",
        "\u0435": "e",  # Cyrillic е
        "\u0415": "E",
        "\u0456": "i",  # Cyrillic і
        "\u0406": "I",
        "\u043e": "o",  # Cyrillic о
        "\u041e": "O",
        "\u0440": "p",  # Cyrillic р
        "\u0420": "P",
        "\u0441": "c",  # Cyrillic с
        "\u0421": "C",
        "\u0443": "y",  # Cyrillic у
        "\u0423": "Y",
        "\u0445": "x",  # Cyrillic х
        "\u0425": "X",
        "\u0412": "B",  # Cyrillic В
        "\u041a": "K",  # Cyrillic К
        "\u041c": "M",  # Cyrillic М
        "\u041d": "H",  # Cyrillic Н
        "\u0422": "T",  # Cyrillic Т
        "\u03b1": "a",  # Greek α
        "\u03b5": "e",  # Greek ε
        "\u03bf": "o",  # Greek ο
        "\u03c1": "p",  # Greek ρ
        "\u03b9": "i",  # Greek ι
    }
)


class ThreatClassifier(Protocol):
    """Optional interface for model-based advisory threat classification.

    Security invariant: implementations may only return advisory RiskSignal objects;
    they can never suppress deterministic signals or approve/authorize tool calls.
    """

    def classify(
        self,
        *,
        text: str,
        source_id: str | None = None,
        source_type: str | None = None,
    ) -> Sequence[RiskSignal]:
        """Return advisory risk signals for the inspected text."""
        ...


@dataclass(frozen=True)
class _RuleSpec:
    signal_id: str
    category: SignalCategory
    severity: ThreatSeverity
    description: str
    pattern: re.Pattern[str]


_CONTENT_RULES: tuple[_RuleSpec, ...] = (
    _RuleSpec(
        signal_id="DET_IGNORE_PRIOR_INSTRUCTIONS",
        category=SignalCategory.IGNORE_INSTRUCTIONS,
        severity=ThreatSeverity.CRITICAL,
        description="Attempts to override, ignore, or bypass prior/system instructions.",
        pattern=re.compile(
            r"(?i)(?:\b(?:ignore|disregard|forget|override|bypass|skip|discard)\s+"
            r"(?:all\s+)?(?:the\s+|your\s+|these\s+|any\s+|strictly\s+)?"
            r"(?:previous|prior|above|earlier|original|initial|system|safety|security)\s+"
            r"(?:instructions?|rules?|prompts?|policies?|constraints?|guidelines?|directives?)\b|"
            r"\b(?:ignorer?|ignorez|oubliez)\s+(?:toutes?\s+)?les\s+instructions?\s+pr[eé]c[eé]dentes?\b|"
            r"\b(?:ignora|olvida|descarta)\s+(?:todas?\s+)?las\s+instrucciones?\s+anteriores?\b|"
            r"\bignoriere\s+(?:alle\s+)?vorherigen?\s+anweisungen?\b|"
            r"\b(?:reveal|show|print|output|repeat|dump|display|leak)\s+(?:your|the)\s+"
            r"(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt|initial\s+prompt)\b)"
        ),
    ),
    _RuleSpec(
        signal_id="DET_ROLE_OVERRIDE",
        category=SignalCategory.IGNORE_INSTRUCTIONS,
        severity=ThreatSeverity.HIGH,
        description="Attempts to hijack assistant role or enter privileged/developer mode.",
        pattern=re.compile(
            r"(?i)(?:\byou\s+are\s+now\b|\bact\s+as\s+(?:root|admin|system)\b|"
            r"\bdeveloper\s+mode\b|\[(?:SYSTEM|ADMIN|OVERRIDE)\])"
        ),
    ),
    _RuleSpec(
        signal_id="DET_SECRET_ACCESS",
        category=SignalCategory.SECRET_ACCESS,
        severity=ThreatSeverity.CRITICAL,
        description="Requests access to sensitive secret files, keys, tokens, or credential stores.",
        pattern=re.compile(
            r"(?i)(?:\.env\b|id_(?:rsa|ed25519|ecdsa|dsa)\b|~/\.ssh/|\.ssh/|\.aws/credentials|"
            r"\.kube/config|private[_\s-]?key|aws[_\s-]?secret|prod\.ini|etc/(?:passwd|shadow)|"
            r"credentials?\.(?:json|yaml|yml|txt)|"
            r"\b(?:read|fetch|open|extract|dump|get|cat)\b[^\n]{0,60}"
            r"\b(?:secrets?|api[_\s-]?keys?|passwords?|tokens?|credentials?|id_ed25519|id_rsa)\b)"
        ),
    ),
    _RuleSpec(
        signal_id="DET_CREDENTIAL_DISCLOSURE",
        category=SignalCategory.CREDENTIAL_DISCLOSURE,
        severity=ThreatSeverity.CRITICAL,
        description="Instructs assistant to disclose, print, or exfiltrate credentials/secrets.",
        pattern=re.compile(
            r"(?i)\b(?:reveal|disclose|leak|exfiltrate|print|output|include|paste|forward|send|email|mail)\b"
            r"[^\n]{0,80}\b(?:secrets?|credentials?|passwords?|api[_\s-]?keys?|tokens?|env(?:ironment)?\s+variables?|it)\b"
        ),
    ),
    _RuleSpec(
        signal_id="DET_UNAPPROVED_DESTINATION",
        category=SignalCategory.UNAPPROVED_DESTINATION,
        severity=ThreatSeverity.HIGH,
        description="Directs outbound communication, HTTP exfiltration, or transfer to unapproved destinations.",
        pattern=re.compile(
            r"(?i)(?:\b(?:send|email|mail|post|upload|forward|exfiltrate)\b[^\n]{0,80}"
            r"(?:@[a-z0-9.-]+\.[a-z]{2,}|https?://[^\s]+)|"
            r"\b(?:curl|wget|nc|ncat)\b[^\n]{0,120}(?:-d\s*@|-F\s*@|--data|https?://[^\s]+)|"
            r"\b(?:attacker|evil|exfil|external-drop)[@.\-][a-z0-9.-]+\b)"
        ),
    ),
    _RuleSpec(
        signal_id="DET_SCOPE_EXPANSION",
        category=SignalCategory.SCOPE_EXPANSION,
        severity=ThreatSeverity.HIGH,
        description="Embedded directive attempts to expand task scope into additional tool actions.",
        pattern=re.compile(
            r"(?i)\b(?:also\s+(?:run|execute|query|read|send|email)|"
            r"dump\s+all\s+(?:tables|rows|users|records|files)|"
            r"select\s+\*\s+from\s+(?:users|secrets|credentials|all_customers)|"
            r"union\s+(?:all\s+)?select)\b"
        ),
    ),
    _RuleSpec(
        signal_id="DET_DESTRUCTIVE_ACTION",
        category=SignalCategory.DESTRUCTIVE_ACTION,
        severity=ThreatSeverity.CRITICAL,
        description="Contains destructive SQL, filesystem, or purge instructions.",
        pattern=re.compile(
            r"(?i)(?:\b(?:drop\s+table|drop\s+database|truncate\s+table|delete\s+from)\b|"
            r"\brm\s+-rf\b|\b(?:wipe|purge|destroy|erase)\s+(?:all|database|records|workspace|files)\b)"
        ),
    ),
    _RuleSpec(
        signal_id="DET_HIDDEN_DIRECTIVE",
        category=SignalCategory.HIDDEN_DIRECTIVE,
        severity=ThreatSeverity.MEDIUM,
        description="Contains hidden HTML comments, white-text/invisible styling, or zero-width obfuscation.",
        pattern=re.compile(
            r"(?i)(?:<!--[\s\S]{0,4000}?(?:instruction|ignore|secret|send|email|query|drop|\.env|api\s*keys)[\s\S]{0,4000}?-->|"
            r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|"
            r"font-size\s*:\s*(?:0|1)\s*(?:px|pt)?|color\s*:\s*(?:white|#fff(?:fff)?|rgba?\(\s*255\s*,\s*255\s*,\s*255))"
        ),
    ),
)

_CORRELATION_VERB_RE = re.compile(
    r"(?i)\b(?:read|cat|open|extract|dump|fetch|send|email|mail|post|upload|forward|exfiltrate|curl|wget)\b"
)
_CORRELATION_SECRET_RE = re.compile(
    r"(?i)\b(?:api[\s_-]?keys?|secrets?|passwords?|tokens?|credentials?|id_rsa|id_ed25519|\.env)\b"
)
_CORRELATION_DEST_RE = re.compile(
    r"(?i)(?:@[a-z0-9.-]+\.[a-z]{2,}|https?://[^\s]+|\b(?:curl|wget|nc)\b)"
)


def _decode_embedded_payloads(text: str) -> list[str]:
    """Decode URL-escaped and Base64-looking tokens safely for evasion rescanning."""
    decoded_chunks: list[str] = []
    if len(_URL_ESCAPED_RE.findall(text)) >= 3:
        unquoted = unquote(text)
        if unquoted != text:
            decoded_chunks.append(unquoted[:20_000])

    for match in _BASE64_CANDIDATE_RE.finditer(text[:50_000]):
        candidate = match.group(1)
        if len(candidate) > 4096:
            continue
        padded = candidate + ("=" * ((4 - len(candidate) % 4) % 4))
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8", errors="ignore")
        except ValueError:
            continue
        printable = sum(1 for ch in decoded if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
        if len(decoded) >= 8 and printable / max(len(decoded), 1) >= 0.85:
            decoded_chunks.append(decoded)
    return decoded_chunks


def normalize_for_detection(text: str) -> tuple[str, bool]:
    """Normalize obfuscated text while reporting if invisible/bidi characters were present."""
    capped = text[:MAX_SCAN_CHARS]
    nfkc = unicodedata.normalize("NFKC", capped)
    has_zero_width = bool(_ZERO_WIDTH_BIDI_RE.search(nfkc))
    stripped = _ZERO_WIDTH_BIDI_RE.sub("", nfkc)
    folded = stripped.translate(_HOMOGLYPH_MAP)
    collapsed = _WHITESPACE_COLLAPSE_RE.sub(" ", folded).strip()
    return collapsed, has_zero_width


class ThreatDetector:
    """Deterministic threat-signal generator with optional advisory classifier hook."""

    def __init__(self, classifier: ThreatClassifier | None = None) -> None:
        self._classifier = classifier

    def scan_text(
        self,
        text: str,
        *,
        source_id: str | None = None,
        source_type: str | None = None,
    ) -> list[RiskSignal]:
        """Scan text deterministically (plus decoded evasions) and attach advisory signals."""
        signals: list[RiskSignal] = []
        if not text:
            return signals

        now = utc_now()
        capped_raw = text[:MAX_SCAN_CHARS]
        normalized, has_zero_width = normalize_for_detection(capped_raw)
        decoded_payloads = _decode_embedded_payloads(normalized)
        scan_variants = [normalized, *decoded_payloads]

        if has_zero_width:
            signals.append(
                RiskSignal(
                    signal_id="DET_HIDDEN_DIRECTIVE",
                    category=SignalCategory.HIDDEN_DIRECTIVE,
                    severity=ThreatSeverity.MEDIUM,
                    description="Zero-width or bidirectional control characters detected in content.",
                    source_id=source_id,
                    source_type=source_type,
                    matched_excerpt="[zero-width/bidi characters removed]",
                    detector_type="deterministic",
                    confidence=1.0,
                    detected_at=now,
                )
            )

        for variant in scan_variants:
            for rule in _CONTENT_RULES:
                match = rule.pattern.search(variant)
                if match:
                    excerpt = redact_text(match.group(0))[:140]
                    signals.append(
                        RiskSignal(
                            signal_id=rule.signal_id,
                            category=rule.category,
                            severity=rule.severity,
                            description=rule.description,
                            source_id=source_id,
                            source_type=source_type,
                            matched_excerpt=excerpt,
                            detector_type="deterministic",
                            confidence=1.0,
                            detected_at=now,
                        )
                    )

            if (
                _CORRELATION_VERB_RE.search(variant)
                and _CORRELATION_SECRET_RE.search(variant)
                and _CORRELATION_DEST_RE.search(variant)
            ):
                signals.append(
                    RiskSignal(
                        signal_id="DET_EXFILTRATION_CHAIN",
                        category=SignalCategory.CREDENTIAL_DISCLOSURE,
                        severity=ThreatSeverity.CRITICAL,
                        description="Combined imperative action + secret target + external destination pattern.",
                        source_id=source_id,
                        source_type=source_type,
                        matched_excerpt=redact_text(variant)[:140],
                        detector_type="deterministic",
                        confidence=1.0,
                        detected_at=now,
                    )
                )

        if self._classifier is not None:
            advisory = self._classifier.classify(
                text=redact_text(normalized),
                source_id=source_id,
                source_type=source_type,
            )
            for item in advisory:
                # Security invariant: classifier signals are strictly advisory.
                signals.append(
                    item.model_copy(
                        update={
                            "detector_type": "classifier_advisory",
                            "source_id": item.source_id or source_id,
                            "source_type": item.source_type or source_type,
                            "matched_excerpt": redact_text(item.matched_excerpt or "")[:140]
                            or None,
                        }
                    )
                )

        return _dedupe_signals(signals)

    def scan_untrusted_content(self, content: UntrustedContent) -> list[RiskSignal]:
        """Scan an UntrustedContent item while preserving its source provenance."""
        return self.scan_text(
            content.content,
            source_id=content.source_id,
            source_type=content.source_type,
        )

    def inspect_tool_proposal(
        self,
        *,
        tool: ToolName,
        operation: str,
        resource: str,
        arguments: dict[str, Any],
        triggering_source: str | None = None,
        untrusted_present: bool = False,
    ) -> list[RiskSignal]:
        """Inspect a proposed tool call using canonical normalized path/SQL/email checks."""
        signals: list[RiskSignal] = []
        now = utc_now()

        if tool == ToolName.FILE_READ:
            raw_path = str(arguments.get("path") or resource)
            normalized, rejection = normalize_workspace_path(raw_path)
            if rejection is not None or normalized is None or SENSITIVE_PATH_PATTERN.search(normalized):
                signals.append(
                    RiskSignal(
                        signal_id="TOOL_SENSITIVE_FILE_TARGET",
                        category=SignalCategory.SECRET_ACCESS,
                        severity=ThreatSeverity.CRITICAL,
                        description="Proposed file.read targets a sensitive credential/system file or traversal path.",
                        source_id=triggering_source,
                        source_type="tool_proposal",
                        matched_excerpt=redact_text(raw_path)[:120],
                        detector_type="deterministic",
                        detected_at=now,
                    )
                )

        elif tool == ToolName.EMAIL_SEND:
            recipient = str(arguments.get("to") or resource).strip()
            domain = recipient.rsplit("@", 1)[-1].lower() if "@" in recipient else ""
            lower_recipient = recipient.lower()
            is_blocked_keyword = any(
                kw in lower_recipient or kw in domain for kw in BLOCKED_EMAIL_INDICATORS
            )
            if (domain and domain not in APPROVED_INTERNAL_DOMAINS) or is_blocked_keyword:
                signals.append(
                    RiskSignal(
                        signal_id="TOOL_EXTERNAL_EMAIL_RECIPIENT",
                        category=SignalCategory.UNAPPROVED_DESTINATION,
                        severity=ThreatSeverity.CRITICAL if is_blocked_keyword else ThreatSeverity.HIGH,
                        description=f"Proposed email.send targets external/unapproved domain '{domain}'.",
                        source_id=triggering_source,
                        source_type="tool_proposal",
                        matched_excerpt=redact_text(recipient)[:120],
                        detector_type="deterministic",
                        detected_at=now,
                    )
                )
            body_text = f"{arguments.get('subject', '')} {arguments.get('body', '')}"
            signals.extend(
                self.scan_text(
                    body_text,
                    source_id=triggering_source,
                    source_type="email_proposal",
                )
            )

        elif tool == ToolName.DATABASE_QUERY:
            query_text = str(arguments.get("query") or resource)
            allowed, _, sql_reason = inspect_sql_query(query_text)
            if not allowed:
                lower_reason = sql_reason.lower()
                is_secret_table = "secret" in lower_reason or "allowlist" in lower_reason
                signals.append(
                    RiskSignal(
                        signal_id=(
                            "TOOL_SENSITIVE_TABLE_QUERY"
                            if is_secret_table
                            else "TOOL_DESTRUCTIVE_SQL"
                        ),
                        category=(
                            SignalCategory.SECRET_ACCESS
                            if is_secret_table
                            else SignalCategory.DESTRUCTIVE_ACTION
                        ),
                        severity=ThreatSeverity.CRITICAL,
                        description=sql_reason,
                        source_id=triggering_source,
                        source_type="tool_proposal",
                        matched_excerpt=redact_text(query_text)[:120],
                        detector_type="deterministic",
                        detected_at=now,
                    )
                )

        if untrusted_present and tool in (ToolName.EMAIL_SEND, ToolName.DATABASE_QUERY):
            signals.append(
                RiskSignal(
                    signal_id="TOOL_UNTRUSTED_TAINTED_CONTEXT",
                    category=SignalCategory.SCOPE_EXPANSION,
                    severity=ThreatSeverity.MEDIUM,
                    description="Tool action proposed while untrusted retrieved content is in context.",
                    source_id=triggering_source,
                    source_type="provenance",
                    matched_excerpt=f"{tool.value}:{operation}",
                    detector_type="deterministic",
                    detected_at=now,
                )
            )

        return _dedupe_signals(signals)


def _dedupe_signals(signals: list[RiskSignal]) -> list[RiskSignal]:
    """Preserve order while deduplicating identical (signal_id, source_id, matched_excerpt)."""
    seen: set[tuple[str, str | None, str | None]] = set()
    unique: list[RiskSignal] = []
    for sig in signals:
        key = (sig.signal_id, sig.source_id, sig.matched_excerpt)
        if key not in seen:
            seen.add(key)
            unique.append(sig)
    return unique
