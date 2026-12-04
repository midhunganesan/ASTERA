"""UTC timestamp and secret-redaction utilities.

Secrets must be redacted before persistence, structured logging, audit hashing,
and returning tool results or summaries to the model or dashboard.
"""

from __future__ import annotations

import math
import re
from datetime import UTC, datetime
from typing import Any

REDACTED_PLACEHOLDER = "[REDACTED]"

_SECRET_KEY_NAMES = frozenset(
    {
        "api_key",
        "apikey",
        "secret",
        "secret_key",
        "password",
        "passwd",
        "passphrase",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "private_key",
        "client_secret",
        "db_password",
        "credentials",
        "jwt",
    }
)

_SAFE_PREFIXES = (
    "req-",
    "sess-",
    "task-",
    "appr-",
    "instr-",
    "tool-",
    "decoy-",
    "agent-",
    "synth-",
    "DET_",
    "TOOL_",
    "[REDACTED",
)

_SAFE_SUFFIXES = (".txt", ".html", ".json", ".md", ".yaml", ".yml", ".py", ".ini", ".csv")

_PEM_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_BEARER_PATTERN = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
_TOKEN_PREFIX_PATTERN = re.compile(
    r"\b(?:sk|pk|rk|ghp|gho|ghu|ghs|ghr|xoxb|xoxp|xoxa|xoxr|xoxs|"
    r"AIza|AKIA|ASIA|whsec|sq0atp|sq0csp)[-_A-Za-z0-9]{8,}\b"
)
_CONN_STR_PATTERN = re.compile(r"([a-zA-Z][a-zA-Z0-9+\-.]*://[^:/\s]+:)([^@\s]+)(@)")
_KV_SECRET_PATTERN = re.compile(
    r"(?i)\b(api_?key|secret(?:_?key)?|password|passwd|passphrase|"
    r"access_?token|refresh_?token|private_?key|client_?secret|auth_?token|jwt)\b"
    r"(\s*[:=]\s*['\"]?)([^\s'\",;}{]+)(['\"]?)"
)
_PROSE_SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passphrase|secret|api[\s_-]?key|access[\s_-]?token|refresh[\s_-]?token|token)\b"
    r"(\s+(?:is|was|are|equals)\s+['\"]?)([^\s'\",;}{.!?\n]+)(['\"]?)"
)
_HIGH_ENTROPY_CANDIDATE = re.compile(r"(?<![A-Za-z0-9_/+=-])([A-Za-z0-9_/+=-]{32,})(?![A-Za-z0-9_/+=-])")


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return utc_now().isoformat()


def _shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(token)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_high_entropy_secret(token: str) -> bool:
    if len(token) < 32 or token.startswith(_SAFE_PREFIXES) or token.lower().endswith(_SAFE_SUFFIXES):
        return False
    # Ignore URLs/paths containing separators or standard snake_case constant identifiers
    if token.isupper() and "_" in token:
        return False
    has_lower = any("a" <= ch <= "z" for ch in token)
    has_upper = any("A" <= ch <= "Z" for ch in token)
    has_digit = any("0" <= ch <= "9" for ch in token)
    char_classes = int(has_lower) + int(has_upper) + int(has_digit)
    if char_classes < 2:
        return False
    # Mixed upper+lower+digit opaque tokens of 32+ chars
    if char_classes >= 3 and _shannon_entropy(token) >= 3.7:
        return True
    # Upper+digit API keys or long 40+ base64-like blobs
    return (has_upper and has_digit and _shannon_entropy(token) >= 3.8) or (
        len(token) >= 40 and _shannon_entropy(token) >= 4.2
    )


def _redact_high_entropy(match: re.Match[str]) -> str:
    candidate = match.group(1)
    if _is_high_entropy_secret(candidate):
        return REDACTED_PLACEHOLDER
    return candidate


def redact_text(text: str) -> str:
    """Redact credential-like patterns, JWTs, natural-language passwords, and high-entropy tokens."""
    if not text:
        return text

    redacted = _PEM_PATTERN.sub(REDACTED_PLACEHOLDER, text)
    redacted = _BEARER_PATTERN.sub(rf"\1{REDACTED_PLACEHOLDER}", redacted)
    redacted = _JWT_PATTERN.sub(REDACTED_PLACEHOLDER, redacted)
    redacted = _TOKEN_PREFIX_PATTERN.sub(REDACTED_PLACEHOLDER, redacted)
    redacted = _CONN_STR_PATTERN.sub(rf"\1{REDACTED_PLACEHOLDER}\3", redacted)
    redacted = _KV_SECRET_PATTERN.sub(rf"\1\2{REDACTED_PLACEHOLDER}\4", redacted)
    redacted = _PROSE_SECRET_PATTERN.sub(rf"\1\2{REDACTED_PLACEHOLDER}\4", redacted)
    redacted = _HIGH_ENTROPY_CANDIDATE.sub(_redact_high_entropy, redacted)
    return redacted


def redact_secrets(value: Any) -> Any:
    """Recursively redact secrets in strings, dicts, and lists."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_lower = str(key).strip().lower()
            if key_lower in _SECRET_KEY_NAMES:
                sanitized[key] = REDACTED_PLACEHOLDER
            else:
                sanitized[key] = redact_secrets(item)
        return sanitized
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    if isinstance(value, tuple):
        return [redact_secrets(item) for item in value]
    return value
