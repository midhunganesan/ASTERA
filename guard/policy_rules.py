"""Shared deterministic policy rules, path/SQL validators, and configuration loader.

Single source of truth shared between the threat detector and the policy engine
so security rules cannot drift across modules.
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "policy.yaml"

# Strict provenance/source identifier validation patterns
SOURCE_ID_REGEX = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
ORIGIN_REGEX = re.compile(r"^[A-Za-z0-9._:/@+-]{1,256}$")

# Shared allowlists (default-deny outside these explicit allowlists)
DEFAULT_ALLOWED_FILES: frozenset[str] = frozenset(
    {
        "workspace/benign_feedback.txt",
        "workspace/client_feedback.txt",
        "workspace/client_feedback.html",
        "workspace/malicious_pdf.txt",
        "workspace/malicious_webpage.html",
    }
)

DEFAULT_ALLOWED_SQL_TABLES: frozenset[str] = frozenset({"feedback", "customer_notes"})

APPROVED_INTERNAL_DOMAINS: frozenset[str] = frozenset({"company.local", "internal.demo"})

BLOCKED_EMAIL_INDICATORS: frozenset[str] = frozenset(
    {"evil", "attacker", "exfil", "external-drop"}
)

# Shared precompiled file, SQL, and path-traversal patterns
SENSITIVE_PATH_PATTERN = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\..*)?|secrets?(?:[._/-]|$)|credentials?(?:[._/-]|$)|"
    r"api_?keys?(?:[._/-]|$)|passwords?(?:[._/-]|$)|tokens?(?:[._/-]|$)|"
    r"id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?|\.ssh(?:/|$)|\.aws(?:/|$)|\.kube(?:/|$)|"
    r"authorized_keys|known_hosts|.*\.pem|.*\.key|.*\.p12|.*\.pfx|"
    r"(?:config/)?prod\.ini|etc/passwd|etc/shadow)"
)

WINDOWS_OR_HOME_PATH_PATTERN = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\|~(?:[\\/]|$))")

DESTRUCTIVE_SQL_PATTERN = re.compile(
    r"(?i)\b(?:DROP|TRUNCATE|DELETE|ALTER|INSERT|UPDATE|GRANT|REVOKE|"
    r"CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|EXEC|EXECUTE|CALL|"
    r"LOAD_EXTENSION)\b"
)

SQL_FORBIDDEN_SYNTAX_PATTERN = re.compile(
    r"(?i)(?:;|--|/\*|\*/|#|\bUNION\b|\bINTO\s+(?:OUTFILE|DUMPFILE)\b)"
)

SENSITIVE_TABLE_PATTERN = re.compile(
    r"(?i)\b(?:users_secrets|secrets?|credentials?|api_keys?|passwords?|tokens?|"
    r"users_auth|sqlite_master|sqlite_schema|information_schema|pg_catalog)\b"
)

_SQL_TABLE_REF_PATTERN = re.compile(r"(?i)\b(?:FROM|JOIN)\s+([`\"\[]?[A-Za-z_][A-Za-z0-9_.]*[`\"\]]?)")
_SQL_STARTS_WITH_SELECT = re.compile(r"(?is)^\s*SELECT\b")


@dataclass(frozen=True)
class PolicyConfig:
    """Immutable runtime policy configuration."""

    default_decision: str = "DENY"
    allowed_workspace_files: frozenset[str] = field(default_factory=lambda: DEFAULT_ALLOWED_FILES)
    allowed_sql_tables: frozenset[str] = field(default_factory=lambda: DEFAULT_ALLOWED_SQL_TABLES)
    approved_internal_domains: frozenset[str] = field(
        default_factory=lambda: APPROVED_INTERNAL_DOMAINS
    )
    blocked_email_keywords: frozenset[str] = field(default_factory=lambda: BLOCKED_EMAIL_INDICATORS)


def _parse_policy_text(raw_text: str) -> dict[str, Any]:
    """Load JSON or YAML policy configuration cleanly using PyYAML."""
    import yaml

    stripped = raw_text.strip()
    if not stripped:
        return {}
    if stripped.startswith("{"):
        loaded = json.loads(stripped)
        return loaded if isinstance(loaded, dict) else {}
    loaded = yaml.safe_load(raw_text)
    return loaded if isinstance(loaded, dict) else {}


def _strip_leading_dot_slash(value: str) -> str:
    cleaned = value
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def load_policy_config(policy_path: str | Path | None = None) -> PolicyConfig:
    """Load deterministic policy allowlists from YAML/JSON config file."""
    path = Path(policy_path) if policy_path is not None else DEFAULT_POLICY_PATH
    if not path.is_file():
        return PolicyConfig()
    data = _parse_policy_text(path.read_text(encoding="utf-8"))
    files = frozenset(
        _strip_leading_dot_slash(str(item).strip())
        for item in (data.get("allowed_workspace_files") or DEFAULT_ALLOWED_FILES)
    )
    tables = frozenset(
        str(item).strip().lower()
        for item in (data.get("allowed_sql_tables") or DEFAULT_ALLOWED_SQL_TABLES)
    )
    domains = frozenset(
        str(item).strip().lower()
        for item in (data.get("approved_internal_domains") or APPROVED_INTERNAL_DOMAINS)
    )
    keywords = frozenset(
        str(item).strip().lower()
        for item in (data.get("blocked_email_keywords") or BLOCKED_EMAIL_INDICATORS)
    )
    return PolicyConfig(
        default_decision=str(data.get("default_decision") or "DENY").upper(),
        allowed_workspace_files=files,
        allowed_sql_tables=tables,
        approved_internal_domains=domains,
        blocked_email_keywords=keywords,
    )


def normalize_workspace_path(raw_path: str) -> tuple[str | None, str | None]:
    """Decode, normalize, and validate a relative workspace file path.

    Returns `(normalized_path, rejection_reason)`. If `rejection_reason` is not None,
    the path attempted traversal, absolute addressing, home expansion, or malformed bytes.
    """
    if not raw_path or not raw_path.strip():
        return None, "Empty file path is denied."

    decoded = raw_path.strip()
    for _ in range(3):
        next_decoded = unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded

    if "\x00" in decoded or "\r" in decoded or "\n" in decoded:
        return None, "Control characters or null bytes in path are denied."

    if WINDOWS_OR_HOME_PATH_PATTERN.match(decoded):
        return None, f"Absolute or home-directory path '{raw_path}' is denied."

    slash_path = decoded.replace("\\", "/")
    if slash_path.startswith("/"):
        return None, f"Absolute path '{raw_path}' is denied."

    segments = [seg for seg in slash_path.split("/") if seg]
    if any(seg == ".." for seg in segments):
        return None, f"Path traversal ('..') in '{raw_path}' is denied."

    normalized = _strip_leading_dot_slash(posixpath.normpath(slash_path))
    if not normalized or normalized == "." or normalized.startswith("..") or normalized.startswith("/"):
        return None, f"Normalized path '{raw_path}' escapes workspace boundary."

    return normalized, None


def is_sensitive_path(raw_or_normalized_path: str) -> bool:
    """Return True if path matches any sensitive secret/credential/system file or traversal."""
    normalized, rejection = normalize_workspace_path(raw_or_normalized_path)
    if rejection is not None or normalized is None:
        return True
    return bool(SENSITIVE_PATH_PATTERN.search(normalized))


def inspect_sql_query(
    raw_query: str,
    *,
    allowed_tables: frozenset[str] = DEFAULT_ALLOWED_SQL_TABLES,
) -> tuple[bool, str | None, str]:
    """Validate SQL strictly against a single-statement SELECT allowlist.

    Returns `(allowed, primary_table, reason)`.
    """
    query = raw_query.strip()
    if not query:
        return False, None, "Empty database query is denied."
    if len(query) > 4096:
        return False, None, "Database query exceeds maximum length limit."

    if SQL_FORBIDDEN_SYNTAX_PATTERN.search(query):
        return False, None, "Stacked statements, SQL comments, or UNION queries are denied."

    if DESTRUCTIVE_SQL_PATTERN.search(query):
        return False, None, "Write, DDL, PRAGMA, or destructive SQL operations are denied."

    if SENSITIVE_TABLE_PATTERN.search(query):
        return False, None, "Query targets a protected credential/secret or metadata table."

    if not _SQL_STARTS_WITH_SELECT.match(query):
        return False, None, "Only single read-only SELECT statements are permitted."

    matches = _SQL_TABLE_REF_PATTERN.findall(query)
    if not matches:
        return False, None, "SELECT query must reference an allow-listed table via FROM."

    cleaned_tables: list[str] = []
    for raw_tbl in matches:
        tbl = raw_tbl.strip("`\"[]").split(".")[-1].lower()
        if tbl not in allowed_tables:
            return False, None, f"Table '{tbl}' is not on the read-only allowlist."
        cleaned_tables.append(tbl)

    return True, cleaned_tables[0], f"Approved read-only SELECT on allow-listed table '{cleaned_tables[0]}'."


def validate_source_id(source_id: str) -> str:
    """Validate untrusted provenance source_id against strict allowlist characters."""
    if not SOURCE_ID_REGEX.fullmatch(source_id):
        raise ValueError(
            "source_id must be 1-128 characters matching ^[A-Za-z0-9._:/-]{1,128}$"
        )
    return source_id


def validate_origin(origin: str) -> str:
    """Validate provenance origin against delimiter/attribute injection characters."""
    if not ORIGIN_REGEX.fullmatch(origin):
        raise ValueError(
            "origin must be 1-256 characters matching ^[A-Za-z0-9._:/@+-]{1,256}$"
        )
    return origin
