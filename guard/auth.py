"""Server-side Bearer / API-key authentication and role-based access control."""

from __future__ import annotations

import hmac
import json
from dataclasses import dataclass
from typing import Literal

RoleName = Literal["user", "admin"]


@dataclass(frozen=True)
class AuthPrincipal:
    """Authenticated principal derived exclusively from a verified token."""

    principal: str
    role: RoleName
    auth_source: str


def build_token_registry(
    *,
    api_key: str,
    admin_api_key: str,
    default_principal: str,
    tokens_json: str = "",
) -> dict[str, AuthPrincipal]:
    """Build verified token lookup table (never trusts client principal headers)."""
    registry: dict[str, AuthPrincipal] = {}

    if tokens_json.strip():
        parsed = json.loads(tokens_json)
        if isinstance(parsed, dict):
            for tok, info in parsed.items():
                if not isinstance(tok, str) or not tok.strip() or not isinstance(info, dict):
                    continue
                principal = str(info.get("principal") or "").strip()
                raw_role = str(info.get("role") or "user").strip().lower()
                role: RoleName = "admin" if raw_role == "admin" else "user"
                if principal:
                    registry[tok.strip()] = AuthPrincipal(
                        principal=principal,
                        role=role,
                        auth_source="configured-json",
                    )

    if api_key.strip():
        registry[api_key.strip()] = AuthPrincipal(
            principal=default_principal,
            role="user",
            auth_source="env-user",
        )

    if admin_api_key.strip():
        registry[admin_api_key.strip()] = AuthPrincipal(
            principal=f"secadmin+{default_principal}",
            role="admin",
            auth_source="env-admin",
        )

    return registry


def extract_token(authorization: str | None, x_api_key: str | None) -> str | None:
    """Extract bearer token or X-API-Key header cleanly."""
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    if authorization and authorization.strip():
        parts = authorization.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
    return None


def verify_api_credentials(
    *,
    authorization: str | None,
    x_api_key: str | None,
    registry: dict[str, AuthPrincipal],
) -> AuthPrincipal | None:
    """Constant-time verification of presented token against configured registry."""
    presented = extract_token(authorization, x_api_key)
    if not presented or not registry:
        return None

    matched: AuthPrincipal | None = None
    # Iterate all entries with hmac.compare_digest to avoid short-circuit timing leaks.
    for candidate_token, principal_info in registry.items():
        if hmac.compare_digest(presented.encode("utf-8"), candidate_token.encode("utf-8")):
            matched = principal_info
    return matched
