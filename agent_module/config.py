"""Configuration management for Live Security Guard using pydantic-settings."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "live-security-guard"
    agent_id: str = "agent-guard-01"
    default_principal: str = "analyst@company.local"
    log_level: str = "INFO"

    # Security & Auth (production-safe defaults: auth enforced, demo features off)
    demo_mode: bool = False
    guard_api_key: str = ""
    guard_admin_api_key: str = ""
    guard_tokens_json: str = ""
    cors_allowed_origins: str = "http://127.0.0.1:8002,http://localhost:8002"
    rate_limit_per_minute: int = Field(default=120, ge=1, le=10000)
    max_request_bytes: int = Field(default=262_144, ge=1024, le=5_242_880)

    # Policy gateway engine selection (defaults to in-process deterministic PolicyEngine)
    gateway_mode: Literal["in_process", "http"] = "in_process"
    use_local_gateway_stub: bool | None = Field(default=None, exclude=True)
    gateway_base_url: str = "http://localhost:8001"
    gateway_timeout_seconds: float = Field(default=10.0, gt=0.0)

    # Policy / adaptive escalation / decoy response toggles
    dtde_enabled: bool = False
    atee_strike_threshold: int = Field(default=2, ge=1, le=20)
    database_url: str = "sqlite:///./guard_state.db"
    policy_path: str = ""

    # Replaceable planner/model adapter (defaults to offline deterministic safe planner)
    planner_mode: Literal["deterministic", "openai_compatible"] = "deterministic"
    llm_base_url: str = "https://api.example.invalid/v1"
    llm_model: str = "placeholder-model"
    llm_api_key: str = ""
    llm_timeout_seconds: float = Field(default=20.0, gt=0.0)

    @model_validator(mode="before")
    @classmethod
    def _compat_gateway_flag(cls, data: Any) -> Any:
        if isinstance(data, dict) and "gateway_mode" not in data and "use_local_gateway_stub" in data:
            legacy = data.get("use_local_gateway_stub")
            if isinstance(legacy, bool):
                copied = dict(data)
                copied["gateway_mode"] = "in_process" if legacy else "http"
                return copied
        return data


def get_settings(env_file: str | Path | None = ".env") -> Settings:
    """Load runtime settings from .env file (if present) overridden by process environment."""
    if env_file is None:
        return Settings(_env_file=None)
    env_path = Path(env_file)
    if env_path.is_file():
        return Settings(_env_file=env_path)
    return Settings(_env_file=None)
