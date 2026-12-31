"""Backend configuration loaded from environment variables and an optional .env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "AegisMesh Backend"
    app_version: str = "0.1.0"
    environment: str = "development"
    log_level: str = "INFO"

    # SQLite is the approved local fallback because Docker/PostgreSQL are absent
    # on this machine. PostgreSQL uses the same SQLAlchemy models:
    #   postgresql+psycopg://aegis:aegis@localhost:5432/aegis
    database_url: str = "sqlite:///./runtime/aegis.db"
    runtime_dir: Path = Path("runtime")

    heartbeat_interval_seconds: int = Field(default=3, ge=1, le=60)
    offline_after_seconds: int = Field(default=15, ge=2, le=600)
    # Upper bound for HTTP request bodies; larger payloads fail closed with 413.
    max_request_body_bytes: int = Field(
        default=2 * 1024 * 1024, ge=1024, le=16 * 1024 * 1024
    )

    # Written into generated seed files so agents know where the backend lives.
    agent_backend_url: str = "http://127.0.0.1:8000"

    # Optional shared operator bearer token for M6/M7/M8 operator APIs.
    # Never defaulted and never logged; when unset operator routes fail closed.
    operator_token: str | None = Field(default=None, repr=False)

    # Optional path to a built M8 dashboard bundle (frontend/dist). When set and
    # index.html exists, the backend serves the SPA on non-API routes so a single
    # origin can host the read-only dashboard. API prefixes are never shadowed.
    frontend_dist_dir: Path | None = None

    # M7 central orchestration retry/recovery configuration. All values are
    # bounded; retries only apply to transient failures with remaining budget.
    mitigation_max_attempts: int = Field(default=3, ge=1, le=10)
    mitigation_retry_backoff_seconds: int = Field(default=5, ge=0, le=3600)
    mitigation_retry_max_backoff_seconds: int = Field(default=300, ge=0, le=86400)
    mitigation_execution_timeout_seconds: int = Field(default=60, ge=1, le=3600)

    @field_validator("operator_token", mode="before")
    @classmethod
    def _normalize_operator_token(cls, value: object) -> object:
        if isinstance(value, str):
            stripped = value.strip()
            return stripped or None
        return value

    @field_validator("frontend_dist_dir", mode="before")
    @classmethod
    def _normalize_frontend_dist_dir(cls, value: object) -> object:
        if isinstance(value, str):
            stripped = value.strip()
            return stripped or None
        return value

    @model_validator(mode="after")
    def _validate_liveness_window(self) -> Settings:
        if self.offline_after_seconds <= self.heartbeat_interval_seconds:
            raise ValueError(
                "AEGIS_OFFLINE_AFTER_SECONDS must be greater than "
                "AEGIS_HEARTBEAT_INTERVAL_SECONDS"
            )
        if self.mitigation_retry_max_backoff_seconds < self.mitigation_retry_backoff_seconds:
            raise ValueError(
                "AEGIS_MITIGATION_RETRY_MAX_BACKOFF_SECONDS must be greater than or "
                "equal to AEGIS_MITIGATION_RETRY_BACKOFF_SECONDS"
            )
        return self

    @property
    def seed_dir(self) -> Path:
        return self.runtime_dir / "seeds"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
