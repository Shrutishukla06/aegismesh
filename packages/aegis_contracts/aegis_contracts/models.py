"""Versioned JSON contracts shared by the backend and agents.

These models are deliberately small and strict. They are the single source of
truth for request/response field names, so a rename cannot drift between the
FastAPI routes and the agent HTTP client.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class PolicyMode(str, Enum):
    OFF = "off"
    APPROVAL = "approval"
    AUTO = "auto"


class PolicySnapshot(BaseModel):
    """Current per-node policy returned to an authenticated agent."""

    model_config = ConfigDict(extra="forbid")

    mode: PolicyMode
    allowlist: list[str] = Field(default_factory=list)
    kill_switch: bool = False
    version: int = Field(ge=1)


class AgentRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    public_key: str = Field(min_length=40, max_length=64, description="Base64 Ed25519 public key")
    hostname: str = Field(min_length=1, max_length=255)
    platform: str = Field(min_length=1, max_length=100)
    agent_version: str = Field(min_length=1, max_length=50)


class AgentRegisterResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: UUID
    name: str
    key_fingerprint: str
    registered: bool
    already_registered: bool
    policy: PolicySnapshot


class HeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_version: str = Field(min_length=1, max_length=50)
    hostname: str = Field(min_length=1, max_length=255)
    platform: str = Field(min_length=1, max_length=100)
    uptime_seconds: float = Field(ge=0)
    sent_at: datetime


class HeartbeatResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_time: datetime
    node_id: UUID
    name: str
    status: Literal["online"] = "online"
    heartbeat_interval_seconds: int = Field(ge=1, le=300)
    offline_after_seconds: int = Field(ge=1, le=3600)
    policy: PolicySnapshot


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "degraded"]
    service: str
    version: str
    time: datetime
    database: Literal["ok", "error"]
    database_backend: str
