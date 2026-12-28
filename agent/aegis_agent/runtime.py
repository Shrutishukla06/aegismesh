"""Agent registration/heartbeat state machine and reliability loop."""

from __future__ import annotations

import logging
import random
import socket
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone

import platform as platform_module

from aegis_agent import __version__
from aegis_agent.client import (
    BackendClient,
    BackendHTTPError,
    BackendProtocolError,
    TransientBackendError,
)
from aegis_agent.identity import AgentIdentity, save_identity
from aegis_agent.local_state import LocalState
from aegis_contracts import (
    AgentRegisterRequest,
    AgentRegisterResponse,
    HeartbeatRequest,
    HeartbeatResponse,
)

logger = logging.getLogger(__name__)


class AgentFatalError(RuntimeError):
    """A failure that retrying cannot fix (bad credentials, revoked identity, protocol)."""


class RegistrationRequired(Exception):
    """Internal signal: the backend no longer has this node registered."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AgentRuntime:
    def __init__(
        self,
        *,
        identity: AgentIdentity,
        identity_path,
        state: LocalState,
        client: BackendClient,
        heartbeat_interval_override: float | None = None,
        min_backoff: float = 1.0,
        max_backoff: float = 5.0,
        hostname: str | None = None,
        platform_name: str | None = None,
        agent_version: str = __version__,
        clock: Callable[[], datetime] = _utcnow,
        monotonic: Callable[[], float] = time.monotonic,
        jitter: Callable[[], float] = random.random,
    ) -> None:
        self.identity = identity
        self.identity_path = identity_path
        self.state = state
        self.client = client
        self.heartbeat_interval_override = heartbeat_interval_override
        self.min_backoff = min_backoff
        self.max_backoff = max_backoff
        self.hostname = (hostname or socket.gethostname())[:255]
        self.platform_name = (platform_name or platform_module.platform())[:100]
        self.agent_version = agent_version[:50]
        self._clock = clock
        self._monotonic = monotonic
        self._jitter = jitter
        self._started_at = monotonic()

    def _uptime(self) -> float:
        return max(0.0, self._monotonic() - self._started_at)

    def _mark_registered(self, registered: bool) -> None:
        self.identity.registered = registered
        if not registered:
            self.identity.registered_at = None
        save_identity(self.identity_path, self.identity)

    def _cache_policy(self, policy, *, source: str) -> None:
        """Persist the policy in the durable monotonic mitigation cache."""

        from aegis_agent.mitigation import cache_policy_snapshot_at
        from aegis_agent.policy import PolicyError

        try:
            cache_policy_snapshot_at(
                self.identity_path.parent / "mitigation.sqlite3",
                self.identity.node_id,
                policy,
                source=source,
            )
        except PolicyError as exc:
            raise AgentFatalError(f"Policy cache rejected backend policy: {exc}") from exc

    def register_once(self) -> AgentRegisterResponse:
        payload = AgentRegisterRequest(
            public_key=self.identity.public_key,
            hostname=self.hostname,
            platform=self.platform_name,
            agent_version=self.agent_version,
        )
        try:
            response = self.client.register(payload)
        except BackendHTTPError as exc:
            raise AgentFatalError(
                f"Registration rejected: HTTP {exc.status_code} {exc.code} ({exc.message})"
            ) from exc
        except BackendProtocolError as exc:
            raise AgentFatalError(f"Registration failed: {exc}") from exc
        # TransientBackendError intentionally propagates to the retry loop.

        if response.node_id != self.identity.node_id:
            raise AgentFatalError(
                "Backend returned a different node_id for this seed; refusing to continue."
            )
        if response.name != self.identity.name:
            raise AgentFatalError("Backend returned a different node name; refusing to continue.")
        if response.key_fingerprint != self.identity.key_fingerprint:
            raise AgentFatalError("Backend key fingerprint does not match the local key.")

        self._cache_policy(response.policy, source="registration")

        registered_at = self._clock().isoformat()
        self.identity.registered = True
        self.identity.registered_at = registered_at
        save_identity(self.identity_path, self.identity)

        policy = response.policy.model_dump(mode="json")
        self.state.set_json(
            "registration",
            {
                "node_id": str(self.identity.node_id),
                "registered_at": registered_at,
                "policy_version": response.policy.version,
            },
        )
        self.state.set_json("cached_policy", policy)
        return response

    def heartbeat_once(self) -> HeartbeatResponse:
        payload = HeartbeatRequest(
            agent_version=self.agent_version,
            hostname=self.hostname,
            platform=self.platform_name,
            uptime_seconds=self._uptime(),
            sent_at=self._clock(),
        )
        try:
            response = self.client.heartbeat(payload)
        except BackendHTTPError as exc:
            if exc.status_code == 409 and exc.code == "node_not_registered":
                self._mark_registered(False)
                raise RegistrationRequired() from exc
            raise AgentFatalError(
                f"Heartbeat rejected: HTTP {exc.status_code} {exc.code} ({exc.message})"
            ) from exc
        except BackendProtocolError as exc:
            raise AgentFatalError(f"Heartbeat failed: {exc}") from exc
        # TransientBackendError intentionally propagates to the retry loop.

        if response.node_id != self.identity.node_id:
            raise AgentFatalError("Heartbeat response node_id does not match the local identity.")

        self._cache_policy(response.policy, source="heartbeat")

        received_at = self._clock().isoformat()
        self.state.set_json("cached_policy", response.policy.model_dump(mode="json"))
        self.state.set_json(
            "last_heartbeat",
            {
                "received_at": received_at,
                "server_time": response.server_time.isoformat(),
                "policy_version": response.policy.version,
                "mode": response.policy.mode.value,
                "kill_switch": response.policy.kill_switch,
            },
        )
        previous_count = self.state.get_json("heartbeat_count", 0)
        count = previous_count + 1 if isinstance(previous_count, int) else 1
        self.state.set_json("heartbeat_count", count)
        return response

    def step(self) -> HeartbeatResponse:
        """Register if needed, then send one heartbeat."""

        if not self.identity.registered:
            self.register_once()
        try:
            return self.heartbeat_once()
        except RegistrationRequired:
            self.register_once()
            try:
                return self.heartbeat_once()
            except RegistrationRequired as exc:
                raise AgentFatalError(
                    "Backend still reports the node as unregistered after re-registration."
                ) from exc

    def run(self, stop_event: threading.Event | None = None) -> int:
        """Run until stopped. Returns a process-style exit code."""

        stop_event = stop_event or threading.Event()
        log = logging.getLogger(f"aegis_agent.{self.identity.name}")
        backoff = self.min_backoff

        while not stop_event.is_set():
            delay: float | None = None
            try:
                was_registered = self.identity.registered
                response = self.step()
                if not was_registered and self.identity.registered:
                    log.info(
                        "registered node_id=%s key_fingerprint=%s",
                        self.identity.node_id,
                        self.identity.key_fingerprint,
                    )
                log.info(
                    "heartbeat ok policy=v%s mode=%s kill_switch=%s",
                    response.policy.version,
                    response.policy.mode.value,
                    response.policy.kill_switch,
                )
                backoff = self.min_backoff
                interval = (
                    self.heartbeat_interval_override
                    if self.heartbeat_interval_override is not None
                    else float(response.heartbeat_interval_seconds)
                )
                delay = interval
            except TransientBackendError as exc:
                base_delay = backoff
                # Jitter spreads retries if several agents reconnect together.
                delay = base_delay * (0.8 + 0.4 * self._jitter())
                backoff = min(backoff * 2.0, self.max_backoff)
                log.warning("backend unavailable (%s); retrying in %.1fs", exc, delay)
            except AgentFatalError as exc:
                log.error("agent stopped: %s", exc)
                self.state.set_json("last_error", str(exc))
                return 1
            except Exception:
                log.exception("unexpected agent error; stopping")
                self.state.set_json("last_error", "unexpected agent error")
                return 1

            if delay is not None and stop_event.wait(delay):
                break
        return 0
