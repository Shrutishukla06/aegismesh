from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest
from sqlalchemy import func, select

from aegis_agent.client import BackendClient, TransientBackendError
from aegis_agent.identity import load_identity, resolve_identity
from aegis_agent.local_state import LocalState
from aegis_agent.runtime import AgentFatalError, AgentRuntime
from aegis_backend.models import Event, Node
from aegis_backend.services.nodes import node_status


def _make_runtime(
    backend,
    state_root: Path,
    name: str,
    *,
    api_key: str | None = None,
    client_override=None,
    **runtime_kwargs,
):
    client, settings, seeds = backend
    identity, id_path, _ = resolve_identity(
        state_root, name, seed_file=Path(seeds[name]["seed_file"])
    )
    state = LocalState(id_path.parent / "state.sqlite3")
    if client_override is not None:
        backend_client = client_override
    else:
        backend_client = BackendClient(
            "http://testserver",
            api_key if api_key is not None else identity.api_key,
            http_client=client,
        )
    runtime = AgentRuntime(
        identity=identity,
        identity_path=id_path,
        state=state,
        client=backend_client,
        hostname="test-host",
        platform_name="test-os",
        heartbeat_interval_override=1.0,
        jitter=lambda: 0.5,
        **runtime_kwargs,
    )
    return runtime, id_path, state


def _node(client, name: str) -> Node:
    with client.app.state.session_factory() as session:
        node = session.scalar(select(Node).where(Node.name == name))
        assert node is not None
        return node


def _event_count(client, action: str) -> int:
    with client.app.state.session_factory() as session:
        return int(
            session.scalar(
                select(func.count()).select_from(Event).where(Event.action == action)
            )
            or 0
        )


def test_single_agent_registers_heartbeats_and_persists_state(backend, tmp_path: Path) -> None:
    client, _settings, _seeds = backend
    runtime, id_path, state = _make_runtime(backend, tmp_path / "agents", "node-a")
    try:
        heartbeat = runtime.step()

        assert str(heartbeat.node_id) == str(runtime.identity.node_id)
        assert heartbeat.name == "node-a"
        assert heartbeat.status == "online"
        assert heartbeat.policy.mode.value == "auto"
        assert runtime.identity.registered is True
        assert runtime.identity.registered_at is not None

        stored = _node(client, "node-a")
        assert stored.public_key == runtime.identity.public_key
        assert stored.key_fingerprint == runtime.identity.key_fingerprint
        assert stored.registered_at is not None
        assert stored.last_heartbeat_at is not None
        assert stored.runtime_info["uptime_seconds"] >= 0

        # Identity changes (registered flag) and policy cache survive a reload.
        reloaded = load_identity(id_path)
        assert reloaded.registered is True
        assert reloaded.registered_at == runtime.identity.registered_at
        assert reloaded.public_key == runtime.identity.public_key
        assert state.get_json("heartbeat_count") == 1
        assert state.get_json("cached_policy")["mode"] == "auto"
        assert state.get_json("last_heartbeat")["policy_version"] == 1
        assert _event_count(client, "node.registered") == 1

        second = runtime.heartbeat_once()
        assert second.status == "online"
        assert state.get_json("heartbeat_count") == 2
        assert _event_count(client, "node.registered") == 1
    finally:
        state.close()


def test_duplicate_registration_from_fresh_identity_is_rejected_safely(
    backend, tmp_path: Path
) -> None:
    client, _settings, seeds = backend
    first, _, first_state = _make_runtime(backend, tmp_path / "agents-1", "node-a")
    second, second_path, second_state = _make_runtime(backend, tmp_path / "agents-2", "node-a")
    try:
        first.step()
        first_public_key = first.identity.public_key
        assert second.identity.public_key != first_public_key

        with pytest.raises(AgentFatalError, match="public_key_mismatch"):
            second.step()

        stored = _node(client, "node-a")
        assert stored.public_key == first_public_key
        assert _event_count(client, "node.registered") == 1
        assert second.identity.registered is False
        assert load_identity(second_path).registered is False
        assert second_state.get_json("heartbeat_count", 0) == 0
        assert second_state.get_json("last_heartbeat") is None
        # The API key is still valid for authentication, but it cannot replace
        # the signing identity that was registered first.
        assert seeds["node-a"]["api_key"] == second.identity.api_key
    finally:
        first_state.close()
        second_state.close()


def test_invalid_api_key_is_fatal_and_does_not_register(backend, tmp_path: Path) -> None:
    client, _settings, _seeds = backend
    runtime, _id_path, state = _make_runtime(
        backend, tmp_path / "agents", "node-a", api_key="definitely-wrong-key"
    )
    try:
        with pytest.raises(AgentFatalError, match="invalid_api_key"):
            runtime.step()

        stored = _node(client, "node-a")
        assert stored.public_key is None
        assert stored.registered_at is None
        assert _event_count(client, "node.registered") == 0
        assert runtime.identity.registered is False

        # The continuous loop exits non-zero on a permanent auth failure
        # instead of spinning forever with invalid credentials.
        code = runtime.run(threading.Event())
        assert code == 1
        assert "invalid_api_key" in state.get_json("last_error", "")
    finally:
        state.close()


def test_agent_recovers_if_backend_loses_registration(backend, tmp_path: Path) -> None:
    client, _settings, _seeds = backend
    runtime, _id_path, state = _make_runtime(backend, tmp_path / "agents", "node-a")
    try:
        runtime.step()
        public_key = runtime.identity.public_key
        fingerprint = runtime.identity.key_fingerprint

        # Simulate a backend row that exists with a valid API key but no bound
        # public key. The next heartbeat gets 409 node_not_registered, and the
        # agent re-registers the SAME local key once before retrying.
        with client.app.state.session_factory() as session:
            node = session.scalar(select(Node).where(Node.name == "node-a"))
            assert node is not None
            node.public_key = None
            node.key_fingerprint = None
            node.registered_at = None
            session.commit()

        heartbeat = runtime.step()

        assert heartbeat.status == "online"
        assert runtime.identity.registered is True
        assert runtime.identity.public_key == public_key
        stored = _node(client, "node-a")
        assert stored.public_key == public_key
        assert stored.key_fingerprint == fingerprint
        assert stored.registered_at is not None
        assert _event_count(client, "node.registered") == 2
        assert state.get_json("heartbeat_count") == 2
    finally:
        state.close()


def test_three_agents_have_distinct_persistent_identities(backend, tmp_path: Path) -> None:
    client, settings, _seeds = backend
    state_root = tmp_path / "agents"
    names = ["node-a", "node-b", "node-c"]
    runtimes = {}
    states = {}
    try:
        for name in names:
            runtime, _id_path, state = _make_runtime(backend, state_root, name)
            runtimes[name] = runtime
            states[name] = state

        first_heartbeats = {name: runtimes[name].step() for name in names}

        assert first_heartbeats["node-a"].policy.mode.value == "auto"
        assert first_heartbeats["node-a"].policy.allowlist == []
        assert first_heartbeats["node-b"].policy.mode.value == "auto"
        assert first_heartbeats["node-b"].policy.allowlist == ["203.0.113.10/32"]
        assert first_heartbeats["node-c"].policy.mode.value == "approval"
        assert first_heartbeats["node-c"].policy.allowlist == []
        assert len({str(hb.node_id) for hb in first_heartbeats.values()}) == 3
        assert len({runtimes[name].identity.public_key for name in names}) == 3
        assert len({runtimes[name].identity.key_fingerprint for name in names}) == 3

        original = {
            name: (
                str(runtimes[name].identity.node_id),
                runtimes[name].identity.public_key,
                runtimes[name].identity.key_fingerprint,
            )
            for name in names
        }
        for name in names:
            states[name].close()

        # Simulate a full process restart: new objects, no seed files, identity
        # and local state loaded from disk. Heartbeats alone prove the backend
        # still recognises each key without another registration.
        restarted = {}
        restarted_states = {}
        for name in names:
            identity, id_path, created = resolve_identity(state_root, name)
            assert created is False
            state = LocalState(id_path.parent / "state.sqlite3")
            restarted_states[name] = state
            backend_client = BackendClient(
                "http://testserver", identity.api_key, http_client=client
            )
            runtime = AgentRuntime(
                identity=identity,
                identity_path=id_path,
                state=state,
                client=backend_client,
                hostname="test-host",
                platform_name="test-os",
                heartbeat_interval_override=1.0,
            )
            heartbeat = runtime.heartbeat_once()
            restarted[name] = (runtime, heartbeat)

        assert _event_count(client, "node.registered") == 3
        for name in names:
            runtime, heartbeat = restarted[name]
            node_id, public_key, fingerprint = original[name]
            assert str(runtime.identity.node_id) == node_id
            assert runtime.identity.public_key == public_key
            assert runtime.identity.key_fingerprint == fingerprint
            assert str(heartbeat.node_id) == node_id
            assert restarted_states[name].get_json("heartbeat_count") == 2

            stored = _node(client, name)
            assert str(stored.id) == node_id
            assert stored.public_key == public_key
            assert stored.key_fingerprint == fingerprint
            assert node_status(stored, settings.offline_after_seconds) == "online"

        with client.app.state.session_factory() as session:
            assert session.scalar(select(func.count()).select_from(Node)) == 3
    finally:
        for state in states.values():
            try:
                state.close()
            except Exception:
                pass
        if "restarted_states" in locals():
            for state in restarted_states.values():
                state.close()


class _FlakyHeartbeatClient:
    """First heartbeat fails transiently; registration and later calls are real."""

    def __init__(self, inner: BackendClient) -> None:
        self.inner = inner
        self.register_calls = 0
        self.heartbeat_calls = 0

    def register(self, payload):
        self.register_calls += 1
        return self.inner.register(payload)

    def heartbeat(self, payload):
        self.heartbeat_calls += 1
        if self.heartbeat_calls == 1:
            raise TransientBackendError("simulated brief outage")
        return self.inner.heartbeat(payload)


class _StopAfterWaits:
    """Deterministic stand-in for threading.Event used by the run loop."""

    def __init__(self, waits: int) -> None:
        self.waits = waits
        self.stopped = False

    def is_set(self) -> bool:
        return self.stopped

    def wait(self, timeout: float) -> bool:
        self.waits -= 1
        if self.waits <= 0:
            self.stopped = True
            return True
        return False


def test_run_retries_transient_heartbeat_then_succeeds(backend, tmp_path: Path) -> None:
    client, _settings, _seeds = backend
    identity, id_path, _ = resolve_identity(
        tmp_path / "agents", "node-b", seed_file=Path(backend[2]["node-b"]["seed_file"])
    )
    state = LocalState(id_path.parent / "state.sqlite3")
    real_client = BackendClient("http://testserver", identity.api_key, http_client=client)
    flaky = _FlakyHeartbeatClient(real_client)
    runtime = AgentRuntime(
        identity=identity,
        identity_path=id_path,
        state=state,
        client=flaky,
        hostname="test-host",
        platform_name="test-os",
        min_backoff=0.5,
        max_backoff=2.0,
        jitter=lambda: 0.5,
    )
    try:
        exit_code = runtime.run(_StopAfterWaits(waits=2))

        assert exit_code == 0
        assert flaky.register_calls == 1  # retry after heartbeat failure did not re-register
        assert flaky.heartbeat_calls == 2
        assert state.get_json("heartbeat_count") == 1
        assert _event_count(client, "node.registered") == 1
        stored = _node(client, "node-b")
        assert stored.public_key == identity.public_key
        assert stored.last_heartbeat_at is not None
        assert node_status(stored, 15) == "online"
    finally:
        state.close()


class _AlwaysDownClient:
    def __init__(self) -> None:
        self.calls = 0

    def register(self, payload):
        self.calls += 1
        raise TransientBackendError("simulated backend outage")

    def heartbeat(self, payload):
        self.calls += 1
        raise TransientBackendError("simulated backend outage")


def test_offline_agent_retries_without_blocking_other_agents(backend, tmp_path: Path) -> None:
    client, _settings, _seeds = backend
    down = _AlwaysDownClient()
    runtime_a, _id_a, state_a = _make_runtime(
        backend, tmp_path / "agents", "node-a", client_override=down,
        min_backoff=0.01, max_backoff=0.02,
    )
    runtime_b, _id_b, state_b = _make_runtime(backend, tmp_path / "agents", "node-b")
    stop_event = threading.Event()
    outcomes: list[int] = []
    try:
        thread = threading.Thread(
            target=lambda: outcomes.append(runtime_a.run(stop_event)),
            name="offline-agent-a",
            daemon=True,
        )
        thread.start()

        deadline = time.monotonic() + 2.0
        while down.calls == 0 and time.monotonic() < deadline:
            time.sleep(0.005)

        # Agent B registers and heartbeats normally while Agent A is stuck
        # retrying against an unavailable backend.
        heartbeat = runtime_b.step()
        assert heartbeat.status == "online"
        assert thread.is_alive()
        assert down.calls >= 1
        assert _node(client, "node-b").last_heartbeat_at is not None
        assert _node(client, "node-a").public_key is None

        stop_event.set()
        thread.join(timeout=2.0)
        assert not thread.is_alive()
        assert outcomes == [0]
        assert runtime_a.identity.registered is False
    finally:
        stop_event.set()
        state_a.close()
        state_b.close()
