"""Isolated live Phase 3 verification harness.

Runs real Uvicorn backend processes, real ``aegis_backend``/``aegis_agent``
CLIs, real per-agent SQLite stores and the built M8 dashboard SPA under the
gitignored ``runtime/phase3_live/`` directory. Every scenario gets a fresh
database and backend port; scenario H additionally stops and restarts the
backend process over the same database to exercise startup reconciliation.

Covered scenarios (mirroring ``agent/tests/test_phase3_integration.py``):
  A. automatic simulated mitigation end to end
  B. approval-required flow gated by operator authorization
  C. multi-agent signed intelligence sharing, self-exclusion, pagination
  D. invalid signature rejection and tampered-report quarantine
  E. kill-switch block and resume after operator disable
  F. duplicate intelligence/report idempotency and duplicate-action suppression
  G. agent disconnection mid-operation, stale heartbeat, evidence resync
  H. backend restart recovery and operator reconciliation
  I. uncertain execution, reconciliation and operator requeue/mark_failed

Adversarial checks cover SPA/auth boundaries, oversized request rejection,
non-finite CLI inputs, oversized/invalid-UTF-8 local documents, literal search
escaping and secret redaction across outputs, logs, dashboard payloads and the
backend database.

Usage (from the repository root):
    frontend: npm run build
    .venv\\Scripts\\python.exe scripts\\verify_phase3.py
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from aegis_agent.client import BackendClient, BackendHTTPError, TransientBackendError
from aegis_agent.identity import load_identity
from aegis_agent.intel import intel_db_path, sync_intel as sync_intel_lib
from aegis_agent.mitigation import run_mitigation_cycle
from aegis_agent.reports import create_signed_threat_report
from aegis_backend.models import Node
from aegis_backend.time_utils import utcnow
from aegis_contracts import (
    DetectionReport,
    SignedThreatReport,
    ThreatReportPayload,
    generate_ed25519_private_key,
    sign_threat_payload,
)

ROOT = Path(__file__).resolve().parents[1]
LIVE_ROOT = ROOT / "runtime" / "phase3_live"
DIST_DIR = ROOT / "frontend" / "dist"
PCAP_DIR = ROOT / "samples" / "pcap"
OPERATOR_TOKEN = "phase3-live-operator-token-do-not-expose"
MAX_REQUEST_BODY_BYTES = 262_144
OFFLINE_AFTER_SECONDS = 60
DASHBOARD_PATHS = (
    "/overview",
    "/agents",
    "/threat-reports",
    "/policy",
    "/approvals",
    "/operations",
    "/activity",
    "/analytics",
)

CHECKS = 0
ALL_COMMAND_OUTPUTS: list[str] = []
ALL_DASHBOARD_TEXTS: list[str] = []
ALL_BACKEND_LOGS: list[str] = []
ALL_DATABASE_PATHS: list[Path] = []
ALL_SECRETS: set[str] = set()


def check(condition: bool, message: str) -> None:
    global CHECKS
    if not condition:
        raise AssertionError(message)
    CHECKS += 1
    print(f"PASS {CHECKS}: {message}", flush=True)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _walk_redaction(value: Any, path: str = "$") -> None:
    fragments = (
        "api_key",
        "apikey",
        "authorization",
        "credential",
        "password",
        "private_key",
        "secret",
        "token",
    )
    if isinstance(value, dict):
        for key, item in value.items():
            if any(fragment in str(key).lower() for fragment in fragments):
                if item != "[REDACTED]":
                    raise AssertionError(
                        f"sensitive dashboard key {path}.{key} is not redacted"
                    )
            else:
                _walk_redaction(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _walk_redaction(item, f"{path}[{index}]")


class _FlakyClient:
    """Real BackendClient wrapper that injects one transport fault when armed."""

    def __init__(self, inner: BackendClient) -> None:
        self.inner = inner
        self.fail_report = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    def close(self) -> None:
        self.inner.close()

    def report_attempt_result(self, action_id, attempt_id, payload):
        if self.fail_report:
            self.fail_report = False
            raise TransientBackendError("connection lost after local execution")
        return self.inner.report_attempt_result(action_id, attempt_id, payload)


def _flow(indicator: str) -> dict[str, object]:
    return {
        "flow_id": "a" * 24,
        "source_ip": indicator,
        "destination_ip": "198.51.100.20",
        "source_port": 40000,
        "destination_port": 21,
        "protocol": "tcp",
        "start_time": "2026-01-01T00:00:00Z",
        "end_time": "2026-01-01T00:00:00.003Z",
        "duration_seconds": 0.003,
        "packet_count": 4,
        "forward_packet_count": 3,
        "reverse_packet_count": 1,
        "byte_count": 160,
        "forward_byte_count": 120,
        "reverse_byte_count": 40,
        "syn_count": 1,
        "syn_ack_count": 1,
        "ack_count": 2,
        "fin_count": 0,
        "rst_count": 1,
        "psh_count": 0,
        "urg_count": 0,
        "packet_rate": 4.0,
        "byte_rate": 160.0,
    }


def _detection_payload(indicator: str) -> DetectionReport:
    return DetectionReport.model_validate(
        {
            "detection_id": str(uuid.uuid4()),
            "engine": "rule",
            "rule_id": "port_scan",
            "title": "TCP port scan detected",
            "explanation": "Source contacted 20 distinct destination ports in 10 seconds.",
            "severity": "medium",
            "informational": False,
            "source_ip": indicator,
            "destination_ip": "198.51.100.20",
            "detected_at": "2026-01-01T00:00:05Z",
            "evidence": [_flow(indicator)],
            "details": {"observed_distinct_ports": 20},
        }
    )


class Scenario:
    def __init__(self, name: str) -> None:
        self.name = name
        self.root = LIVE_ROOT / name
        if self.root.exists():
            shutil.rmtree(self.root)
        self.runtime_dir = self.root / "backend_runtime"
        self.agents_root = self.root / "agents"
        self.db_path = self.root / "aegis.db"
        self.log_path = self.root / "backend.log"
        self.port = free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.seed_dir = self.runtime_dir / "seeds"
        self.proc: subprocess.Popen | None = None
        self._log_handle: Any = None
        self.command_outputs: list[str] = []
        self.dashboard_texts: list[str] = []
        self._closed = False
        self.env = os.environ.copy()
        for key in ("AEGIS_SIMULATED_FAILURE_CLASS", "AEGIS_SIMULATED_FAILURE_CODE"):
            self.env.pop(key, None)
        self.env.update(
            {
                "AEGIS_DATABASE_URL": f"sqlite:///{self.db_path.as_posix()}",
                "AEGIS_RUNTIME_DIR": str(self.runtime_dir),
                "AEGIS_AGENT_BACKEND_URL": self.base_url,
                "AEGIS_OPERATOR_TOKEN": OPERATOR_TOKEN,
                "AEGIS_FRONTEND_DIST_DIR": str(DIST_DIR),
                "AEGIS_LOG_LEVEL": "ERROR",
                "AEGIS_HEARTBEAT_INTERVAL_SECONDS": "2",
                "AEGIS_OFFLINE_AFTER_SECONDS": str(OFFLINE_AFTER_SECONDS),
                "AEGIS_MITIGATION_MAX_ATTEMPTS": "3",
                "AEGIS_MITIGATION_RETRY_BACKOFF_SECONDS": "1",
                "AEGIS_MITIGATION_RETRY_MAX_BACKOFF_SECONDS": "2",
                "AEGIS_MITIGATION_EXECUTION_TIMEOUT_SECONDS": "60",
                "AEGIS_MAX_REQUEST_BODY_BYTES": str(MAX_REQUEST_BODY_BYTES),
            }
        )

    # -- process and command helpers -------------------------------------

    def _exec(
        self,
        cmd: list[str],
        env: dict[str, str],
        *,
        expect: int = 0,
        timeout: int = 180,
    ) -> subprocess.CompletedProcess[str]:
        try:
            result = subprocess.run(
                cmd,
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            partial_stdout = exc.stdout or ""
            partial_stderr = exc.stderr or ""
            if isinstance(partial_stdout, bytes):
                partial_stdout = partial_stdout.decode("utf-8", errors="replace")
            if isinstance(partial_stderr, bytes):
                partial_stderr = partial_stderr.decode("utf-8", errors="replace")
            self.command_outputs.append(
                f"$ {' '.join(cmd)} [TIMEOUT {timeout}s]\n"
                f"STDOUT:\n{partial_stdout}\nSTDERR:\n{partial_stderr}\n"
            )
            raise AssertionError(
                f"command timed out after {timeout}s: {cmd}\n"
                f"stdout:\n{partial_stdout}\nstderr:\n{partial_stderr}"
            ) from exc
        self.command_outputs.append(
            f"$ {' '.join(cmd)}\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}\n"
        )
        if result.returncode != expect:
            raise AssertionError(
                f"command failed ({result.returncode}, expected {expect}): {cmd}\n"
                f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        return result

    def start_backend(self) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_handle = self.log_path.open("a", encoding="utf-8")
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "aegis_backend.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--log-level",
                "warning",
            ],
            cwd=ROOT,
            env=self.env,
            stdout=self._log_handle,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self._log_handle.close()
                self._log_handle = None
                raise AssertionError(
                    "backend exited early:\n"
                    + self.log_path.read_text(encoding="utf-8", errors="replace")
                )
            try:
                response = httpx.get(f"{self.base_url}/health", timeout=1.0)
                if response.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        self.stop_backend()
        raise AssertionError("backend did not become healthy")

    def stop_backend(self) -> None:
        if self.proc is not None:
            try:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=10)
            finally:
                self.proc = None
        if self._log_handle is not None:
            self._log_handle.close()
            self._log_handle = None

    def bootstrap(self) -> None:
        self._exec(
            [sys.executable, "-m", "aegis_backend.cli", "seed-nodes"], self.env
        )
        self.start_backend()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.stop_backend()
        ALL_COMMAND_OUTPUTS.extend(self.command_outputs)
        ALL_DASHBOARD_TEXTS.extend(self.dashboard_texts)
        if self.log_path.exists():
            ALL_BACKEND_LOGS.append(
                self.log_path.read_text(encoding="utf-8", errors="replace")
            )
        if self.db_path.exists():
            ALL_DATABASE_PATHS.append(self.db_path)
        if self.seed_dir.exists():
            for seed_path in self.seed_dir.glob("*.json"):
                try:
                    seed = json.loads(seed_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if isinstance(seed.get("api_key"), str):
                    ALL_SECRETS.add(seed["api_key"])
        if self.agents_root.exists():
            for identity_path in self.agents_root.glob("*/identity.json"):
                try:
                    identity = json.loads(identity_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                for key in ("api_key", "private_key_pem"):
                    if isinstance(identity.get(key), str):
                        ALL_SECRETS.add(identity[key])

    # -- agent and backend CLI helpers -----------------------------------

    def agent(
        self,
        args: list[str],
        *,
        extra_env: dict[str, str] | None = None,
        expect: int = 0,
    ) -> subprocess.CompletedProcess[str]:
        agent_env = self.env.copy()
        if extra_env:
            agent_env.update(extra_env)
        return self._exec(
            [sys.executable, "-m", "aegis_agent", *args], agent_env, expect=expect
        )

    def agent_json(
        self,
        args: list[str],
        *,
        extra_env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        result = self.agent(args, extra_env=extra_env)
        return json.loads(result.stdout)

    def seed_file(self, name: str) -> Path:
        return self.seed_dir / f"{name}.json"

    def register(self, name: str) -> None:
        self.agent(
            [
                "run",
                "--name",
                name,
                "--seed-file",
                str(self.seed_file(name)),
                "--state-root",
                str(self.agents_root),
                "--once",
                "--log-level",
                "ERROR",
            ]
        )

    def heartbeat(self, name: str) -> None:
        self.agent(
            [
                "run",
                "--name",
                name,
                "--state-root",
                str(self.agents_root),
                "--once",
                "--log-level",
                "ERROR",
            ]
        )

    def replay(self, name: str, pcap: str) -> None:
        self.agent(
            [
                "replay",
                "--name",
                name,
                "--pcap",
                str(PCAP_DIR / pcap),
                "--skip-ml",
                "--state-root",
                str(self.agents_root),
                "--log-level",
                "ERROR",
            ]
        )

    def report(self, name: str) -> None:
        self.agent(
            [
                "report",
                "--name",
                name,
                "--state-root",
                str(self.agents_root),
                "--log-level",
                "ERROR",
            ]
        )

    def sync_intel(self, name: str) -> None:
        self.agent(
            [
                "sync-intel",
                "--name",
                name,
                "--state-root",
                str(self.agents_root),
                "--log-level",
                "ERROR",
            ]
        )

    def mitigate(
        self, name: str, *, extra_env: dict[str, str] | None = None
    ) -> dict[str, Any]:
        return self.agent_json(
            [
                "mitigate",
                "--name",
                name,
                "--state-root",
                str(self.agents_root),
                "--log-level",
                "ERROR",
            ],
            extra_env=extra_env,
        )

    def show_mitigations(self, name: str) -> dict[str, Any]:
        return self.agent_json(
            [
                "show-mitigations",
                "--name",
                name,
                "--state-root",
                str(self.agents_root),
            ]
        )

    def show(self, name: str) -> tuple[dict[str, Any], str]:
        result = self.agent(
            [
                "show",
                "--name",
                name,
                "--state-root",
                str(self.agents_root),
            ]
        )
        return json.loads(result.stdout), result.stdout

    def load_agent_identity(self, name: str):
        return load_identity(self.agents_root / name / "identity.json")

    def intel_rows(self, name: str) -> dict[str, Any]:
        path = intel_db_path(self.agents_root, name)
        connection = sqlite3.connect(path, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            received = [
                dict(row)
                for row in connection.execute(
                    "SELECT report_id, origin_node_name, threat_indicator "
                    "FROM received_intelligence ORDER BY report_id"
                )
            ]
            rejected = [
                dict(row)
                for row in connection.execute(
                    "SELECT report_id, reason_code FROM rejected_reports ORDER BY report_id"
                )
            ]
        finally:
            connection.close()
        return {"received": received, "rejected": rejected}

    def sync_intel_paged(self, name: str, *, page_size: int = 1) -> dict[str, Any]:
        identity = self.load_agent_identity(name)
        client = BackendClient(self.base_url, identity.api_key, timeout=10)
        try:
            return sync_intel_lib(
                identity, client, self.agents_root, page_size=page_size
            )
        finally:
            client.close()

    def run_mitigation_flaky(self, name: str) -> dict[str, Any]:
        identity = self.load_agent_identity(name)
        inner = BackendClient(self.base_url, identity.api_key, timeout=10)
        flaky = _FlakyClient(inner)
        flaky.fail_report = True
        try:
            return run_mitigation_cycle(identity, flaky, self.agents_root)
        finally:
            flaky.close()

    def submit_pcap_report(self, origin: str, pcap: str) -> dict[str, Any]:
        before = {item["report_id"] for item in self.public_reports()}
        self.replay(origin, pcap)
        self.report(origin)
        after = self.public_reports()
        created = [item for item in after if item["report_id"] not in before]
        check(
            len(created) == 1,
            f"{pcap} produced exactly one new signed report from {origin}",
        )
        return created[0]

    def create_signed_report(self, name: str, indicator: str) -> SignedThreatReport:
        identity = self.load_agent_identity(name)
        client = BackendClient(self.base_url, identity.api_key, timeout=10)
        try:
            response = client.submit_detection(_detection_payload(indicator))
            return create_signed_threat_report(response.detection, identity)
        finally:
            client.close()

    def submit_signed_report(self, name: str, signed: SignedThreatReport):
        identity = self.load_agent_identity(name)
        client = BackendClient(self.base_url, identity.api_key, timeout=10)
        try:
            return client.submit_threat_report(signed)
        finally:
            client.close()

    # -- HTTP helpers ----------------------------------------------------

    def public_reports(self) -> list[dict[str, Any]]:
        response = httpx.get(f"{self.base_url}/api/v1/threat-reports", timeout=10.0)
        if response.status_code != 200:
            raise AssertionError(
                f"public threat report list returned {response.status_code}: "
                f"{response.text[:300]}"
            )
        return response.json()

    @property
    def operator_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {OPERATOR_TOKEN}"}

    def raw_dash(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        token: str | None = OPERATOR_TOKEN,
    ) -> httpx.Response:
        headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
        return httpx.get(
            f"{self.base_url}/api/v1/operator/dashboard{path}",
            headers=headers,
            params=params,
            timeout=10.0,
        )

    def dash(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        token: str | None = OPERATOR_TOKEN,
        expect: int = 200,
    ) -> Any:
        response = self.raw_dash(path, params, token=token)
        if response.status_code != expect:
            raise AssertionError(
                f"GET /dashboard{path} expected {expect}, got "
                f"{response.status_code}: {response.text[:500]}"
            )
        if expect != 200:
            return response
        payload = response.json()
        self.dashboard_texts.append(response.text)
        _walk_redaction(payload, path)
        return payload

    def operator_operation(self, action_id: str) -> dict[str, Any]:
        response = httpx.get(
            f"{self.base_url}/api/v1/operator/mitigation/operations/{action_id}",
            headers=self.operator_headers,
            timeout=10.0,
        )
        if response.status_code != 200:
            raise AssertionError(
                f"operator operation {action_id} returned {response.status_code}: "
                f"{response.text[:300]}"
            )
        return response.json()

    def operator_operation_post(
        self, action_id: str, command: str, body: dict[str, Any]
    ) -> httpx.Response:
        return httpx.post(
            f"{self.base_url}/api/v1/operator/mitigation/operations/{action_id}/{command}",
            headers=self.operator_headers,
            json=body,
            timeout=10.0,
        )

    def decide_approval(self, action_id: str, decision: str) -> dict[str, Any]:
        response = httpx.post(
            f"{self.base_url}/api/v1/operator/mitigation/approvals/{action_id}/decision",
            headers=self.operator_headers,
            json={"decision": decision},
            timeout=10.0,
        )
        if response.status_code != 200:
            raise AssertionError(
                f"approval decision returned {response.status_code}: {response.text[:300]}"
            )
        return response.json()

    def set_kill_switch(
        self, node_name: str, expected_version: int, enabled: bool
    ) -> dict[str, Any]:
        response = httpx.post(
            f"{self.base_url}/api/v1/operator/nodes/{node_name}/kill-switch",
            headers=self.operator_headers,
            json={"expected_version": expected_version, "enabled": enabled},
            timeout=10.0,
        )
        if response.status_code != 200:
            raise AssertionError(
                f"kill switch returned {response.status_code}: {response.text[:300]}"
            )
        return response.json()

    def db_scalar(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        connection = sqlite3.connect(self.db_path, timeout=10)
        try:
            return connection.execute(sql, params).fetchone()[0]
        finally:
            connection.close()

    def sqlite_execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        connection = sqlite3.connect(self.db_path, timeout=10)
        try:
            connection.execute(sql, params)
            connection.commit()
        finally:
            connection.close()

    def set_stale_heartbeat(self, name: str) -> None:
        engine = create_engine(f"sqlite:///{self.db_path.as_posix()}")
        try:
            with Session(engine) as session:
                node = session.scalar(select(Node).where(Node.name == name))
                if node is None:
                    raise AssertionError(f"node {name} not found for heartbeat tamper")
                node.last_heartbeat_at = utcnow() - timedelta(
                    seconds=OFFLINE_AFTER_SECONDS + 10
                )
                session.commit()
        finally:
            engine.dispose()


# ---------------------------------------------------------------------------
# Scenario A - automatic simulated mitigation
# ---------------------------------------------------------------------------


def scenario_a() -> None:
    ctx = Scenario("scenario_a")
    try:
        ctx.bootstrap()
        ctx.register("node-a")
        ctx.register("node-b")
        report = ctx.submit_pcap_report("node-b", "port-scan.pcap")
        indicator = "203.0.113.50"
        check(
            report["threat_indicator"] == indicator,
            "live PCAP replay produced the expected signed report indicator",
        )
        ctx.sync_intel("node-a")
        intel = ctx.intel_rows("node-a")
        check(
            len(intel["received"]) == 1 and intel["rejected"] == [],
            "node-a locally verified and stored the shared report",
        )

        cycle = ctx.mitigate("node-a")
        check(cycle["policy"]["mode"] == "auto", "node-a policy mode is auto")
        check(
            cycle["evaluation"]["execute_decisions"] == 1,
            "policy evaluation produced one execute decision",
        )
        check(
            cycle["operations"]["operations_registered"] == 1
            and cycle["operations"]["attempts_claimed"] == 1
            and cycle["operations"]["results_reported"] == 1,
            "orchestration registered, claimed and reported one operation",
        )
        check(
            cycle["approved_execution"]
            == {"executed": 1, "simulated_blocks_created": 1, "blocked": 0},
            "auto flow created exactly one simulated block",
        )
        check(
            cycle["total_simulated_blocks"] == 1 and cycle["audit_pending"] == 0,
            "simulated block count is one and audit outbox is flushed",
        )

        summary = ctx.show_mitigations("node-a")
        check(summary["schema_versions"] == [1, 2], "local mitigation schemas at v2")
        check(
            len(summary["actions"]) == 1
            and len(summary["simulated_blocks"]) == 1
            and len(summary["attempts"]) == 1,
            "local store has one action, one block and one attempt",
        )
        action = summary["actions"][0]
        action_id = action["action_id"]
        block = summary["simulated_blocks"][0]
        check(
            action["status"] == "executed"
            and action["threat_indicator"] == indicator
            and action["action_type"] == "simulated_block_ip",
            "local action is an executed simulated_block_ip for the indicator",
        )
        check(
            block["simulated"] is True
            and block["action_type"] == "simulated_block_ip"
            and block["threat_indicator"] == indicator,
            "local block is explicitly marked simulation-only",
        )
        check(
            summary["attempts"][0]["status"] == "succeeded"
            and summary["attempts"][0]["report_synced"] == 1
            and summary["attempts"][0]["block_id"] == block["block_id"],
            "local attempt succeeded and references the simulated block",
        )

        backend_op = ctx.operator_operation(action_id)
        check(
            backend_op["state"] == "succeeded"
            and backend_op["result_outcome"] == "succeeded"
            and backend_op["action_type"] == "simulated_block_ip",
            "backend operation persisted in succeeded state",
        )
        check(
            len(backend_op["attempts"]) == 1
            and backend_op["attempts"][0]["status"] == "succeeded"
            and backend_op["attempts"][0]["block_id"] == block["block_id"],
            "backend attempt matches the local simulated block",
        )
        check(
            [t["new_state"] for t in backend_op["transitions"]]
            == ["requested", "policy_validation", "ready", "executing", "succeeded"],
            "backend lifecycle transitions are ordered through succeeded",
        )

        overview = ctx.dash("/overview")
        summary_counts = overview["summary"]
        check(
            summary_counts["threat_reports_total"] == 1
            and summary_counts["threat_reports_verified"] == 1
            and summary_counts["detections_total"] == 1,
            "overview counts the real detection and verified threat report",
        )
        check(
            summary_counts["operations_total"] == 1
            and summary_counts["operations_succeeded"] == 1
            and summary_counts["agents_online"] == 2,
            "overview matches real operation and online agent state",
        )

        reports = ctx.dash("/threat-reports")
        check(
            reports["page"]["total"] == 1
            and reports["trusted_count"] == 1
            and reports["items"][0]["report_id"] == report["report_id"]
            and reports["items"][0]["signature_verified"] is True
            and reports["items"][0]["trusted"] is True,
            "dashboard threat report list shows the report as verified and trusted",
        )
        operations = ctx.dash("/operations")
        check(
            operations["page"]["total"] == 1
            and operations["items"][0]["state"] == "succeeded"
            and operations["state_counts"]["succeeded"] == 1,
            "dashboard operations list matches persisted lifecycle state",
        )
        analytics = ctx.dash("/analytics")
        check(
            analytics["mitigation"]["terminal_outcomes"]["succeeded"] == 1
            and analytics["mitigation"]["attempts_total"] == 1
            and analytics["mitigation"]["success_rate_percent"] == 100.0
            and analytics["recovery"]["current_recovery_required"] == 0,
            "dashboard analytics reflects one succeeded attempt with no recovery",
        )
        check(
            ctx.db_scalar("SELECT COUNT(*) FROM threat_reports") == 1
            and ctx.db_scalar("SELECT COUNT(*) FROM mitigation_operations") == 1
            and ctx.db_scalar("SELECT COUNT(*) FROM nodes") == 3,
            "SQLite persistence matches dashboard counts (reports, operations, nodes)",
        )

        # Literal search escaping on live data.
        check(
            ctx.dash("/operations", {"search": "%"})["page"]["total"] == 0
            and ctx.dash("/threat-reports", {"search": "node_a"})["page"]["total"]
            == 0
            and ctx.dash("/threat-reports", {"search": "node-b"})["page"]["total"]
            == 1,
            "dashboard search treats % and _ literally and still matches real text",
        )

        second = ctx.mitigate("node-a")
        check(
            second["operations"]["operations_registered"] == 0
            and second["operations"]["attempts_claimed"] == 0
            and second["total_simulated_blocks"] == 1,
            "second mitigation cycle is fully idempotent",
        )
        check(
            len(ctx.operator_operation(action_id)["attempts"]) == 1
            and ctx.dash("/operations")["page"]["total"] == 1,
            "idempotent repeat did not duplicate backend attempts or dashboard rows",
        )
    finally:
        ctx.close()


# ---------------------------------------------------------------------------
# Scenario B - approval-required flow
# ---------------------------------------------------------------------------


def scenario_b() -> None:
    ctx = Scenario("scenario_b")
    try:
        ctx.bootstrap()
        ctx.register("node-c")
        ctx.register("node-b")
        ctx.submit_pcap_report("node-b", "syn-scan.pcap")
        indicator = "203.0.113.60"
        ctx.sync_intel("node-c")

        pending = ctx.mitigate("node-c")
        check(
            pending["policy"]["mode"] == "approval"
            and pending["evaluation"]["approval_required_decisions"] == 1
            and pending["evaluation"]["pending_approvals_created"] == 1,
            "approval-mode agent evaluated locally into one pending approval",
        )
        check(
            pending["approvals"]["submitted"] == 1
            and pending["operations"]["attempts_claimed"] == 0
            and pending["approved_execution"]
            == {"executed": 0, "simulated_blocks_created": 0, "blocked": 0}
            and pending["total_simulated_blocks"] == 0,
            "pending approval did not execute or create a simulated block",
        )
        summary = ctx.show_mitigations("node-c")
        action_id = summary["actions"][0]["action_id"]
        check(
            summary["actions"][0]["status"] == "pending_approval"
            and summary["simulated_blocks"] == [],
            "local action waits in pending_approval without a local block",
        )
        check(
            ctx.operator_operation(action_id)["state"] == "awaiting_approval",
            "backend operation awaits operator approval",
        )

        approvals = ctx.dash("/approvals")
        check(
            approvals["page"]["total"] == 1
            and approvals["status_counts"]["pending"] == 1
            and approvals["items"][0]["action_id"] == action_id
            and approvals["items"][0]["node_name"] == "node-c"
            and approvals["items"][0]["threat_indicator"] == indicator,
            "dashboard approvals lists the pending node-c request",
        )
        check(
            ctx.dash("/operations", {"state": "awaiting_approval"})["page"]["total"]
            == 1
            and ctx.dash("/overview")["summary"]["approvals_pending"] == 1,
            "dashboard operations and overview reflect pending approval",
        )
        check(
            ctx.dash("/approvals", {"search": "%"})["page"]["total"] == 0
            and ctx.dash("/approvals", {"search": "node_c"})["page"]["total"] == 0
            and ctx.dash("/approvals", {"search": "node-c"})["page"]["total"] == 1,
            "approval search escapes wildcards and matches literal node name",
        )

        decision = ctx.decide_approval(action_id, "approve")
        check(
            decision["approval"]["status"] == "approved"
            and decision["approval"]["decided_by"] == "operator",
            "operator approval decision is recorded with operator identity",
        )

        executed = ctx.mitigate("node-c")
        check(
            executed["approvals"]["approved"] == 1
            and executed["operations"]["attempts_claimed"] == 1
            and executed["approved_execution"]
            == {"executed": 1, "simulated_blocks_created": 1, "blocked": 0},
            "agent executed the approved simulated block exactly once",
        )
        summary = ctx.show_mitigations("node-c")
        check(
            summary["actions"][0]["status"] == "executed"
            and len(summary["simulated_blocks"]) == 1
            and summary["attempts"][0]["status"] == "succeeded",
            "local state shows executed action with succeeded attempt",
        )
        check(
            ctx.operator_operation(action_id)["state"] == "succeeded",
            "backend operation succeeded after approval",
        )
        approvals_after = ctx.dash("/approvals")
        operations_after = ctx.dash("/operations")
        check(
            approvals_after["status_counts"]["pending"] == 0
            and approvals_after["status_counts"]["approved"] == 1
            and operations_after["page"]["total"] == 1
            and operations_after["items"][0]["state"] == "succeeded"
            and ctx.dash("/overview")["summary"]["operations_succeeded"] == 1,
            "dashboard reflects approved and succeeded state without fabrication",
        )

        repeat = ctx.mitigate("node-c")
        check(
            repeat["approved_execution"]["executed"] == 0
            and repeat["total_simulated_blocks"] == 1
            and ctx.dash("/approvals")["page"]["total"] == 1,
            "post-approval repeat neither re-executes nor creates a second approval",
        )
    finally:
        ctx.close()


# ---------------------------------------------------------------------------
# Scenario C - multi-agent sharing, self-exclusion, pagination
# ---------------------------------------------------------------------------


def scenario_c() -> None:
    ctx = Scenario("scenario_c")
    try:
        ctx.bootstrap()
        for name in ("node-a", "node-b", "node-c"):
            ctx.register(name)
        report_b = ctx.submit_pcap_report("node-b", "port-scan.pcap")
        report_c = ctx.submit_pcap_report("node-c", "syn-scan.pcap")

        synced_a = ctx.sync_intel_paged("node-a", page_size=1)
        check(
            synced_a == {"pages": 2, "received": 2, "rejected": 0, "complete": True},
            "node-a paged through two reports one at a time",
        )
        intel_a = ctx.intel_rows("node-a")
        check(
            {row["threat_indicator"] for row in intel_a["received"]}
            == {"203.0.113.50", "203.0.113.60"}
            and intel_a["rejected"] == [],
            "node-a independently verified both reports into local intel",
        )

        synced_b = ctx.sync_intel_paged("node-b", page_size=1)
        intel_b = ctx.intel_rows("node-b")
        check(
            synced_b["received"] == 1
            and [row["report_id"] for row in intel_b["received"]]
            == [report_c["report_id"]],
            "server-side self-exclusion gives node-b only node-c's report",
        )
        synced_c = ctx.sync_intel_paged("node-c", page_size=1)
        intel_c = ctx.intel_rows("node-c")
        check(
            synced_c["received"] == 1
            and [row["report_id"] for row in intel_c["received"]]
            == [report_b["report_id"]],
            "server-side self-exclusion gives node-c only node-b's report",
        )

        for name in ("node-a", "node-b", "node-c"):
            again = ctx.sync_intel_paged(name, page_size=1)
            check(
                again == {"pages": 0, "received": 0, "rejected": 0, "complete": True},
                f"{name} durable cursor makes re-sync a no-op",
            )
        check(
            len(ctx.intel_rows("node-a")["received"]) == 2,
            "re-sync did not duplicate node-a local intelligence rows",
        )

        reports = ctx.dash("/threat-reports")
        check(
            reports["page"]["total"] == 2
            and {item["origin_node_name"] for item in reports["items"]}
            == {"node-b", "node-c"}
            and {item["threat_indicator"] for item in reports["items"]}
            == {"203.0.113.50", "203.0.113.60"}
            and all(item["signature_verified"] for item in reports["items"])
            and all(item["trusted"] for item in reports["items"]),
            "dashboard lists both independently verified reports from two agents",
        )
        by_node = ctx.dash("/threat-reports", {"node": "node-b"})
        searched = ctx.dash("/threat-reports", {"search": "203.0.113.60"})
        check(
            by_node["page"]["total"] == 1
            and by_node["items"][0]["report_id"] == report_b["report_id"]
            and searched["page"]["total"] == 1
            and searched["items"][0]["origin_node_name"] == "node-c",
            "dashboard node filter and indicator search match real reports",
        )
        check(
            ctx.dash("/overview")["summary"]["agents_online"] == 3,
            "overview counts all three online agents",
        )
    finally:
        ctx.close()


# ---------------------------------------------------------------------------
# Scenario D - invalid signatures and tampered reports
# ---------------------------------------------------------------------------


def scenario_d() -> None:
    ctx = Scenario("scenario_d")
    try:
        ctx.bootstrap()
        for name in ("node-a", "node-b", "node-c"):
            ctx.register(name)

        # 1) A report signed by the wrong key is rejected at ingest and not stored.
        signed = ctx.create_signed_report("node-b", "203.0.113.70")
        wrong_private = generate_ed25519_private_key()
        payload = ThreatReportPayload.model_validate(
            {
                name: getattr(signed, name)
                for name in ThreatReportPayload.model_fields
            }
        )
        forged = signed.model_dump(mode="json")
        forged["signature"] = sign_threat_payload(wrong_private, payload).signature
        forged_report = SignedThreatReport.model_validate(forged)
        try:
            ctx.submit_signed_report("node-b", forged_report)
        except BackendHTTPError as exc:
            check(
                exc.status_code == 422 and exc.code == "invalid_signature",
                "backend rejects a report signed by the wrong key with 422 invalid_signature",
            )
        else:  # pragma: no cover - defensive
            raise AssertionError("forged report was unexpectedly accepted")

        check(
            ctx.dash("/threat-reports")["page"]["total"] == 0,
            "rejected forged report was never persisted",
        )

        # 2) Valid reports are stored, then altered directly in SQLite.
        valid_b = ctx.create_signed_report("node-b", "203.0.113.71")
        stored_b = ctx.submit_signed_report("node-b", valid_b).report
        valid_c = ctx.create_signed_report("node-c", "203.0.113.72")
        stored_c = ctx.submit_signed_report("node-c", valid_c).report

        row = ctx.db_scalar(
            "SELECT signature FROM threat_reports WHERE origin_node_name = ? "
            "AND threat_indicator = ?",
            ("node-b", "203.0.113.71"),
        )
        altered = row[:-1] + ("A" if row[-1] != "A" else "B")
        ctx.sqlite_execute(
            "UPDATE threat_reports SET signature = ? WHERE origin_node_name = ? "
            "AND threat_indicator = ?",
            (altered, "node-b", "203.0.113.71"),
        )
        ctx.sqlite_execute(
            "UPDATE threat_reports SET title = ? WHERE origin_node_name = ? "
            "AND threat_indicator = ?",
            ("Tampered title", "node-c", "203.0.113.72"),
        )

        ctx.sync_intel("node-a")
        intel = ctx.intel_rows("node-a")
        reasons = {item["report_id"]: item["reason_code"] for item in intel["rejected"]}
        check(
            intel["received"] == []
            and reasons
            == {
                str(stored_b.report_id): "invalid_signature",
                str(stored_c.report_id): "payload_hash_mismatch",
            },
            "agent quarantines tampered signature and tampered payload with distinct reasons",
        )

        detail_b = ctx.dash(f"/threat-reports/{stored_b.report_id}")
        detail_c = ctx.dash(f"/threat-reports/{stored_c.report_id}")
        listing = ctx.dash("/threat-reports")
        check(
            detail_b["signature_verified"] is False
            and detail_b["trusted"] is False
            and detail_c["signature_verified"] is False
            and detail_c["trusted"] is False
            and listing["page"]["total"] == 2
            and listing["trusted_count"] == 0,
            "dashboard live verification marks both tampered stored reports untrusted",
        )

        cycle = ctx.mitigate("node-a")
        check(
            cycle["total_simulated_blocks"] == 0
            and cycle["operations"]["operations_registered"] == 0
            and ctx.dash("/operations")["page"]["total"] == 0,
            "no mitigation occurs from rejected or quarantined intelligence",
        )
    finally:
        ctx.close()


# ---------------------------------------------------------------------------
# Scenario E - kill switch
# ---------------------------------------------------------------------------


def scenario_e() -> None:
    ctx = Scenario("scenario_e")
    try:
        ctx.bootstrap()
        ctx.register("node-a")
        ctx.register("node-b")
        ctx.submit_pcap_report("node-b", "ssh-bruteforce.pcap")
        indicator = "203.0.113.70"
        ctx.sync_intel("node-a")

        enabled = ctx.set_kill_switch("node-a", 1, True)
        check(
            enabled["kill_switch"] is True and enabled["version"] == 2,
            "operator enabled kill switch at policy version 2",
        )

        blocked = ctx.mitigate("node-a")
        check(
            blocked["policy"]["kill_switch"] is True
            and blocked["evaluation"]["no_action"] == 1
            and blocked["evaluation"]["execute_decisions"] == 0
            and blocked["evaluation"]["actions_created"] == 0,
            "kill switch made policy evaluation produce no_action",
        )
        check(
            blocked["operations"]["operations_registered"] == 0
            and blocked["operations"]["attempts_claimed"] == 0
            and blocked["approved_execution"]
            == {"executed": 0, "simulated_blocks_created": 0, "blocked": 0}
            and blocked["total_simulated_blocks"] == 0,
            "kill switch prevented any operation or simulated block",
        )
        summary = ctx.show_mitigations("node-a")
        check(
            summary["actions"] == []
            and summary["simulated_blocks"] == []
            and summary["decisions"][0]["outcome"] == "no_action"
            and summary["decisions"][0]["reason_code"] == "kill_switch"
            and summary["decisions"][0]["policy_version"] == 2,
            "local evidence records kill_switch no_action at the new version",
        )

        policy = ctx.dash("/policy")
        nodes = {node["name"]: node for node in policy["nodes"]}
        check(
            policy["kill_switch_enabled_count"] == 1
            and nodes["node-a"]["kill_switch"] is True
            and nodes["node-a"]["policy_version"] == 2
            and ctx.dash("/operations")["page"]["total"] == 0
            and ctx.dash("/overview")["summary"]["kill_switches_enabled"] == 1,
            "dashboard policy and overview reflect enabled kill switch",
        )

        disabled = ctx.set_kill_switch("node-a", 2, False)
        check(
            disabled["kill_switch"] is False and disabled["version"] == 3,
            "operator disabled kill switch at policy version 3",
        )
        resumed = ctx.mitigate("node-a")
        check(
            resumed["policy"]["kill_switch"] is False
            and resumed["operations"]["attempts_claimed"] == 1
            and resumed["approved_execution"]
            == {"executed": 1, "simulated_blocks_created": 1, "blocked": 0}
            and resumed["total_simulated_blocks"] == 1,
            "execution resumed after kill switch disable",
        )
        summary = ctx.show_mitigations("node-a")
        check(
            len(summary["actions"]) == 1
            and summary["actions"][0]["status"] == "executed"
            and summary["actions"][0]["threat_indicator"] == indicator
            and ctx.dash("/policy")["kill_switch_enabled_count"] == 0
            and ctx.dash("/operations")["items"][0]["state"] == "succeeded",
            "resumed action is succeeded locally and on the dashboard",
        )
    finally:
        ctx.close()


# ---------------------------------------------------------------------------
# Scenario F - duplicates and idempotency
# ---------------------------------------------------------------------------


def scenario_f() -> None:
    ctx = Scenario("scenario_f")
    try:
        ctx.bootstrap()
        ctx.register("node-a")
        ctx.register("node-b")
        ctx.register("node-c")
        indicator = "203.0.113.50"

        signed = ctx.create_signed_report("node-b", indicator)
        first = ctx.submit_signed_report("node-b", signed)
        replay = ctx.submit_signed_report("node-b", signed)
        check(
            first.duplicate is False
            and replay.duplicate is True
            and replay.report.report_id == first.report.report_id,
            "exact signed report replay is acknowledged as duplicate without a new row",
        )

        # A second origin reports the same indicator through the real pcap CLI.
        ctx.submit_pcap_report("node-c", "port-scan.pcap")
        ctx.sync_intel("node-a")
        intel = ctx.intel_rows("node-a")
        check(
            len(intel["received"]) == 2 and intel["rejected"] == [],
            "receiver stored two signed reports for the same indicator",
        )

        cycle = ctx.mitigate("node-a")
        check(
            cycle["evaluation"]["execute_decisions"] == 1
            and cycle["evaluation"]["duplicate_suppressed"] == 1
            and cycle["evaluation"]["actions_created"] == 1
            and cycle["operations"]["operations_registered"] == 1
            and cycle["operations"]["attempts_claimed"] == 1
            and cycle["approved_execution"]
            == {"executed": 1, "simulated_blocks_created": 1, "blocked": 0}
            and cycle["total_simulated_blocks"] == 1,
            "duplicate indicator produced one action and one simulated block",
        )
        summary = ctx.show_mitigations("node-a")
        check(
            len(summary["actions"]) == 1
            and len(summary["simulated_blocks"]) == 1
            and len(summary["attempts"]) == 1
            and sorted(d["outcome"] for d in summary["decisions"])
            == ["execute", "no_action"]
            and any(
                d["reason_code"] == "duplicate_action" for d in summary["decisions"]
            ),
            "local decisions show one execute and one duplicate_action suppression",
        )

        again = ctx.mitigate("node-a")
        check(
            again["operations"]["operations_registered"] == 0
            and again["operations"]["attempts_claimed"] == 0
            and again["approved_execution"]["executed"] == 0
            and again["total_simulated_blocks"] == 1,
            "repeat mitigation cycle did not duplicate actions or blocks",
        )
        # Same cursor state: a further sync is a no-op.
        ctx.sync_intel("node-a")
        check(
            len(ctx.intel_rows("node-a")["received"]) == 2,
            "repeat intelligence sync is idempotent",
        )
        operations = ctx.dash("/operations")
        check(
            operations["page"]["total"] == 1
            and operations["state_counts"]["succeeded"] == 1
            and ctx.dash("/threat-reports")["page"]["total"] == 2
            and ctx.dash("/analytics")["mitigation"]["attempts_total"] == 1,
            "dashboard shows one operation, two reports and one attempt",
        )
    finally:
        ctx.close()


# ---------------------------------------------------------------------------
# Scenario G - agent disconnection and stale heartbeat
# ---------------------------------------------------------------------------


def scenario_g() -> None:
    ctx = Scenario("scenario_g")
    try:
        ctx.bootstrap()
        ctx.register("node-a")
        ctx.register("node-b")
        ctx.submit_pcap_report("node-b", "high-connection-rate.pcap")
        indicator = "203.0.113.80"
        ctx.sync_intel("node-a")

        first = ctx.run_mitigation_flaky("node-a")
        check(
            first["operations"]["sync_error_type"] == "TransientBackendError"
            and first["approved_execution"]["executed"] == 1
            and first["total_simulated_blocks"] == 1,
            "transport failure after local execution left backend result unsynced",
        )
        summary = ctx.show_mitigations("node-a")
        action_id = summary["actions"][0]["action_id"]
        block_id = summary["simulated_blocks"][0]["block_id"]
        check(
            summary["attempts"][0]["status"] == "succeeded"
            and summary["attempts"][0]["report_synced"] == 0,
            "local store retains succeeded attempt pending report synchronization",
        )
        backend_op = ctx.operator_operation(action_id)
        check(
            backend_op["state"] == "executing"
            and backend_op["attempts"][0]["status"] == "claimed",
            "backend still shows the operation executing with a claimed attempt",
        )
        overview = ctx.dash("/overview")
        check(
            overview["summary"]["operations_executing"] == 1
            and overview["summary"]["operations_succeeded"] == 0,
            "dashboard reports the real in-flight operation state",
        )

        ctx.set_stale_heartbeat("node-a")
        offline = ctx.dash("/agents", {"status": "offline"})
        records = {
            item["name"]: item
            for item in ctx.dash("/agents", {"limit": 200})["items"]
        }
        check(
            "node-a" in {item["name"] for item in offline["items"]}
            and records["node-a"]["status"] == "offline"
            and records["node-a"]["communication_status"] == "disconnected",
            "stale heartbeat is surfaced as offline and disconnected",
        )
        disconnected = ctx.dash(
            "/activity", {"category": "agents", "action": "node.disconnected"}
        )
        check(
            any(
                item["node_name"] == "node-a" and item["derived"] is True
                for item in disconnected["items"]
            ),
            "dashboard derives a node.disconnected activity event from stale heartbeat",
        )

        ctx.heartbeat("node-a")
        online = ctx.dash("/agents", {"status": "online"})
        check(
            "node-a" in {item["name"] for item in online["items"]},
            "fresh heartbeat reconnected node-a in dashboard state",
        )

        second = ctx.mitigate("node-a")
        check(
            second["operations"]["sync_error"] is None
            and second["operations"]["results_reported"] == 1
            and second["operations"]["attempts_claimed"] == 0
            and second["approved_execution"]["executed"] == 0
            and second["total_simulated_blocks"] == 1,
            "healthy cycle reported the persisted local block without re-executing",
        )
        summary = ctx.show_mitigations("node-a")
        check(
            len(summary["attempts"]) == 1
            and len(summary["simulated_blocks"]) == 1
            and summary["attempts"][0]["report_synced"] == 1,
            "local attempt is marked report_synced once without duplication",
        )
        backend_op = ctx.operator_operation(action_id)
        check(
            backend_op["state"] == "succeeded"
            and len(backend_op["attempts"]) == 1
            and backend_op["attempts"][0]["status"] == "succeeded"
            and backend_op["attempts"][0]["block_id"] == block_id,
            "backend reconciled the original attempt and block id",
        )
        overview = ctx.dash("/overview")
        check(
            overview["summary"]["operations_executing"] == 0
            and overview["summary"]["operations_succeeded"] == 1
            and ctx.dash("/analytics")["mitigation"]["attempts_total"] == 1,
            "dashboard and analytics match reconciled backend state",
        )

        third = ctx.mitigate("node-a")
        check(
            third["operations"]["results_reported"] == 0
            and third["total_simulated_blocks"] == 1
            and ctx.operator_operation(action_id)["threat_indicator"] == indicator,
            "subsequent cycle neither re-reports nor duplicates the operation",
        )
    finally:
        ctx.close()


# ---------------------------------------------------------------------------
# Scenario H - backend restart and reconciliation
# ---------------------------------------------------------------------------


def scenario_h() -> None:
    ctx = Scenario("scenario_h")
    try:
        ctx.bootstrap()
        ctx.register("node-a")
        ctx.register("node-b")
        ctx.submit_pcap_report("node-b", "port-scan.pcap")
        ctx.sync_intel("node-a")

        first = ctx.run_mitigation_flaky("node-a")
        check(
            first["operations"]["sync_error_type"] == "TransientBackendError"
            and first["approved_execution"]["executed"] == 1,
            "operation executed locally before backend result was lost",
        )
        summary = ctx.show_mitigations("node-a")
        action_id = summary["actions"][0]["action_id"]
        block_id = summary["simulated_blocks"][0]["block_id"]
        check(
            ctx.operator_operation(action_id)["state"] == "executing",
            "pre-restart backend shows the operation executing",
        )

        ctx.stop_backend()
        ctx.start_backend()

        recovered = ctx.operator_operation(action_id)
        check(
            recovered["state"] == "recovery_required"
            and recovered["result_outcome"] is None
            and recovered["observed_state"] is None
            and recovered["permitted_recovery_actions"] == ["mark_failed", "cancel"],
            "restart moved interrupted executing operation to recovery_required",
        )
        check(
            recovered["attempts"][0]["status"] == "uncertain"
            and recovered["attempts"][0]["failure_code"] == "backend_restart"
            and recovered["transitions"][-1]["reason_code"] == "backend_restart",
            "restart marked the claimed attempt uncertain with backend_restart reason",
        )
        check(
            ctx.dash("/overview")["summary"]["operations_recovery_required"] == 1,
            "dashboard surfaces one recovery_required operation after restart",
        )

        evidence = ctx.mitigate("node-a")
        check(
            evidence["operations"]["sync_error"] is None
            and evidence["operations"]["attempts_claimed"] == 0
            and evidence["operations"]["results_reported"] == 1
            and evidence["approved_execution"]["simulated_blocks_created"] == 0
            and evidence["total_simulated_blocks"] == 1,
            "restarted agent reported persisted local block as evidence only",
        )
        observed = ctx.operator_operation(action_id)
        check(
            observed["state"] == "recovery_required"
            and observed["observed_state"] == "succeeded"
            and observed["observed_block_id"] == block_id
            and observed["permitted_recovery_actions"]
            == ["confirm_succeeded", "cancel"],
            "backend records observed local success and narrows recovery actions",
        )
        dashboard_detail = ctx.dash(f"/operations/{action_id}")
        check(
            dashboard_detail["state"] == "recovery_required"
            and dashboard_detail["observed_state"] == "succeeded"
            and dashboard_detail["permitted_recovery_actions"]
            == ["confirm_succeeded", "cancel"],
            "dashboard operation detail matches reconciled evidence",
        )

        denied = ctx.operator_operation_post(
            action_id, "recovery-decision", {"decision": "mark_failed"}
        )
        check(
            denied.status_code == 409
            and denied.json()["error"]["code"] == "recovery_action_not_permitted",
            "mark_failed is refused once local evidence proves success",
        )

        confirmed = ctx.operator_operation_post(
            action_id,
            "recovery-decision",
            {"decision": "confirm_succeeded", "reason": "local simulated block verified"},
        )
        check(
            confirmed.status_code == 200
            and confirmed.json()["operation"]["state"] == "recovered",
            "operator confirm_succeeded settled the operation as recovered",
        )
        final_op = ctx.operator_operation(action_id)
        check(
            final_op["state"] == "recovered"
            and final_op["result_outcome"] == "succeeded"
            and final_op["attempts"][0]["status"] == "succeeded"
            and final_op["attempts"][0]["block_id"] == block_id,
            "final operation state is recovered with succeeded attempt and block id",
        )
        analytics = ctx.dash("/analytics")
        check(
            analytics["mitigation"]["terminal_outcomes"]["recovered"] == 1
            and analytics["mitigation"]["terminal_outcomes"]["succeeded"] == 0
            and analytics["recovery"]["recovered_total"] == 1
            and analytics["recovery"]["current_recovery_required"] == 0,
            "analytics distinguishes recovered outcome from fresh success",
        )

        final_cycle = ctx.mitigate("node-a")
        check(
            final_cycle["operations"]["attempts_claimed"] == 0
            and final_cycle["total_simulated_blocks"] == 1,
            "post-recovery cycle did not re-execute the recovered operation",
        )
        summary = ctx.show_mitigations("node-a")
        check(
            len(summary["simulated_blocks"]) == 1
            and len(summary["attempts"]) == 1
            and summary["operations"][0]["state"] == "recovered",
            "local state reflects one block, one attempt and recovered operation",
        )
    finally:
        ctx.close()


# ---------------------------------------------------------------------------
# Scenario I - uncertain execution and operator reconciliation
# ---------------------------------------------------------------------------


def scenario_i() -> None:
    ctx = Scenario("scenario_i")
    uncertain_env = {
        "AEGIS_SIMULATED_FAILURE_CLASS": "uncertain",
        "AEGIS_SIMULATED_FAILURE_CODE": "simulated_uncertain_outcome",
    }
    try:
        ctx.bootstrap()
        ctx.register("node-a")
        ctx.register("node-b")
        ctx.submit_pcap_report("node-b", "port-scan.pcap")
        first_indicator = "203.0.113.50"
        second_indicator = "203.0.113.60"
        ctx.sync_intel("node-a")

        uncertain = ctx.mitigate("node-a", extra_env=uncertain_env)
        check(
            uncertain["operations"]["results_reported"] == 1
            and uncertain["approved_execution"]["executed"] == 0
            and uncertain["total_simulated_blocks"] == 0,
            "simulated uncertain outcome reported without executing a block",
        )
        summary = ctx.show_mitigations("node-a")
        first_action_id = summary["actions"][0]["action_id"]
        check(
            summary["attempts"][0]["status"] == "uncertain"
            and summary["simulated_blocks"] == [],
            "local store records uncertain attempt with no simulated block",
        )
        backend_op = ctx.operator_operation(first_action_id)
        check(
            backend_op["state"] == "recovery_required"
            and backend_op["observed_state"] == "uncertain"
            and backend_op["permitted_recovery_actions"] == ["mark_failed", "cancel"],
            "backend moves uncertain attempt to recovery_required",
        )
        overview = ctx.dash("/overview")
        check(
            overview["summary"]["operations_recovery_required"] == 1
            and any(
                alert["kind"] == "recovery_required" for alert in overview["alerts"]
            ),
            "overview raises recovery alert for uncertain operation",
        )
        operations = ctx.dash("/operations", {"state": "recovery_required"})
        check(
            operations["page"]["total"] == 1
            and operations["items"][0]["action_id"] == first_action_id
            and operations["items"][0]["permitted_recovery_actions"]
            == ["mark_failed", "cancel"],
            "dashboard recovery filter returns the uncertain operation",
        )

        # Fault cleared: healthy cycle reconciles concrete local evidence.
        reconcile = ctx.mitigate("node-a")
        check(
            reconcile["operations"]["reconciled"] == 1
            and reconcile["approved_execution"]["executed"] == 0
            and reconcile["total_simulated_blocks"] == 0,
            "healthy cycle reconciled local evidence as not executed",
        )
        backend_op = ctx.operator_operation(first_action_id)
        check(
            backend_op["state"] == "recovery_required"
            and backend_op["observed_state"] == "not_executed"
            and backend_op["permitted_recovery_actions"]
            == ["requeue", "mark_failed", "cancel"],
            "backend permits requeue, mark_failed or cancel after evidence",
        )

        # Operator requeues -> next cycle executes exactly once.
        requeue = ctx.operator_operation_post(
            first_action_id,
            "recovery-decision",
            {"decision": "requeue", "reason": "safe to retry"},
        )
        check(
            requeue.status_code == 200
            and requeue.json()["operation"]["state"] == "ready",
            "operator requeue moved operation back to ready",
        )
        recovered_cycle = ctx.mitigate("node-a")
        check(
            recovered_cycle["operations"]["attempts_claimed"] == 1
            and recovered_cycle["approved_execution"]["executed"] == 1
            and recovered_cycle["total_simulated_blocks"] == 1,
            "requeued operation executed once on the following cycle",
        )
        final_op = ctx.operator_operation(first_action_id)
        check(
            final_op["state"] == "succeeded"
            and [attempt["status"] for attempt in final_op["attempts"]]
            == ["uncertain", "succeeded"]
            and [attempt["attempt_number"] for attempt in final_op["attempts"]]
            == [1, 2],
            "backend shows ordered uncertain then succeeded attempts",
        )
        check(
            ctx.dash("/analytics")["recovery"]["current_recovery_required"] == 0,
            "dashboard shows zero current recovery-required operations after requeue",
        )

        # Second indicator: uncertain -> reconcile -> operator mark_failed.
        ctx.submit_pcap_report("node-b", "syn-scan.pcap")
        ctx.sync_intel("node-a")
        check(
            len(ctx.intel_rows("node-a")["received"]) == 2,
            "node-a received the second signed report",
        )
        second_uncertain = ctx.mitigate("node-a", extra_env=uncertain_env)
        check(
            second_uncertain["total_simulated_blocks"] == 1
            and second_uncertain["approved_execution"]["executed"] == 0,
            "second uncertain indicator created no additional simulated block",
        )
        summary = ctx.show_mitigations("node-a")
        second_action = next(
            item
            for item in summary["actions"]
            if item["threat_indicator"] == second_indicator
        )
        second_action_id = second_action["action_id"]
        check(
            ctx.operator_operation(second_action_id)["state"] == "recovery_required",
            "second operation entered recovery_required",
        )
        second_reconcile = ctx.mitigate("node-a")
        check(
            second_reconcile["operations"]["reconciled"] == 1
            and second_reconcile["total_simulated_blocks"] == 1,
            "second healthy cycle reconciled evidence without execution",
        )
        mark_failed = ctx.operator_operation_post(
            second_action_id,
            "recovery-decision",
            {"decision": "mark_failed", "reason": "operator confirmed no execution"},
        )
        check(
            mark_failed.status_code == 200
            and mark_failed.json()["operation"]["state"] == "failed"
            and mark_failed.json()["operation"]["result_outcome"] == "failed",
            "operator mark_failed settled the second operation as failed",
        )
        settled = ctx.operator_operation(second_action_id)
        check(
            settled["state"] == "failed"
            and settled["permitted_recovery_actions"] == []
            and len(settled["attempts"]) == 1,
            "failed operation has no remaining recovery actions",
        )
        check(
            ctx.dash("/operations", {"state": "failed"})["page"]["total"] == 1
            and ctx.dash("/operations", {"state": "failed"})["items"][0]["action_id"]
            == second_action_id,
            "dashboard failed filter includes the settled operation",
        )

        after = ctx.mitigate("node-a")
        check(
            after["operations"]["attempts_claimed"] == 0
            and after["total_simulated_blocks"] == 1,
            "post-settlement cycle did not re-execute or duplicate blocks",
        )
        analytics = ctx.dash("/analytics")
        terminal = analytics["mitigation"]["terminal_outcomes"]
        check(
            terminal["succeeded"] == 1
            and terminal["failed"] == 1
            and terminal["recovered"] == 0
            and terminal["cancelled"] == 0
            and terminal["rejected"] == 0
            and analytics["recovery"]["current_recovery_required"] == 0,
            "analytics shows one succeeded and one failed terminal outcome",
        )
        overview = ctx.dash("/overview")
        check(
            overview["summary"]["operations_total"] == 2
            and overview["summary"]["operations_succeeded"] == 1
            and overview["summary"]["operations_failed"] == 1,
            "overview totals match real operator-settled operations",
        )
    finally:
        ctx.close()


# ---------------------------------------------------------------------------
# Live adversarial checks
# ---------------------------------------------------------------------------


def scenario_adversarial() -> None:
    ctx = Scenario("adversarial")
    try:
        ctx.bootstrap()

        # Static SPA serving and client-side deep links.
        index = httpx.get(f"{ctx.base_url}/", timeout=10.0)
        check(
            index.status_code == 200
            and '<div id="root"></div>' in index.text
            and "AegisMesh" in index.text,
            "built dashboard index is served at /",
        )
        match = re.search(r'src="(/assets/[^"]+\.js)"', index.text)
        check(match is not None, "index references a hashed JS bundle asset")
        asset = httpx.get(f"{ctx.base_url}{match.group(1)}", timeout=10.0)
        check(
            asset.status_code == 200
            and "javascript" in asset.headers.get("content-type", "")
            and len(asset.text) > 10_000
            and "AegisMesh" in asset.text,
            "hashed JS bundle is served with JavaScript content type",
        )
        deep = httpx.get(f"{ctx.base_url}/agents/node-a", timeout=10.0)
        check(
            deep.status_code == 200 and '<div id="root"></div>' in deep.text,
            "client-side deep link falls back to SPA index",
        )
        missing = httpx.get(f"{ctx.base_url}/assets/not-a-real-file.js", timeout=10.0)
        check(missing.status_code == 404, "missing static asset returns 404")
        unknown_api = httpx.get(f"{ctx.base_url}/api/v1/does-not-exist", timeout=10.0)
        check(
            unknown_api.status_code == 404 and "<div" not in unknown_api.text,
            "unknown API path keeps JSON 404 and is not rewritten to SPA",
        )

        # Dashboard and operator authentication boundaries.
        for path in DASHBOARD_PATHS:
            unauthorized = ctx.raw_dash(path, token=None)
            check(
                unauthorized.status_code == 401
                and unauthorized.headers.get("content-type", "").startswith(
                    "application/json"
                )
                and OPERATOR_TOKEN not in unauthorized.text,
                f"dashboard {path} rejects missing token with JSON 401",
            )
        wrong = ctx.raw_dash("/overview", token="wrong-token")
        check(wrong.status_code == 401, "dashboard rejects wrong operator token")
        operator_unauth = httpx.get(
            f"{ctx.base_url}/api/v1/operator/mitigation/operations", timeout=10.0
        )
        check(
            operator_unauth.status_code == 401,
            "operator mutation/read API rejects missing operator token",
        )

        # Seed a little real state for search/redaction checks.
        ctx.register("node-a")
        ctx.register("node-b")
        ctx.submit_pcap_report("node-b", "port-scan.pcap")

        agents = ctx.dash("/agents", {"limit": 200})
        check(
            agents["page"]["total"] == 3
            and ctx.dash("/agents", {"status": "online"})["page"]["total"] == 2
            and ctx.dash("/agents", {"search": "%"})["page"]["total"] == 0
            and ctx.dash("/agents", {"search": "_"})["page"]["total"] == 0
            and ctx.dash("/agents", {"search": "node_a"})["page"]["total"] == 0
            and ctx.dash("/agents", {"search": "node-a"})["page"]["total"] == 1,
            "agent search escapes LIKE wildcards while matching literal text",
        )
        check(
            ctx.dash("/threat-reports", {"search": "%"})["page"]["total"] == 0
            and ctx.dash("/threat-reports", {"search": "203.0.113_50"})["page"][
                "total"
            ]
            == 0
            and ctx.dash("/threat-reports", {"search": "203.0.113.50"})["page"][
                "total"
            ]
            == 1
            and ctx.dash("/threat-reports", {"search": "port_scan"})["page"][
                "total"
            ]
            == 1
            and ctx.dash("/activity", {"search": "%"})["page"]["total"] == 0
            and ctx.dash("/activity", {"search": "node_a"})["page"]["total"] == 0,
            "threat report and activity search escape wildcards",
        )

        # Oversized body is rejected fail-closed before mutation.
        huge = b'{"padding":"' + (b"A" * (MAX_REQUEST_BODY_BYTES + 1024)) + b'"}'
        oversized = httpx.post(
            f"{ctx.base_url}/api/v1/operator/nodes/node-a/kill-switch",
            headers=ctx.operator_headers,
            content=huge,
            timeout=15.0,
        )
        check(
            oversized.status_code == 413
            and oversized.json()["error"]["code"] == "request_body_too_large",
            "oversized request body returns 413 request_body_too_large",
        )
        check(
            ctx.dash("/policy")["kill_switch_enabled_count"] == 0,
            "rejected oversized request did not mutate kill-switch state",
        )

        # Malformed validation input is rejected without state change.
        malformed = httpx.post(
            f"{ctx.base_url}/api/v1/operator/nodes/node-a/kill-switch",
            headers=ctx.operator_headers,
            json={"expected_version": "not-an-integer", "enabled": True},
            timeout=10.0,
        )
        check(
            malformed.status_code == 422
            and malformed.json()["error"]["code"] == "validation_error"
            and ctx.dash("/policy")["kill_switch_enabled_count"] == 0,
            "malformed operator body fails with validation_error envelope",
        )

        # Non-finite CLI timeouts and out-of-range report limits fail closed.
        for bad_timeout in ("nan", "inf", "-inf", "0"):
            ctx.agent(
                [
                    "run",
                    "--name",
                    "node-a",
                    "--state-root",
                    str(ctx.agents_root),
                    "--once",
                    "--timeout",
                    bad_timeout,
                ],
                expect=2,
            )
        check(True, "CLI rejects non-finite and non-positive timeouts")
        for bad_limit in ("0", "501", "-5"):
            ctx.agent(
                [
                    "report",
                    "--name",
                    "node-a",
                    "--state-root",
                    str(ctx.agents_root),
                    "--limit",
                    bad_limit,
                ],
                expect=2,
            )
        check(True, "CLI rejects out-of-range report --limit values (1-500)")

        # Local document hardening: oversized and invalid UTF-8 seed files.
        oversized_seed = ctx.root / "oversized-seed.json"
        oversized_seed.write_text("x" * (64 * 1024 + 64), encoding="utf-8")
        result = ctx.agent(
            [
                "run",
                "--name",
                "node-c",
                "--seed-file",
                str(oversized_seed),
                "--state-root",
                str(ctx.agents_root),
                "--once",
                "--log-level",
                "ERROR",
            ],
            expect=2,
        )
        check(
            "too large" in (result.stdout + result.stderr)
            and not (ctx.agents_root / "node-c" / "identity.json").exists(),
            "oversized seed file is rejected without creating identity",
        )
        invalid_seed = ctx.root / "invalid-utf8-seed.json"
        invalid_seed.write_bytes(b"\xff\xfe\x00not-utf8\n")
        ctx.agent(
            [
                "run",
                "--name",
                "node-c",
                "--seed-file",
                str(invalid_seed),
                "--state-root",
                str(ctx.agents_root),
                "--once",
                "--log-level",
                "ERROR",
            ],
            expect=2,
        )
        check(
            not (ctx.agents_root / "node-c" / "identity.json").exists(),
            "invalid UTF-8 seed file is rejected without creating identity",
        )

        # Agent show output deliberately omits credentials.
        shown, raw_shown = ctx.show("node-a")
        seed_a = json.loads(ctx.seed_file("node-a").read_text(encoding="utf-8"))
        identity_a = json.loads(
            (ctx.agents_root / "node-a" / "identity.json").read_text(encoding="utf-8")
        )
        check(
            "api_key" not in raw_shown
            and "private_key" not in raw_shown
            and seed_a["api_key"] not in raw_shown
            and identity_a["private_key_pem"] not in raw_shown
            and shown["name"] == "node-a",
            "agent show output contains identity metadata but no credentials",
        )
    finally:
        ctx.close()


# ---------------------------------------------------------------------------
# Global secret redaction scan
# ---------------------------------------------------------------------------


def verify_no_secret_leaks() -> None:
    secrets = {secret for secret in ALL_SECRETS if len(secret) >= 8}
    secrets.add(OPERATOR_TOKEN)
    secrets.add("BEGIN PRIVATE KEY")

    surfaces: list[tuple[str, str]] = [
        ("command outputs", "\n".join(ALL_COMMAND_OUTPUTS)),
        ("dashboard payloads", "\n".join(ALL_DASHBOARD_TEXTS)),
        ("backend logs", "\n".join(ALL_BACKEND_LOGS)),
    ]
    for db_path in ALL_DATABASE_PATHS:
        surfaces.append(
            (
                f"backend database {db_path.name}",
                db_path.read_bytes().decode("utf-8", errors="ignore"),
            )
        )

    for label, text in surfaces:
        leaked = [secret for secret in secrets if secret in text]
        check(
            not leaked,
            f"no operator token, node API key or private key material leaked into {label}",
        )


def main() -> int:
    if not (DIST_DIR / "index.html").is_file():
        print(
            "ERROR: frontend/dist/index.html missing; run `npm run build` in frontend first.",
            file=sys.stderr,
        )
        return 2
    for pcap in ("port-scan.pcap", "syn-scan.pcap", "ssh-bruteforce.pcap"):
        if not (PCAP_DIR / pcap).is_file():
            print(
                f"ERROR: sample PCAP missing: {PCAP_DIR / pcap}",
                file=sys.stderr,
            )
            return 2
    if LIVE_ROOT.exists():
        shutil.rmtree(LIVE_ROOT)
    LIVE_ROOT.mkdir(parents=True)

    scenarios = (
        scenario_a,
        scenario_b,
        scenario_c,
        scenario_d,
        scenario_e,
        scenario_f,
        scenario_g,
        scenario_h,
        scenario_i,
        scenario_adversarial,
    )
    try:
        for scenario in scenarios:
            print(f"\n=== {scenario.__name__} ===", flush=True)
            scenario()
        print("\n=== secret leak scan ===", flush=True)
        verify_no_secret_leaks()
    except Exception as exc:
        print(
            f"\nPhase 3 live verification FAILED after {CHECKS} checks: {exc}",
            file=sys.stderr,
        )
        return 1
    print(f"\nPhase 3 live verification PASSED ({CHECKS} checks).", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
