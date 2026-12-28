from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import select

from aegis_agent.client import BackendClient
from aegis_agent.identity import resolve_identity
from aegis_agent.local_state import LocalState
from aegis_agent.pcap import PcapError
from aegis_agent.replay import replay_pcap
from aegis_agent.runtime import AgentRuntime
from aegis_backend.models import Detection

SAMPLES = Path(__file__).resolve().parents[2] / "samples" / "pcap"


def _registered_agent(backend, state_root: Path, name: str):
    client, _settings, seeds = backend
    identity, id_path, _ = resolve_identity(
        state_root, name, seed_file=Path(seeds[name]["seed_file"])
    )
    state = LocalState(id_path.parent / "state.sqlite3")
    try:
        runtime = AgentRuntime(
            identity=identity,
            identity_path=id_path,
            state=state,
            client=BackendClient(
                "http://testserver", identity.api_key, http_client=client
            ),
            hostname="test-host",
            platform_name="test-os",
        )
        runtime.step()
    finally:
        state.close()
    backend_client = BackendClient(
        "http://testserver", identity.api_key, http_client=client
    )
    return identity, backend_client


def test_replay_submits_detections_under_distinct_agents_and_is_retry_safe(
    backend, tmp_path: Path
) -> None:
    client, _settings, _seeds = backend
    identity_a, client_a = _registered_agent(backend, tmp_path / "agents", "node-a")
    identity_b, client_b = _registered_agent(backend, tmp_path / "agents", "node-b")
    fixed_clock = lambda: datetime(2026, 1, 2, tzinfo=timezone.utc)  # noqa: E731

    result_a = replay_pcap(
        client_a, SAMPLES / "port-scan.pcap", clock=fixed_clock
    )

    assert result_a.analysis.stats.total_packets == 80
    assert len(result_a.analysis.flows) == 20
    assert len(result_a.analysis.rule_detections) == 1
    assert result_a.duplicates == 0
    assert len(result_a.accepted) == 1
    accepted = result_a.accepted[0]
    assert str(accepted.node_id) == str(identity_a.node_id)
    assert accepted.node_name == "node-a"
    assert accepted.rule_id == "port_scan"
    assert accepted.severity.value == "medium"
    assert accepted.informational is False
    assert accepted.detected_at == fixed_clock()
    assert len(accepted.evidence) == 20

    # Retrying the exact same report is idempotent.
    retry = client_a.submit_detection(result_a.analysis.rule_detections[0])
    assert retry.duplicate is True
    assert retry.detection.detection_id == accepted.detection_id

    result_b = replay_pcap(
        client_b, SAMPLES / "ssh-bruteforce.pcap", clock=fixed_clock
    )
    assert [d.rule_id for d in result_b.analysis.rule_detections] == ["ssh_bruteforce"]
    assert len(result_b.accepted) == 1
    assert str(result_b.accepted[0].node_id) == str(identity_b.node_id)
    assert result_b.accepted[0].node_name == "node-b"

    only_a = client.get("/api/v1/detections", params={"node": "node-a"}).json()
    only_b = client.get("/api/v1/detections", params={"node": "node-b"}).json()
    assert [row["rule_id"] for row in only_a] == ["port_scan"]
    assert [row["rule_id"] for row in only_b] == ["ssh_bruteforce"]
    assert only_a[0]["detection_id"] != only_b[0]["detection_id"]
    assert only_a[0]["node_id"] != only_b[0]["node_id"]

    with client.app.state.session_factory() as session:
        rows = list(session.scalars(select(Detection)))
    assert len(rows) == 2


def test_ml_only_alerts_are_stored_separately_under_originating_node(
    backend, tmp_path: Path
) -> None:
    from aegis_agent.ml import load_anomaly_detector, train_isolation_forest

    client, _settings, _seeds = backend
    identity_c, client_c = _registered_agent(backend, tmp_path / "agents", "node-c")
    model = train_isolation_forest(
        SAMPLES / "benign-baseline.pcap", tmp_path / "model" / "iso.joblib"
    )
    detector = load_anomaly_detector(model.model_path)
    fixed_clock = lambda: datetime(2026, 1, 3, tzinfo=timezone.utc)  # noqa: E731

    result = replay_pcap(
        client_c,
        SAMPLES / "syn-scan.pcap",
        anomaly_detector=detector,
        clock=fixed_clock,
    )

    assert [d.rule_id for d in result.analysis.rule_detections] == ["syn_scan"]
    assert result.analysis.ml_detections
    assert len(result.accepted) == 1 + len(result.analysis.ml_detections)
    assert all(str(row.node_id) == str(identity_c.node_id) for row in result.accepted)

    rules = client.get(
        "/api/v1/detections", params={"engine": "rule", "node": "node-c"}
    ).json()
    ml = client.get(
        "/api/v1/detections", params={"engine": "ml", "node": "node-c"}
    ).json()
    assert [row["rule_id"] for row in rules] == ["syn_scan"]
    assert rules[0]["informational"] is False
    assert len(ml) == len(result.analysis.ml_detections)
    assert {row["rule_id"] for row in ml} == {"isolation_forest_anomaly"}
    assert {row["severity"] for row in ml} == {"info"}
    assert {row["informational"] for row in ml} == {True}
    assert {row["node_name"] for row in ml} == {"node-c"}

    with client.app.state.session_factory() as session:
        rows = list(session.scalars(select(Detection)))
    assert len(rows) == 1 + len(ml)
    assert {row.node_id for row in rows} == {identity_c.node_id}


def test_bad_pcap_fails_before_any_detection_is_submitted(backend, tmp_path: Path) -> None:
    client, _settings, _seeds = backend
    _identity, client_a = _registered_agent(backend, tmp_path / "agents", "node-a")
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a pcap")

    with pytest.raises(PcapError):
        replay_pcap(client_a, bad)

    assert client.get("/api/v1/detections").json() == []
