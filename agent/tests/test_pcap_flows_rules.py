from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from aegis_agent.flows import extract_flows
from aegis_agent.pcap import CapturedPacket, PcapError, load_pcap
from aegis_agent.replay import analyze_pcap
from aegis_agent.rules import (
    detect_high_connection_rate,
    detect_port_scan,
    detect_rules,
    detect_syn_scan,
    detect_ssh_bruteforce,
)
from aegis_contracts import DetectionReport, FlowRecord

SAMPLES = Path(__file__).resolve().parents[2] / "samples" / "pcap"


def _packet(
    ts: float,
    src: str,
    dst: str,
    sport: int,
    dport: int,
    *,
    protocol: str = "tcp",
    flags: int = 0,
    ip_length: int = 60,
) -> CapturedPacket:
    return CapturedPacket(
        timestamp=ts,
        source_ip=src,
        destination_ip=dst,
        source_port=sport,
        destination_port=dport,
        protocol=protocol,  # type: ignore[arg-type]
        tcp_flags=flags,
        ip_length=ip_length,
    )


def _single_flow(
    index: int,
    *,
    src: str = "203.0.113.9",
    dst: str = "198.51.100.9",
    sport: int = 40000,
    dport: int = 80,
    second: float = 0.0,
    flags: int = 0x02,
) -> FlowRecord:
    return extract_flows(
        [_packet(1_767_225_600.0 + second, src, dst, sport + index, dport, flags=flags)]
    )[0]


def test_bidirectional_flow_features_are_payload_free_and_deterministic() -> None:
    packets = [
        _packet(100.000, "10.0.0.1", "10.0.0.2", 40000, 80, flags=0x02, ip_length=60),
        _packet(100.010, "10.0.0.2", "10.0.0.1", 80, 40000, flags=0x12, ip_length=60),
        _packet(100.020, "10.0.0.1", "10.0.0.2", 40000, 80, flags=0x10, ip_length=40),
        _packet(100.030, "10.0.0.1", "10.0.0.2", 40000, 80, flags=0x18, ip_length=100),
    ]

    first = extract_flows(packets)
    second = extract_flows(packets)

    assert len(first) == 1
    assert first[0].model_dump(mode="json") == second[0].model_dump(mode="json")
    flow = first[0]
    assert flow.source_ip == "10.0.0.1"
    assert flow.source_port == 40000
    assert flow.destination_port == 80
    assert flow.packet_count == 4
    assert flow.forward_packet_count == 3
    assert flow.reverse_packet_count == 1
    assert flow.forward_byte_count == 200
    assert flow.reverse_byte_count == 60
    assert flow.byte_count == 260
    assert flow.syn_count == 1
    assert flow.syn_ack_count == 1
    assert flow.ack_count == 2
    assert flow.psh_count == 1
    assert flow.duration_seconds == 0.03
    assert flow.packet_rate == 4.0  # duration floor of 1 second
    assert flow.byte_rate == 260.0
    assert "payload" not in FlowRecord.model_fields
    assert "raw" not in FlowRecord.model_fields


def test_udp_flow_and_idle_timeout_split() -> None:
    packets = [
        _packet(0.0, "10.0.0.1", "10.0.0.2", 53000, 53, protocol="udp", ip_length=50),
        _packet(0.02, "10.0.0.2", "10.0.0.1", 53, 53000, protocol="udp", ip_length=80),
        # Same 5-tuple, 31 seconds after the last packet: exceeds 30 s idle timeout.
        _packet(31.02, "10.0.0.1", "10.0.0.2", 53000, 53, protocol="udp", ip_length=50),
    ]

    flows = extract_flows(packets, idle_timeout_seconds=30.0)

    assert len(flows) == 2
    assert flows[0].packet_count == 2
    assert flows[0].forward_packet_count == 1
    assert flows[0].reverse_packet_count == 1
    assert flows[0].syn_count == 0
    assert flows[1].packet_count == 1
    assert (flows[1].start_time - flows[0].start_time).total_seconds() == pytest.approx(31.02)


def test_active_timeout_splits_long_lived_flow() -> None:
    packets = [
        _packet(ts, "10.0.0.1", "10.0.0.2", 40000, 80, flags=0x10, ip_length=60)
        for ts in (0.0, 50.0, 100.0, 130.0)
    ]

    flows = extract_flows(
        packets, idle_timeout_seconds=200.0, active_timeout_seconds=120.0
    )

    assert [flow.packet_count for flow in flows] == [3, 1]


@pytest.mark.parametrize(
    ("name", "expected_flows"),
    [
        ("benign-baseline.pcap", 320),
        ("benign-holdout.pcap", 80),
        ("port-scan.pcap", 20),
        ("syn-scan.pcap", 12),
        ("ssh-bruteforce.pcap", 14),
        ("high-connection-rate.pcap", 40),
    ],
)
def test_sample_captures_extract_consistent_reproducible_flows(
    name: str, expected_flows: int
) -> None:
    first = analyze_pcap(SAMPLES / name)
    second = analyze_pcap(SAMPLES / name)

    assert len(first.flows) == expected_flows
    assert [flow.model_dump(mode="json") for flow in first.flows] == [
        flow.model_dump(mode="json") for flow in second.flows
    ]
    for flow in first.flows:
        assert flow.packet_count == flow.forward_packet_count + flow.reverse_packet_count
        assert flow.byte_count == flow.forward_byte_count + flow.reverse_byte_count
        assert flow.start_time <= flow.end_time
        assert flow.packet_count >= 1
        assert flow.byte_count >= 1
        assert flow.syn_count + flow.syn_ack_count + flow.ack_count <= flow.packet_count
        assert flow.flow_id == flow.flow_id.lower()
        assert len(flow.flow_id) == 24


def test_pcap_error_handling_is_graceful(tmp_path: Path) -> None:
    missing = tmp_path / "missing.pcap"
    with pytest.raises(PcapError, match="not found"):
        load_pcap(missing)

    empty = tmp_path / "empty.pcap"
    empty.write_bytes(b"")
    with pytest.raises(PcapError, match="empty"):
        load_pcap(empty)

    junk = tmp_path / "junk.pcap"
    junk.write_bytes(b"this is definitely not a capture file")
    with pytest.raises(PcapError, match="Unsupported or malformed"):
        load_pcap(junk)

    truncated = tmp_path / "truncated.pcap"
    truncated.write_bytes((SAMPLES / "syn-scan.pcap").read_bytes()[:10])
    with pytest.raises(PcapError):
        load_pcap(truncated)

    # Valid PCAP header with zero packets is a valid empty capture.
    empty_valid = tmp_path / "empty-valid.pcap"
    empty_valid.write_bytes((SAMPLES / "syn-scan.pcap").read_bytes()[:24])
    assert load_pcap(empty_valid).stats.total_packets == 0

    unsupported = tmp_path / "unsupported-linktype.pcap"
    raw = bytearray((SAMPLES / "syn-scan.pcap").read_bytes())
    raw[20:24] = (999).to_bytes(4, "little")
    unsupported.write_bytes(bytes(raw))
    with pytest.raises(PcapError, match="Unsupported PCAP link type 999"):
        load_pcap(unsupported)


def test_pcapng_is_supported(tmp_path: Path) -> None:
    from scapy.layers.inet import IP, TCP  # imported inside test to keep test startup light
    from scapy.layers.l2 import Ether
    from scapy.utils import wrpcapng

    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.1", dst="192.0.2.2")
        / TCP(sport=12345, dport=443, flags="S")
    )
    packet.time = 1_767_225_600.0
    path = tmp_path / "sample.pcapng"
    wrpcapng(str(path), [packet])

    result = load_pcap(path)

    assert result.stats.total_packets == 1
    assert result.stats.ip_packets == 1
    assert result.packets[0].protocol == "tcp"
    assert result.packets[0].source_ip == "192.0.2.1"


@pytest.mark.parametrize(
    ("name", "expected_rule", "expected_severity"),
    [
        ("port-scan.pcap", "port_scan", "medium"),
        ("syn-scan.pcap", "syn_scan", "high"),
        ("ssh-bruteforce.pcap", "ssh_bruteforce", "high"),
        ("high-connection-rate.pcap", "high_connection_rate", "medium"),
    ],
)
def test_each_sample_demonstrates_exactly_its_rule(
    name: str, expected_rule: str, expected_severity: str
) -> None:
    analysis = analyze_pcap(SAMPLES / name)

    assert [detection.rule_id for detection in analysis.rule_detections] == [expected_rule]
    detection = analysis.rule_detections[0]
    assert isinstance(detection, DetectionReport)
    assert detection.engine.value == "rule"
    assert detection.severity.value == expected_severity
    assert detection.informational is False
    assert detection.evidence
    assert len(detection.evidence) <= 25
    assert detection.explanation
    assert "threshold" in detection.explanation
    assert detection.source_ip.startswith("203.0.113.")
    assert detection.destination_ip.startswith("198.51.100.")
    assert detection.detected_at.tzinfo is not None
    assert detection.details
    assert "confidence" not in detection.model_dump()


def test_benign_samples_do_not_trigger_any_rule() -> None:
    assert analyze_pcap(SAMPLES / "benign-baseline.pcap").rule_detections == []
    assert analyze_pcap(SAMPLES / "benign-holdout.pcap").rule_detections == []


def test_high_connection_rate_reports_full_count_but_caps_evidence() -> None:
    analysis = analyze_pcap(SAMPLES / "high-connection-rate.pcap")

    detection = analysis.rule_detections[0]
    assert detection.details["observed_connection_attempts"] == 40
    assert detection.details["observed_destination_hosts"] == 1
    assert detection.details["observed_destination_ports"] == 1
    assert len(detection.evidence) == 25


def test_rule_threshold_boundaries() -> None:
    fixed_clock = lambda: datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc)  # noqa: E731

    def flows(count: int, *, dport_fn=lambda index: 80, flag: int = 0x02, second_step=0.1):
        return [
            _single_flow(
                index,
                dport=dport_fn(index),
                sport=40000,
                second=index * second_step,
                flags=flag,
            )
            for index in range(count)
        ]

    observed = flows(15, dport_fn=lambda index: 1000 + index)
    assert len(detect_port_scan(flows(14, dport_fn=lambda index: 1000 + index))) == 0
    assert len(detect_port_scan(observed, clock=fixed_clock)) == 1
    assert detect_port_scan(observed, clock=fixed_clock)[0].detected_at == fixed_clock()

    syn_scan = flows(10, dport_fn=lambda index: 1000 + index)
    assert len(detect_syn_scan(flows(9, dport_fn=lambda index: 1000 + index))) == 0
    assert len(detect_syn_scan(syn_scan, clock=fixed_clock)) == 1
    # Ten unanswered SYNs to only seven distinct ports stay below the port threshold.
    assert len(detect_syn_scan(flows(10, dport_fn=lambda index: 1000 + index % 7))) == 0

    ssh = flows(10, dport_fn=lambda index: 22)
    assert len(detect_ssh_bruteforce(flows(9, dport_fn=lambda index: 22))) == 0
    assert len(detect_ssh_bruteforce(ssh, clock=fixed_clock)) == 1

    rate = flows(25, dport_fn=lambda index: 443)
    assert len(detect_high_connection_rate(flows(24, dport_fn=lambda index: 443))) == 0
    assert len(detect_high_connection_rate(rate, clock=fixed_clock)) == 1

    # Every report has a distinct detection identifier.
    combined = detect_rules(observed + syn_scan + ssh + rate, clock=fixed_clock)
    assert len({str(detection.detection_id) for detection in combined}) == len(combined)
