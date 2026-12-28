"""Deterministic bidirectional flow extraction from payload-free packet metadata.

Flow key
--------
Protocol plus the unordered endpoint pair ``(ip, port)``. The sender of the
first observed packet is the initiator ("forward" direction); all packets in
the reverse direction update the reverse counters of the same flow.

Timeouts
--------
A packet that matches an existing flow starts a new flow instead when it
arrives after ``idle_timeout_seconds`` of inactivity (default 30 s) or after
``active_timeout_seconds`` from the flow's first packet (default 120 s).

Privacy
-------
Only packet metadata is used. Payload bytes and payload contents are never
retained in a flow record or included in detection evidence.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from aegis_contracts import FlowRecord

from aegis_agent.pcap import CapturedPacket, PcapResult, PcapStats, load_pcap

DEFAULT_IDLE_TIMEOUT_SECONDS = 30.0
DEFAULT_ACTIVE_TIMEOUT_SECONDS = 120.0

_TCP_FIN = 0x01
_TCP_SYN = 0x02
_TCP_RST = 0x04
_TCP_PSH = 0x08
_TCP_ACK = 0x10
_TCP_URG = 0x20


@dataclass
class _FlowAccumulator:
    protocol: str
    forward_endpoint: tuple[str, int]
    reverse_endpoint: tuple[str, int]
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    start_timestamp: float
    last_timestamp: float
    start_time: datetime

    packet_count: int = 0
    forward_packet_count: int = 0
    reverse_packet_count: int = 0
    byte_count: int = 0
    forward_byte_count: int = 0
    reverse_byte_count: int = 0
    syn_count: int = 0
    syn_ack_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    urg_count: int = 0

    def add(self, packet: CapturedPacket) -> None:
        self.packet_count += 1
        self.byte_count += packet.ip_length
        if (packet.source_ip, packet.source_port) == self.forward_endpoint:
            self.forward_packet_count += 1
            self.forward_byte_count += packet.ip_length
        else:
            self.reverse_packet_count += 1
            self.reverse_byte_count += packet.ip_length

        flags = packet.tcp_flags
        if flags & _TCP_SYN:
            if flags & _TCP_ACK:
                self.syn_ack_count += 1
            else:
                self.syn_count += 1
        elif flags & _TCP_ACK:
            self.ack_count += 1
        if flags & _TCP_FIN:
            self.fin_count += 1
        if flags & _TCP_RST:
            self.rst_count += 1
        if flags & _TCP_PSH:
            self.psh_count += 1
        if flags & _TCP_URG:
            self.urg_count += 1

        if packet.timestamp > self.last_timestamp:
            self.last_timestamp = packet.timestamp

    def is_expired(self, timestamp: float, idle_timeout: float, active_timeout: float) -> bool:
        if timestamp - self.start_timestamp > active_timeout:
            return True
        # Out-of-order timestamps are not treated as idle gaps.
        if timestamp >= self.last_timestamp and timestamp - self.last_timestamp > idle_timeout:
            return True
        return False

    def finalize(self) -> FlowRecord:
        end_timestamp = max(self.start_timestamp, self.last_timestamp)
        start_time = datetime.fromtimestamp(self.start_timestamp, tz=timezone.utc)
        end_time = datetime.fromtimestamp(end_timestamp, tz=timezone.utc)
        duration = round(max(0.0, end_timestamp - self.start_timestamp), 6)
        effective_duration = max(duration, 1.0)
        identity = "|".join(
            [
                self.protocol,
                self.source_ip,
                str(self.source_port),
                self.destination_ip,
                str(self.destination_port),
                start_time.isoformat(),
            ]
        )
        flow_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
        return FlowRecord(
            flow_id=flow_id,
            source_ip=self.source_ip,
            destination_ip=self.destination_ip,
            source_port=self.source_port,
            destination_port=self.destination_port,
            protocol="tcp" if self.protocol == "tcp" else "udp",
            start_time=start_time,
            end_time=end_time,
            duration_seconds=duration,
            packet_count=self.packet_count,
            forward_packet_count=self.forward_packet_count,
            reverse_packet_count=self.reverse_packet_count,
            byte_count=self.byte_count,
            forward_byte_count=self.forward_byte_count,
            reverse_byte_count=self.reverse_byte_count,
            syn_count=self.syn_count,
            syn_ack_count=self.syn_ack_count,
            ack_count=self.ack_count,
            fin_count=self.fin_count,
            rst_count=self.rst_count,
            psh_count=self.psh_count,
            urg_count=self.urg_count,
            packet_rate=round(self.packet_count / effective_duration, 6),
            byte_rate=round(self.byte_count / effective_duration, 6),
        )


def _flow_key(packet: CapturedPacket) -> tuple[str, tuple[str, int], tuple[str, int]]:
    first = (packet.source_ip, packet.source_port)
    second = (packet.destination_ip, packet.destination_port)
    if first <= second:
        return packet.protocol, first, second
    return packet.protocol, second, first


def _new_accumulator(packet: CapturedPacket) -> _FlowAccumulator:
    return _FlowAccumulator(
        protocol=packet.protocol,
        forward_endpoint=(packet.source_ip, packet.source_port),
        reverse_endpoint=(packet.destination_ip, packet.destination_port),
        source_ip=packet.source_ip,
        destination_ip=packet.destination_ip,
        source_port=packet.source_port,
        destination_port=packet.destination_port,
        start_timestamp=packet.timestamp,
        last_timestamp=packet.timestamp,
        start_time=datetime.fromtimestamp(packet.timestamp, tz=timezone.utc),
    )


def extract_flows(
    packets: list[CapturedPacket],
    *,
    idle_timeout_seconds: float = DEFAULT_IDLE_TIMEOUT_SECONDS,
    active_timeout_seconds: float = DEFAULT_ACTIVE_TIMEOUT_SECONDS,
) -> list[FlowRecord]:
    """Convert packet metadata into bidirectional flow records.

    The output is sorted by flow start time (then flow_id), making repeated
    replays of the same PCAP produce identical flows and feature values.
    """

    if idle_timeout_seconds <= 0 or active_timeout_seconds <= 0:
        raise ValueError("Flow timeouts must be greater than zero.")

    active: dict[tuple[str, tuple[str, int], tuple[str, int]], _FlowAccumulator] = {}
    finished: list[FlowRecord] = []

    for packet in packets:
        key = _flow_key(packet)
        accumulator = active.get(key)
        if accumulator is not None and accumulator.is_expired(
            packet.timestamp, idle_timeout_seconds, active_timeout_seconds
        ):
            finished.append(accumulator.finalize())
            del active[key]
            accumulator = None
        if accumulator is None:
            accumulator = _new_accumulator(packet)
            active[key] = accumulator
        accumulator.add(packet)

    finished.extend(accumulator.finalize() for accumulator in active.values())
    finished.sort(key=lambda flow: (flow.start_time, flow.flow_id))
    return finished


@dataclass(frozen=True)
class FlowExtractionResult:
    flows: list[FlowRecord]
    stats: PcapStats


def extract_pcap_flows(
    path: Path | str,
    *,
    idle_timeout_seconds: float = DEFAULT_IDLE_TIMEOUT_SECONDS,
    active_timeout_seconds: float = DEFAULT_ACTIVE_TIMEOUT_SECONDS,
) -> FlowExtractionResult:
    """Load a PCAP/PCAPNG file and extract its flow records."""

    loaded: PcapResult = load_pcap(path)
    flows = extract_flows(
        loaded.packets,
        idle_timeout_seconds=idle_timeout_seconds,
        active_timeout_seconds=active_timeout_seconds,
    )
    return FlowExtractionResult(flows=flows, stats=loaded.stats)
