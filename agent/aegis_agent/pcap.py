"""Offline PCAP/PCAPNG loading for the AegisMesh replay pipeline.

Only offline files are supported. Live capture is deliberately not exposed.
Scapy decodes link and network headers, but this module immediately reduces
each packet to a small metadata record (addresses, ports, TCP flags, IP
length, timestamp) so packet payloads are never kept or sent to the backend.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

# Scapy logs a libpcap-provider warning while importing layers. Offline replay
# does not use libpcap (and live capture is intentionally unsupported), so
# silence that loading-only warning while keeping real Scapy errors visible.
logging.getLogger("scapy.loading").setLevel(logging.ERROR)

from scapy.error import Scapy_Exception  # noqa: E402
from scapy.layers.inet import IP, TCP, UDP  # noqa: E402
from scapy.layers.inet6 import IPv6  # noqa: E402
from scapy.utils import PcapReader  # noqa: E402

Protocol = Literal["tcp", "udp"]

# Classic pcap (both byte orders, microsecond and nanosecond variants) and
# pcapng. Scapy's PcapReader dispatches to the right reader from these bytes.
_SUPPORTED_MAGICS = {
    bytes.fromhex("d4c3b2a1"),  # pcap, little-endian microseconds
    bytes.fromhex("a1b2c3d4"),  # pcap, big-endian microseconds
    bytes.fromhex("4d3cb2a1"),  # pcap, little-endian nanoseconds
    bytes.fromhex("a1b23c4d"),  # pcap, big-endian nanoseconds
    bytes.fromhex("0a0d0d0a"),  # pcapng section header block
}

# Link-layer types Scapy can decode to an IP layer for our offline use case.
_SUPPORTED_PCAP_LINKTYPES = {
    0,  # BSD loopback / null
    1,  # Ethernet
    12,  # raw IP (OpenBSD)
    14,  # raw IP (some platforms)
    101,  # raw IP
    113,  # Linux cooked capture v1
    228,  # raw IPv4
    229,  # raw IPv6
    276,  # Linux cooked capture v2
}

DEFAULT_MAX_FILE_BYTES = 100 * 1024 * 1024
DEFAULT_MAX_PACKETS = 200_000


class PcapError(ValueError):
    """A capture file is missing, empty, unsupported or structurally invalid."""


@dataclass(frozen=True)
class CapturedPacket:
    """Payload-free packet metadata needed for flow extraction."""

    timestamp: float
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: Protocol
    tcp_flags: int
    ip_length: int


@dataclass(frozen=True)
class PcapStats:
    total_packets: int = 0
    ip_packets: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    non_ip_packets: int = 0
    unsupported_packets: int = 0
    malformed_packets: int = 0


@dataclass(frozen=True)
class PcapResult:
    packets: list[CapturedPacket]
    stats: PcapStats


def _validate_path(path: Path, max_file_bytes: int) -> int:
    if not path.exists():
        raise PcapError(f"PCAP file not found: {path}")
    if not path.is_file():
        raise PcapError(f"PCAP path is not a regular file: {path}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise PcapError(f"Cannot read PCAP file metadata: {path}") from exc
    if size == 0:
        raise PcapError(f"PCAP file is empty: {path}")
    if size > max_file_bytes:
        raise PcapError(
            f"PCAP file is too large ({size} bytes); limit is {max_file_bytes} bytes."
        )
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
    except OSError as exc:
        raise PcapError(f"Cannot read PCAP file: {path}") from exc
    if len(magic) < 4:
        raise PcapError(f"PCAP file is truncated or malformed: {path}")
    if magic not in _SUPPORTED_MAGICS:
        raise PcapError(
            f"Unsupported or malformed capture file (expected PCAP or PCAPNG): {path}"
        )
    return size


def _validate_linktype(reader: Any) -> None:
    linktype = getattr(reader, "linktype", None)
    if linktype is not None and linktype not in _SUPPORTED_PCAP_LINKTYPES:
        raise PcapError(
            f"Unsupported PCAP link type {linktype}; expected Ethernet or raw IP capture."
        )


def _ip_length(packet: Any, ip_layer: Any) -> int:
    if isinstance(ip_layer, IPv6):
        value = int(getattr(ip_layer, "plen", 0) or 0) + 40
    else:
        value = int(getattr(ip_layer, "len", 0) or 0)
    if value <= 0:
        try:
            value = len(bytes(ip_layer))
        except Exception:
            value = 0
    return value


def load_pcap(
    path: Path | str,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_packets: int = DEFAULT_MAX_PACKETS,
) -> PcapResult:
    """Load packet metadata from a PCAP or PCAPNG file.

    Raises ``PcapError`` for missing/empty/oversized/unsupported/corrupt files.
    Individual packets that cannot be decoded are skipped and counted instead
    of crashing the whole replay.
    """

    capture_path = Path(path)
    _validate_path(capture_path, max_file_bytes)

    packets: list[CapturedPacket] = []
    total_packets = 0
    ip_packets = 0
    tcp_packets = 0
    udp_packets = 0
    non_ip_packets = 0
    unsupported_packets = 0
    malformed_packets = 0

    try:
        with PcapReader(str(capture_path)) as reader:
            _validate_linktype(reader)
            for packet in reader:
                total_packets += 1
                if total_packets > max_packets:
                    raise PcapError(
                        f"PCAP contains more than the {max_packets} packet replay limit."
                    )
                try:
                    timestamp = float(packet.time)
                    ip_layer = packet.getlayer(IP)
                    if ip_layer is None:
                        ip_layer = packet.getlayer(IPv6)
                    if ip_layer is None:
                        if packet.__class__.__name__ == "Raw":
                            unsupported_packets += 1
                        else:
                            non_ip_packets += 1
                        continue

                    tcp_layer = packet.getlayer(TCP)
                    udp_layer = packet.getlayer(UDP)
                    if tcp_layer is not None:
                        protocol: Protocol = "tcp"
                        source_port = int(tcp_layer.sport)
                        destination_port = int(tcp_layer.dport)
                        tcp_flags = int(tcp_layer.flags)
                    elif udp_layer is not None:
                        protocol = "udp"
                        source_port = int(udp_layer.sport)
                        destination_port = int(udp_layer.dport)
                        tcp_flags = 0
                    else:
                        unsupported_packets += 1
                        continue

                    captured = CapturedPacket(
                        timestamp=timestamp,
                        source_ip=str(ip_layer.src),
                        destination_ip=str(ip_layer.dst),
                        source_port=source_port,
                        destination_port=destination_port,
                        protocol=protocol,
                        tcp_flags=tcp_flags,
                        ip_length=_ip_length(packet, ip_layer),
                    )
                except Exception:
                    malformed_packets += 1
                    continue

                ip_packets += 1
                if protocol == "tcp":
                    tcp_packets += 1
                else:
                    udp_packets += 1
                packets.append(captured)
    except PcapError:
        raise
    except (Scapy_Exception, EOFError, OSError, ValueError, struct.error) as exc:
        raise PcapError(f"Malformed or truncated capture file: {exc}") from exc

    if unsupported_packets and ip_packets == 0 and non_ip_packets == 0:
        raise PcapError(
            "Capture contains no supported IP/TCP/UDP packets (unsupported link type or protocols)."
        )

    stats = PcapStats(
        total_packets=total_packets,
        ip_packets=ip_packets,
        tcp_packets=tcp_packets,
        udp_packets=udp_packets,
        non_ip_packets=non_ip_packets,
        unsupported_packets=unsupported_packets,
        malformed_packets=malformed_packets,
    )
    return PcapResult(packets=packets, stats=stats)
