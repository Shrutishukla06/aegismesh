"""Generate deterministic SYNTHETIC PCAP fixtures for the AegisMesh demo.

Run from the repository root:
    .\\.venv\\Scripts\\python.exe scripts\\generate_demo_pcaps.py

These captures are generated with Scapy and a fixed seed. They are teaching /
test traffic only, not measurements of real networks. All addresses use
documentation ranges (10/8, 192.0.2/24, 198.51.100/24, 203.0.113/24).

Files written under samples/pcap/:
  benign-baseline.pcap        training traffic for the Isolation Forest
  benign-holdout.pcap         separate held-out benign traffic for evaluation
  port-scan.pcap              full-connection scan of 20 ports (port_scan rule)
  syn-scan.pcap               12 unanswered SYNs to distinct ports (syn_scan rule)
  ssh-bruteforce.pcap         14 SSH connection attempts in 8 s (ssh_bruteforce rule)
  high-connection-rate.pcap   40 TCP connections in 4 s to one port (high_connection_rate rule)
"""

from __future__ import annotations

import logging
import random
from datetime import datetime, timezone
from pathlib import Path

logging.getLogger("scapy.loading").setLevel(logging.ERROR)

from scapy.layers.inet import IP, TCP, UDP  # noqa: E402
from scapy.layers.l2 import Ether  # noqa: E402
from scapy.packet import Raw  # noqa: E402
from scapy.utils import wrpcap  # noqa: E402

BASE_TIME = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp()
OUTPUT_DIR = Path(__file__).resolve().parent.parent / "samples" / "pcap"

CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"


def _packet(
    *,
    timestamp: float,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    protocol: str = "tcp",
    flags: str = "",
    seq: int = 0,
    ack: int = 0,
    payload: bytes = b"",
    ip_id: int = 0,
):
    if src_ip.startswith(("10.", "192.0.2.")):
        ether = Ether(src=CLIENT_MAC, dst=SERVER_MAC)
    else:
        ether = Ether(src=SERVER_MAC, dst=CLIENT_MAC)
    ip = IP(src=src_ip, dst=dst_ip, id=ip_id % 65536)
    if protocol == "udp":
        transport = UDP(sport=src_port, dport=dst_port)
    else:
        transport = TCP(sport=src_port, dport=dst_port, flags=flags, seq=seq, ack=ack)
    packet = ether / ip / transport
    if payload:
        packet = packet / Raw(load=payload)
    packet.time = timestamp
    return packet


def _sorted_packets(packets: list) -> list:
    return sorted(packets, key=lambda packet: float(packet.time))


def _tcp_handshake_scan(
    packets: list,
    *,
    start: float,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    closer: str = "RST",
    payload_size: int = 0,
) -> float:
    """Append a complete TCP handshake and close; return the next free time."""

    seq_c = 1000 + src_port
    seq_s = 900000 + dst_port * 31 + src_port
    packets.append(
        _packet(timestamp=start, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                dst_port=dst_port, flags="S", seq=seq_c)
    )
    packets.append(
        _packet(timestamp=start + 0.001, src_ip=dst_ip, dst_ip=src_ip, src_port=dst_port,
                dst_port=src_port, flags="SA", seq=seq_s, ack=seq_c + 1)
    )
    packets.append(
        _packet(timestamp=start + 0.002, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                dst_port=dst_port, flags="A", seq=seq_c + 1, ack=seq_s + 1)
    )
    cursor = start + 0.003
    if payload_size > 0:
        request = bytes([0x41]) * min(payload_size, 120)
        response = bytes([0x42]) * max(payload_size - 20, 20)
        packets.append(
            _packet(timestamp=cursor, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                    dst_port=dst_port, flags="PA", seq=seq_c + 1, ack=seq_s + 1,
                    payload=request)
        )
        packets.append(
            _packet(timestamp=cursor + 0.010, src_ip=dst_ip, dst_ip=src_ip, src_port=dst_port,
                    dst_port=src_port, flags="PA", seq=seq_s + 1, ack=seq_c + 1 + len(request),
                    payload=response)
        )
        cursor += 0.020
    if closer == "FIN":
        packets.append(
            _packet(timestamp=cursor, src_ip=dst_ip, dst_ip=src_ip, src_port=dst_port,
                    dst_port=src_port, flags="FA", seq=seq_s + 1, ack=seq_c + 1)
        )
        packets.append(
            _packet(timestamp=cursor + 0.001, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                    dst_port=dst_port, flags="FA", seq=seq_c + 1, ack=seq_s + 2)
        )
        cursor += 0.002
    else:
        packets.append(
            _packet(timestamp=cursor, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                    dst_port=dst_port, flags="RA", seq=seq_c + 1, ack=seq_s + 1)
        )
        cursor += 0.001
    return cursor


def _benign_capture(seed: int, flow_count: int, *, start_offset_seconds: float) -> list:
    rng = random.Random(seed)
    clients = [f"10.10.0.{index}" for index in range(1, 11)]
    servers = [f"198.51.100.{index}" for index in range(10, 15)]
    packets: list = []
    spacing = 1800.0 / flow_count
    next_src_port = 32768

    for index in range(flow_count):
        start = BASE_TIME + start_offset_seconds + index * spacing + rng.uniform(0.0, spacing * 0.7)
        src_ip = rng.choice(clients)
        dst_ip = rng.choice(servers)
        src_port = next_src_port + index
        kind = rng.choices(
            ["https", "http", "ssh", "dns", "custom"],
            weights=[40, 25, 10, 20, 5],
            k=1,
        )[0]
        if kind == "https":
            _tcp_handshake_scan(
                packets, start=start, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                dst_port=443, closer="FIN", payload_size=rng.randint(180, 1200),
            )
        elif kind == "http":
            _tcp_handshake_scan(
                packets, start=start, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                dst_port=80, closer="FIN", payload_size=rng.randint(120, 500),
            )
        elif kind == "ssh":
            _tcp_handshake_scan(
                packets, start=start, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                dst_port=22, closer="FIN", payload_size=rng.randint(40, 160),
            )
        elif kind == "dns":
            packets.append(
                _packet(timestamp=start, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                        dst_port=53, protocol="udp", payload=b"Q" * rng.randint(24, 48))
            )
            packets.append(
                _packet(timestamp=start + rng.uniform(0.005, 0.030), src_ip=dst_ip,
                        dst_ip=src_ip, src_port=53, dst_port=src_port, protocol="udp",
                        payload=b"R" * rng.randint(60, 240))
            )
        else:
            dst_port = rng.choice([8443, 8080, 9000, 5000])
            _tcp_handshake_scan(
                packets, start=start, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                dst_port=dst_port, closer="RST", payload_size=rng.randint(0, 200),
            )
    return _sorted_packets(packets)


def _port_scan_capture() -> list:
    packets: list = []
    src_ip = "203.0.113.50"
    dst_ip = "198.51.100.20"
    ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
             1433, 3306, 3389, 5432, 8080]
    for index, port in enumerate(ports):
        _tcp_handshake_scan(
            packets, start=BASE_TIME + index * 0.25, src_ip=src_ip, dst_ip=dst_ip,
            src_port=40000 + index, dst_port=port, closer="RST",
        )
    return _sorted_packets(packets)


def _syn_scan_capture() -> list:
    packets: list = []
    src_ip = "203.0.113.60"
    dst_ip = "198.51.100.30"
    ports = [22, 80, 135, 139, 443, 445, 1433, 1521, 3306, 3389, 5432, 6379]
    for index, port in enumerate(ports):
        packets.append(
            _packet(timestamp=BASE_TIME + index * 0.25, src_ip=src_ip, dst_ip=dst_ip,
                    src_port=41000 + index, dst_port=port, flags="S", seq=5000 + index)
        )
    return _sorted_packets(packets)


def _ssh_bruteforce_capture() -> list:
    packets: list = []
    src_ip = "203.0.113.70"
    dst_ip = "198.51.100.40"
    for index in range(14):
        _tcp_handshake_scan(
            packets, start=BASE_TIME + index * 0.5, src_ip=src_ip, dst_ip=dst_ip,
            src_port=42000 + index, dst_port=22, closer="RST",
        )
    return _sorted_packets(packets)


def _high_connection_rate_capture() -> list:
    packets: list = []
    src_ip = "203.0.113.80"
    dst_ip = "198.51.100.50"
    for index in range(40):
        start = BASE_TIME + index * 0.1
        src_port = 43000 + index
        seq_c = 7000 + index
        packets.append(
            _packet(timestamp=start, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                    dst_port=443, flags="S", seq=seq_c)
        )
        packets.append(
            _packet(timestamp=start + 0.001, src_ip=dst_ip, dst_ip=src_ip, src_port=443,
                    dst_port=src_port, flags="SA", seq=8000 + index, ack=seq_c + 1)
        )
        packets.append(
            _packet(timestamp=start + 0.002, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                    dst_port=443, flags="A", seq=seq_c + 1, ack=8001 + index)
        )
    return _sorted_packets(packets)


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    captures = {
        "benign-baseline.pcap": _benign_capture(42, 320, start_offset_seconds=0.0),
        "benign-holdout.pcap": _benign_capture(4242, 80, start_offset_seconds=86400.0),
        "port-scan.pcap": _port_scan_capture(),
        "syn-scan.pcap": _syn_scan_capture(),
        "ssh-bruteforce.pcap": _ssh_bruteforce_capture(),
        "high-connection-rate.pcap": _high_connection_rate_capture(),
    }
    for name, packets in captures.items():
        path = OUTPUT_DIR / name
        wrpcap(str(path), packets)
        print(f"wrote {path.relative_to(OUTPUT_DIR.parent.parent)} ({len(packets)} packets)")


if __name__ == "__main__":
    main()
