"""Small operator CLI for local setup, inspection and verification.

Usage from the repository root:
    .\\.venv\\Scripts\\python.exe -m aegis_backend.cli init-db
    .\\.venv\\Scripts\\python.exe -m aegis_backend.cli seed-nodes
    .\\.venv\\Scripts\\python.exe -m aegis_backend.cli list-nodes
    .\\.venv\\Scripts\\python.exe -m aegis_backend.cli list-detections
    .\\.venv\\Scripts\\python.exe -m aegis_backend.cli list-reports
"""

from __future__ import annotations

import argparse
import sys
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from aegis_backend.config import Settings, get_settings
from aegis_backend.db import create_db_engine, create_session_factory, init_db
from aegis_backend.models import Node
from aegis_backend.services.detections import list_detections
from aegis_backend.services.nodes import node_status, seed_demo_nodes
from aegis_backend.services.threat_reports import list_threat_reports


def _open_session(settings: Settings) -> tuple[Engine, Session]:
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    return engine, create_session_factory(engine)()


def _cmd_init_db(settings: Settings) -> int:
    engine = create_db_engine(settings.database_url)
    try:
        init_db(engine)
    finally:
        engine.dispose()
    print(f"Database ready ({engine.dialect.name}).")
    return 0


def _cmd_seed_nodes(settings: Settings) -> int:
    engine, session = _open_session(settings)
    try:
        results = seed_demo_nodes(session, settings.seed_dir, settings.agent_backend_url)
        session.commit()
        for result in results:
            if result.created:
                action = "created"
            elif result.key_rotated:
                action = "rotated API key"
            else:
                action = "already present"
            print(f"{result.name}: {action} (id={result.node_id}, seed={result.seed_file})")
            if result.warning:
                print(f"  WARNING: {result.warning}")
        print("\nSeed files contain one-time node API keys. Keep runtime/ private and untracked.")
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
        engine.dispose()
    return 0


def _cmd_list_nodes(settings: Settings) -> int:
    engine, session = _open_session(settings)
    try:
        nodes = list(session.scalars(select(Node).order_by(Node.name)))
        if not nodes:
            print("No nodes. Run 'seed-nodes' first.")
            return 0
        header = f"{'NAME':<10} {'STATUS':<9} {'MODE':<9} {'POLICY':<6} {'KEY FINGERPRINT':<16} {'LAST HEARTBEAT':<25} NODE ID"
        print(header)
        print("-" * len(header))
        for node in nodes:
            status = node_status(node, settings.offline_after_seconds)
            fingerprint = (node.key_fingerprint or "-")[:16]
            last_beat = (
                node.last_heartbeat_at.isoformat(timespec="seconds")
                if node.last_heartbeat_at
                else "-"
            )
            print(
                f"{node.name:<10} {status:<9} {node.mode:<9} "
                f"v{node.policy_version:<5} {fingerprint:<16} {last_beat:<25} {node.id}"
            )
        return 0
    finally:
        session.close()
        engine.dispose()


def _cmd_list_detections(settings: Settings, args: argparse.Namespace) -> int:
    engine, session = _open_session(settings)
    try:
        records = list_detections(
            session,
            node_name=args.node,
            engine=args.engine,
            rule_id=args.rule,
            limit=args.limit,
        )
        if not records:
            print("No detections recorded.")
            return 0
        header = (
            f"{'DETECTED AT (UTC)':<20} {'NODE':<9} {'ENGINE':<6} {'SEVERITY':<8} "
            f"{'INFORMATIONAL':<13} {'RULE':<27} {'SOURCE':<16} DETECTION ID"
        )
        print(header)
        print("-" * len(header))
        for record in records:
            detected = record.detected_at.isoformat(timespec="seconds")
            print(
                f"{detected:<20} {record.node_name:<9} {record.engine.value:<6} "
                f"{record.severity.value:<8} {str(record.informational).lower():<13} "
                f"{record.rule_id:<27} {record.source_ip:<16} {record.detection_id}"
            )
        return 0
    finally:
        session.close()
        engine.dispose()


def _cmd_list_reports(settings: Settings, args: argparse.Namespace) -> int:
    engine, session = _open_session(settings)
    try:
        detection_id: UUID | None = None
        if args.detection_id:
            try:
                detection_id = UUID(args.detection_id)
            except ValueError:
                print(f"Invalid --detection-id UUID: {args.detection_id}", file=sys.stderr)
                return 2
        records = list_threat_reports(
            session,
            node_name=args.node,
            detection_id=detection_id,
            threat_indicator=args.indicator,
            limit=args.limit,
        )
        if not records:
            print("No threat reports recorded.")
            return 0
        header = (
            f"{'RECEIVED AT (UTC)':<20} {'NODE':<9} {'SEVERITY':<8} {'RULE':<24} "
            f"{'INDICATOR':<16} {'PAYLOAD SHA256':<16} {'REPORT ID':<36} DETECTION ID"
        )
        print(header)
        print("-" * len(header))
        for record in records:
            received = record.received_at.isoformat(timespec="seconds").replace("+00:00", "Z")
            print(
                f"{received:<20} {record.origin_node_name:<9} "
                f"{record.severity.value:<8} {record.rule_id:<24} "
                f"{record.threat_indicator:<16} {record.payload_sha256[:16]:<16} "
                f"{record.report_id!s:<36} {record.detection_id}"
            )
        return 0
    finally:
        session.close()
        engine.dispose()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis-backend-cli")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("init-db", help="Create database tables if they do not exist.")
    subparsers.add_parser(
        "seed-nodes",
        help="Create demo nodes node-a/node-b/node-c and local seed files.",
    )
    subparsers.add_parser("list-nodes", help="Show nodes, policy summaries and liveness.")
    detections_parser = subparsers.add_parser(
        "list-detections", help="Show persisted rule detections and ML anomaly alerts."
    )
    detections_parser.add_argument("--node", help="Only show detections from this node name.")
    detections_parser.add_argument("--engine", choices=["rule", "ml"], help="Filter by engine.")
    detections_parser.add_argument("--rule", help="Filter by rule_id.")
    detections_parser.add_argument("--limit", type=int, default=100, help="Maximum rows (1-500).")
    reports_parser = subparsers.add_parser(
        "list-reports", help="Show verified signed threat reports."
    )
    reports_parser.add_argument("--node", help="Only show reports originating from this node name.")
    reports_parser.add_argument(
        "--detection-id", help="Only show the report for this detection UUID."
    )
    reports_parser.add_argument(
        "--indicator", help="Only show reports for this threat indicator IP."
    )
    reports_parser.add_argument("--limit", type=int, default=100, help="Maximum rows (1-500).")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = get_settings()
    if args.command == "init-db":
        return _cmd_init_db(settings)
    if args.command == "seed-nodes":
        return _cmd_seed_nodes(settings)
    if args.command == "list-nodes":
        return _cmd_list_nodes(settings)
    if args.command == "list-detections":
        return _cmd_list_detections(settings, args)
    if args.command == "list-reports":
        return _cmd_list_reports(settings, args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
