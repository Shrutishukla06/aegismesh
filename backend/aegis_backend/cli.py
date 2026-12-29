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
import json
import sys
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from aegis_backend.config import Settings, get_settings
from aegis_backend.db import create_db_engine, create_session_factory, init_db
from aegis_backend.errors import APIError
from aegis_backend.models import Event, Node
from aegis_backend.services.detections import list_detections
from aegis_backend.services.mitigation import (
    approval_decision_response,
    decide_approval,
    list_approval_records,
    list_mitigation_events,
)
from aegis_backend.services.orchestration import (
    apply_recovery_decision,
    cancel_operation,
    expire_stale_executing_operations,
    list_operation_records,
    operation_detail,
    retry_operation,
)
from aegis_backend.services.nodes import (
    get_node_public_identity,
    node_status,
    policy_snapshot,
    seed_demo_nodes,
    set_node_kill_switch,
    update_node_policy,
)
from aegis_backend.services.threat_reports import list_threat_reports
from aegis_backend.time_utils import as_utc
from aegis_contracts import (
    ApprovalDecision,
    ApprovalDecisionRequest,
    ApprovalStatus,
    KillSwitchRequest,
    MitigationLifecycleState,
    MitigationRecoveryDecision,
    PolicyMode,
    PolicyUpdateRequest,
    RecoveryDecisionRequest,
)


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


def _print_json(data: object) -> None:
    print(json.dumps(data, indent=2, sort_keys=True, default=str))


def _cmd_show_policy(settings: Settings, args: argparse.Namespace) -> int:
    engine, session = _open_session(settings)
    try:
        node = get_node_public_identity(session, args.node)
        _print_json(policy_snapshot(node).model_dump(mode="json"))
        return 0
    except APIError as exc:
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return 1
    finally:
        session.close()
        engine.dispose()


def _cmd_set_policy(settings: Settings, args: argparse.Namespace) -> int:
    engine, session = _open_session(settings)
    try:
        node = get_node_public_identity(session, args.node)
        try:
            payload = PolicyUpdateRequest(
                expected_version=args.expected_version,
                mode=PolicyMode(args.mode) if args.mode is not None else None,
                allowlist=(list(args.allowlist) if args.allowlist is not None else None),
                kill_switch=(
                    None if args.kill_switch is None else args.kill_switch == "on"
                ),
            )
        except ValidationError as exc:
            print(f"invalid policy update: {exc}", file=sys.stderr)
            return 2
        snapshot, changed = update_node_policy(
            session, node, payload, actor_id=args.actor
        )
        session.commit()
        _print_json({**snapshot.model_dump(mode="json"), "changed": changed})
        return 0
    except APIError as exc:
        session.rollback()
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return 1
    finally:
        session.close()
        engine.dispose()


def _cmd_set_kill_switch(settings: Settings, args: argparse.Namespace) -> int:
    engine, session = _open_session(settings)
    try:
        node = get_node_public_identity(session, args.node)
        payload = KillSwitchRequest(
            expected_version=args.expected_version,
            enabled=bool(args.enable),
        )
        snapshot, changed = set_node_kill_switch(
            session, node, payload, actor_id=args.actor
        )
        session.commit()
        _print_json({**snapshot.model_dump(mode="json"), "changed": changed})
        return 0
    except APIError as exc:
        session.rollback()
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return 1
    finally:
        session.close()
        engine.dispose()


def _cmd_list_approvals(settings: Settings, args: argparse.Namespace) -> int:
    engine, session = _open_session(settings)
    try:
        records = list_approval_records(
            session,
            node_name=args.node,
            status=ApprovalStatus(args.status) if args.status else None,
            limit=args.limit,
        )
        _print_json([record.model_dump(mode="json") for record in records])
        return 0
    finally:
        session.close()
        engine.dispose()


def _cmd_decide_approval(settings: Settings, args: argparse.Namespace) -> int:
    try:
        action_id = UUID(args.action_id)
    except ValueError:
        print(f"invalid --action-id UUID: {args.action_id}", file=sys.stderr)
        return 2
    engine, session = _open_session(settings)
    try:
        payload = ApprovalDecisionRequest(
            decision=ApprovalDecision(args.decision), reason=args.reason
        )
        row, changed = decide_approval(
            session, action_id, payload, actor_id=args.actor
        )
        session.commit()
        response = approval_decision_response(session, row, duplicate=not changed)
        _print_json(response.model_dump(mode="json"))
        return 0
    except APIError as exc:
        session.rollback()
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return 1
    finally:
        session.close()
        engine.dispose()


def _cmd_list_mitigation_audit(settings: Settings, args: argparse.Namespace) -> int:
    engine, session = _open_session(settings)
    try:
        records = list_mitigation_events(
            session,
            node_name=args.node,
            action=args.action,
            limit=args.limit,
        )
        _print_json([record.model_dump(mode="json") for record in records])
        return 0
    finally:
        session.close()
        engine.dispose()


def _parse_uuid(value: str, label: str) -> UUID | None:
    try:
        return UUID(value)
    except ValueError:
        print(f"invalid --{label} UUID: {value}", file=sys.stderr)
        return None


def _cmd_list_operations(settings: Settings, args: argparse.Namespace) -> int:
    engine, session = _open_session(settings)
    try:
        if expire_stale_executing_operations(session, settings):
            session.commit()
        records = list_operation_records(
            session,
            node_name=args.node,
            state=(
                MitigationLifecycleState(args.state) if args.state else None
            ),
            limit=args.limit,
        )
        _print_json([record.model_dump(mode="json") for record in records])
        return 0
    finally:
        session.close()
        engine.dispose()


def _cmd_show_operation(settings: Settings, args: argparse.Namespace) -> int:
    action_id = _parse_uuid(args.action_id, "action-id")
    if action_id is None:
        return 2
    engine, session = _open_session(settings)
    try:
        if expire_stale_executing_operations(session, settings):
            session.commit()
        detail = operation_detail(session, action_id)
        _print_json(detail.model_dump(mode="json"))
        return 0
    except APIError as exc:
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return 1
    finally:
        session.close()
        engine.dispose()


def _cmd_cancel_operation(settings: Settings, args: argparse.Namespace) -> int:
    action_id = _parse_uuid(args.action_id, "action-id")
    if action_id is None:
        return 2
    engine, session = _open_session(settings)
    try:
        result = cancel_operation(
            session, action_id, actor_id=args.actor, reason=args.reason
        )
        session.commit()
        _print_json(result.model_dump(mode="json"))
        return 0
    except APIError as exc:
        session.rollback()
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return 1
    finally:
        session.close()
        engine.dispose()


def _cmd_retry_operation(settings: Settings, args: argparse.Namespace) -> int:
    action_id = _parse_uuid(args.action_id, "action-id")
    if action_id is None:
        return 2
    engine, session = _open_session(settings)
    try:
        result = retry_operation(
            session, action_id, actor_id=args.actor, reason=args.reason
        )
        session.commit()
        _print_json(result.model_dump(mode="json"))
        return 0
    except APIError as exc:
        session.rollback()
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return 1
    finally:
        session.close()
        engine.dispose()


def _cmd_recover_operation(settings: Settings, args: argparse.Namespace) -> int:
    action_id = _parse_uuid(args.action_id, "action-id")
    if action_id is None:
        return 2
    engine, session = _open_session(settings)
    try:
        payload = RecoveryDecisionRequest(
            decision=MitigationRecoveryDecision(args.decision), reason=args.reason
        )
        result = apply_recovery_decision(
            session, action_id, payload, actor_id=args.actor
        )
        session.commit()
        _print_json(result.model_dump(mode="json"))
        return 0
    except APIError as exc:
        session.rollback()
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return 1
    finally:
        session.close()
        engine.dispose()


def _cmd_list_events(settings: Settings, args: argparse.Namespace) -> int:
    engine, session = _open_session(settings)
    try:
        statement = select(Event)
        if args.action:
            statement = statement.where(Event.action == args.action)
        statement = statement.order_by(Event.occurred_at.asc(), Event.id.asc()).limit(
            max(1, min(args.limit, 500))
        )
        events = list(session.scalars(statement))
        _print_json(
            [
                {
                    "id": event.id,
                    "occurred_at": as_utc(event.occurred_at).isoformat(),
                    "actor_type": event.actor_type,
                    "actor_id": event.actor_id,
                    "action": event.action,
                    "entity_type": event.entity_type,
                    "entity_id": event.entity_id,
                    "details": dict(event.details or {}),
                }
                for event in events
            ]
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

    policy_parser = subparsers.add_parser(
        "show-policy", help="Show one node's current policy snapshot as JSON."
    )
    policy_parser.add_argument("--node", required=True, help="Node name, e.g. node-a.")

    set_policy_parser = subparsers.add_parser(
        "set-policy", help="Update one node's policy with optimistic version checking."
    )
    set_policy_parser.add_argument("--node", required=True)
    set_policy_parser.add_argument("--expected-version", type=int, required=True)
    set_policy_parser.add_argument("--mode", choices=["off", "approval", "auto"])
    set_policy_parser.add_argument(
        "--allowlist",
        nargs="*",
        help="Space-separated CIDRs (pass flag with no values to clear).",
    )
    set_policy_parser.add_argument(
        "--kill-switch",
        choices=["on", "off"],
        help="Set the kill switch while applying the policy update.",
    )
    set_policy_parser.add_argument(
        "--actor", default="operator", help="Audit actor id written to events."
    )

    kill_parser = subparsers.add_parser(
        "set-kill-switch", help="Enable or disable one node's emergency kill switch."
    )
    kill_parser.add_argument("--node", required=True)
    kill_parser.add_argument("--expected-version", type=int, required=True)
    kill_group = kill_parser.add_mutually_exclusive_group(required=True)
    kill_group.add_argument("--enable", action="store_true")
    kill_group.add_argument("--disable", action="store_true")
    kill_parser.add_argument("--actor", default="operator")

    approvals_parser = subparsers.add_parser(
        "list-approvals", help="Show mitigation approval requests as JSON."
    )
    approvals_parser.add_argument("--node", help="Filter by node name.")
    approvals_parser.add_argument(
        "--status", choices=["pending", "approved", "rejected"]
    )
    approvals_parser.add_argument("--limit", type=int, default=500)

    decide_parser = subparsers.add_parser(
        "decide-approval", help="Approve or reject one pending simulated action."
    )
    decide_parser.add_argument("--action-id", required=True)
    decide_parser.add_argument("--decision", choices=["approve", "reject"], required=True)
    decide_parser.add_argument("--reason")
    decide_parser.add_argument("--actor", default="operator")

    audit_parser = subparsers.add_parser(
        "list-mitigation-audit",
        help="Show mirrored agent mitigation audit events as JSON.",
    )
    audit_parser.add_argument("--node", help="Filter by node name.")
    audit_parser.add_argument("--action", help="Filter by audit action.")
    audit_parser.add_argument("--limit", type=int, default=500)

    operations_parser = subparsers.add_parser(
        "list-operations",
        help="Show M7 mitigation operations/lifecycle states as JSON.",
    )
    operations_parser.add_argument("--node", help="Filter by node name.")
    operations_parser.add_argument(
        "--state", choices=[state.value for state in MitigationLifecycleState]
    )
    operations_parser.add_argument("--limit", type=int, default=500)

    operation_parser = subparsers.add_parser(
        "show-operation",
        help="Show one mitigation operation with attempts, transitions and recovery choices.",
    )
    operation_parser.add_argument("--action-id", required=True)

    cancel_parser = subparsers.add_parser(
        "cancel-operation", help="Cancel an eligible mitigation operation."
    )
    cancel_parser.add_argument("--action-id", required=True)
    cancel_parser.add_argument("--reason")
    cancel_parser.add_argument("--actor", default="operator")

    retry_parser = subparsers.add_parser(
        "retry-operation",
        help="Requeue a failed operation within retry limits and backoff.",
    )
    retry_parser.add_argument("--action-id", required=True)
    retry_parser.add_argument("--reason")
    retry_parser.add_argument("--actor", default="operator")

    recover_parser = subparsers.add_parser(
        "recover-operation",
        help="Apply an explicit recovery decision to a recovery-required operation.",
    )
    recover_parser.add_argument("--action-id", required=True)
    recover_parser.add_argument(
        "--decision",
        choices=[decision.value for decision in MitigationRecoveryDecision],
        required=True,
    )
    recover_parser.add_argument("--reason")
    recover_parser.add_argument("--actor", default="operator")

    events_parser = subparsers.add_parser(
        "list-events", help="Show backend audit events (policy/approval/etc.) as JSON."
    )
    events_parser.add_argument("--action", help="Filter by audit action.")
    events_parser.add_argument("--limit", type=int, default=100)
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
    if args.command == "show-policy":
        return _cmd_show_policy(settings, args)
    if args.command == "set-policy":
        return _cmd_set_policy(settings, args)
    if args.command == "set-kill-switch":
        return _cmd_set_kill_switch(settings, args)
    if args.command == "list-approvals":
        return _cmd_list_approvals(settings, args)
    if args.command == "decide-approval":
        return _cmd_decide_approval(settings, args)
    if args.command == "list-mitigation-audit":
        return _cmd_list_mitigation_audit(settings, args)
    if args.command == "list-operations":
        return _cmd_list_operations(settings, args)
    if args.command == "show-operation":
        return _cmd_show_operation(settings, args)
    if args.command == "cancel-operation":
        return _cmd_cancel_operation(settings, args)
    if args.command == "retry-operation":
        return _cmd_retry_operation(settings, args)
    if args.command == "recover-operation":
        return _cmd_recover_operation(settings, args)
    if args.command == "list-events":
        return _cmd_list_events(settings, args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
