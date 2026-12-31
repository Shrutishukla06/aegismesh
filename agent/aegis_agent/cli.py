"""Command-line entry point for running one independent AegisMesh agent."""

from __future__ import annotations

import argparse
import json
import logging
import math
import signal
import sys
import threading
from pathlib import Path
from uuid import UUID

from aegis_agent.client import (
    BackendClient,
    BackendHTTPError,
    BackendProtocolError,
    TransientBackendError,
)
from aegis_agent.identity import (
    IdentityError,
    identity_path,
    load_identity,
    resolve_identity,
    validate_agent_name,
)
from aegis_agent.local_state import LocalState
from aegis_agent.logging_config import configure_logging
from aegis_agent.runtime import AgentFatalError, AgentRuntime

logger = logging.getLogger("aegis_agent.cli")


def _positive_float(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than zero")
    return value


def _report_limit(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 1 <= value <= 500:
        raise argparse.ArgumentTypeError("must be between 1 and 500")
    return value


def _state_database_path(state_root: Path, name: str) -> Path:
    return state_root / name / "state.sqlite3"


def _clear_inherited_local_state(state_root: Path, name: str) -> None:
    """Remove local caches left by a deleted identity with the same name."""

    for filename in ("state.sqlite3", "intel.sqlite3", "mitigation.sqlite3"):
        (state_root / name / filename).unlink(missing_ok=True)


def _cmd_run(args: argparse.Namespace) -> int:
    configure_logging(args.log_level)
    state_root = Path(args.state_root)
    try:
        validate_agent_name(args.name)
        identity, id_path, created = resolve_identity(
            state_root,
            args.name,
            seed_file=Path(args.seed_file) if args.seed_file else None,
            backend_url=args.backend_url,
        )
    except IdentityError as exc:
        logger.error("identity error: %s", exc)
        return 2

    state_path = _state_database_path(state_root, args.name)
    if created:
        # A new identity must not inherit cached policy/heartbeat/intel data
        # left by a deleted identity file for the same name.
        _clear_inherited_local_state(state_root, args.name)
        logger.info("created local identity for %s at %s", args.name, id_path)

    state = LocalState(state_path)
    client = BackendClient(identity.backend_url, identity.api_key, timeout=args.timeout)
    runtime = AgentRuntime(
        identity=identity,
        identity_path=id_path,
        state=state,
        client=client,
        heartbeat_interval_override=args.heartbeat_interval,
    )

    try:
        if args.once:
            try:
                heartbeat = runtime.step()
            except TransientBackendError as exc:
                logger.error("backend unavailable: %s", exc)
                return 2
            except AgentFatalError as exc:
                logger.error("agent error: %s", exc)
                return 1
            print(
                json.dumps(
                    {
                        "node_id": str(heartbeat.node_id),
                        "name": heartbeat.name,
                        "status": heartbeat.status,
                        "server_time": heartbeat.server_time.isoformat(),
                        "policy": heartbeat.policy.model_dump(mode="json"),
                        "heartbeat_count": state.get_json("heartbeat_count", 0),
                    },
                    indent=2,
                )
            )
            return 0

        stop_event = threading.Event()

        def _request_stop(signum, _frame) -> None:
            logger.info("shutdown signal received (%s); stopping after current step", signum)
            stop_event.set()

        for signal_name in ("SIGINT", "SIGTERM"):
            signal_value = getattr(signal, signal_name, None)
            if signal_value is None:
                continue
            try:
                signal.signal(signal_value, _request_stop)
            except (ValueError, OSError):  # not main thread / unsupported platform
                pass

        return runtime.run(stop_event)
    finally:
        client.close()
        state.close()


def _ensure_registered(
    *, identity, id_path: Path, state_root: Path, timeout: float
) -> None:
    """Register the local identity once if it has never registered."""

    if identity.registered:
        return
    state = LocalState(_state_database_path(state_root, identity.name))
    client = BackendClient(identity.backend_url, identity.api_key, timeout=timeout)
    runtime = AgentRuntime(
        identity=identity,
        identity_path=id_path,
        state=state,
        client=client,
    )
    try:
        runtime.step()
    finally:
        client.close()
        state.close()


def _print_replay_summary(result, node_name: str) -> None:
    analysis = result.analysis
    stats = analysis.stats
    print(f"PCAP: {analysis.pcap_path}")
    print(
        "Packets: "
        f"total={stats.total_packets} ip={stats.ip_packets} tcp={stats.tcp_packets} "
        f"udp={stats.udp_packets} non_ip={stats.non_ip_packets} "
        f"unsupported={stats.unsupported_packets} malformed={stats.malformed_packets}"
    )
    print(
        f"Flows: {len(analysis.flows)} | "
        f"rule detections: {len(analysis.rule_detections)} | "
        f"ML anomaly alerts: {len(analysis.ml_detections)}"
    )

    def show_group(label: str, detections) -> None:
        if not detections:
            print(f"\n{label}: none")
            return
        print(f"\n{label}: {len(detections)}")
        for detection in detections:
            print(
                f"  - rule_id={detection.rule_id} engine={detection.engine.value} "
                f"severity={detection.severity.value} informational={detection.informational} "
                f"source={detection.source_ip} destination={detection.destination_ip}"
            )
            print(f"    id={detection.detection_id}")
            print(f"    {detection.title}: {detection.explanation}")

    show_group("RULE DETECTIONS", analysis.rule_detections)
    show_group("ML ANOMALY ALERTS (informational only)", analysis.ml_detections)
    print(
        f"\nSubmitted under {node_name}: {len(result.accepted)} accepted "
        f"({result.duplicates} duplicate replay(s))"
    )


def _cmd_train_ml(args: argparse.Namespace) -> int:
    configure_logging(args.log_level)
    from aegis_agent.ml import ModelError, train_isolation_forest
    from aegis_agent.pcap import PcapError

    try:
        result = train_isolation_forest(
            Path(args.benign_pcap),
            Path(args.model_path),
            n_estimators=args.n_estimators,
            contamination=args.contamination,
            random_state=args.random_state,
        )
    except (PcapError, ModelError) as exc:
        logger.error("ML training failed: %s", exc)
        return 2

    metadata = result.metadata
    print("Trained informational Isolation Forest anomaly detector.")
    print(f"  training capture : {metadata.training_source}")
    print(f"  training flows   : {metadata.training_flow_count}")
    print(f"  feature schema   : v{metadata.feature_schema_version} ({len(metadata.feature_names)} features)")
    print(f"  pipeline         : {' -> '.join(metadata.pipeline_steps)}")
    print(
        f"  hyperparameters  : n_estimators={metadata.n_estimators} "
        f"contamination={metadata.contamination} random_state={metadata.random_state}"
    )
    print(
        f"  training anomalies at threshold {metadata.decision_threshold}: "
        f"{metadata.training_anomaly_count} ({metadata.training_anomaly_rate:.2%})"
    )
    print(f"  model            : {result.model_path}")
    print(f"  metadata         : {result.metadata_path}")
    print("Note: trained on clearly documented SYNTHETIC benign traffic; not real-world validation.")
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    # Imports are local so plain 'run'/'show' do not load the Scapy stack.
    from aegis_agent.pcap import PcapError
    from aegis_agent.replay import replay_pcap

    configure_logging(args.log_level)
    state_root = Path(args.state_root)

    anomaly_detector = None
    if not args.skip_ml:
        from aegis_agent.ml import ModelError, load_anomaly_detector

        try:
            anomaly_detector = load_anomaly_detector(Path(args.model_path))
        except ModelError as exc:
            logger.error(
                "ML model unavailable: %s Run 'aegis_agent train-ml' first or pass --skip-ml.",
                exc,
            )
            return 2

    try:
        validate_agent_name(args.name)
        identity, id_path, created = resolve_identity(
            state_root,
            args.name,
            seed_file=Path(args.seed_file) if args.seed_file else None,
            backend_url=args.backend_url,
        )
        if created:
            _clear_inherited_local_state(state_root, args.name)
        _ensure_registered(
            identity=identity,
            id_path=id_path,
            state_root=state_root,
            timeout=args.timeout,
        )
    except IdentityError as exc:
        logger.error("identity error: %s", exc)
        return 2
    except TransientBackendError as exc:
        logger.error("backend unavailable during registration: %s", exc)
        return 2
    except AgentFatalError as exc:
        logger.error("agent error: %s", exc)
        return 1

    client = BackendClient(identity.backend_url, identity.api_key, timeout=args.timeout)
    try:
        result = replay_pcap(
            client, Path(args.pcap), anomaly_detector=anomaly_detector
        )
    except PcapError as exc:
        logger.error("PCAP error: %s", exc)
        return 2
    except TransientBackendError as exc:
        logger.error("backend unavailable: %s", exc)
        return 2
    except BackendHTTPError as exc:
        logger.error(
            "backend rejected detection submission: HTTP %s %s (%s)",
            exc.status_code,
            exc.code,
            exc.message,
        )
        return 1
    except BackendProtocolError as exc:
        logger.error("backend protocol error: %s", exc)
        return 1
    finally:
        client.close()

    _print_replay_summary(result, identity.name)
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    from aegis_agent.reports import (
        ThreatReportError,
        get_or_create_signed_report,
        is_actionable_detection,
        report_state_key,
        signed_report_from_record,
    )

    configure_logging(args.log_level)
    state_root = Path(args.state_root)
    try:
        validate_agent_name(args.name)
        identity, id_path, created = resolve_identity(
            state_root,
            args.name,
            seed_file=Path(args.seed_file) if args.seed_file else None,
            backend_url=args.backend_url,
        )
        if created:
            _clear_inherited_local_state(state_root, args.name)
        _ensure_registered(
            identity=identity,
            id_path=id_path,
            state_root=state_root,
            timeout=args.timeout,
        )
    except IdentityError as exc:
        logger.error("identity error: %s", exc)
        return 2
    except TransientBackendError as exc:
        logger.error("backend unavailable during registration: %s", exc)
        return 2
    except AgentFatalError as exc:
        logger.error("agent error: %s", exc)
        return 1

    state = LocalState(_state_database_path(state_root, identity.name))
    client = BackendClient(identity.backend_url, identity.api_key, timeout=args.timeout)
    try:
        detections = client.list_detections(node=identity.name, limit=args.limit)
        existing_reports = client.list_threat_reports(node=identity.name, limit=500)
        existing_by_detection = {record.detection_id: record for record in existing_reports}

        owned_eligible = [
            detection
            for detection in detections
            if detection.node_id == identity.node_id
            and detection.node_name == identity.name
            and is_actionable_detection(detection)
        ]

        if args.detection_id:
            try:
                target_id = UUID(args.detection_id)
            except ValueError:
                logger.error("invalid --detection-id: %s", args.detection_id)
                return 2
            match = next(
                (item for item in detections if item.detection_id == target_id), None
            )
            if match is None:
                logger.error(
                    "detection %s was not found for node %s", target_id, identity.name
                )
                return 1
            if match.node_id != identity.node_id or match.node_name != identity.name:
                logger.error("detection %s does not belong to %s", target_id, identity.name)
                return 1
            if not is_actionable_detection(match):
                logger.error(
                    "detection %s is not reportable (engine=%s informational=%s "
                    "severity=%s): only actionable rule detections can be reported",
                    target_id,
                    match.engine.value,
                    match.informational,
                    match.severity.value,
                )
                return 1
            selected = [match]
        else:
            selected = [
                item
                for item in owned_eligible
                if item.detection_id not in existing_by_detection
            ]

        if not selected:
            print(f"No eligible threat reports to submit for {identity.name}.")
            return 0

        submitted = []
        for detection in selected:
            existing_record = existing_by_detection.get(detection.detection_id)
            if existing_record is not None:
                # Explicit repeat: resubmit the exact already-stored report so
                # the backend handles it idempotently as a duplicate.
                report = signed_report_from_record(existing_record)
                state.set_json(
                    report_state_key(detection.detection_id),
                    report.model_dump(mode="json"),
                )
            else:
                report, _created = get_or_create_signed_report(detection, identity, state)
            response = client.submit_threat_report(report)
            submitted.append((detection, response))
    except ThreatReportError as exc:
        logger.error("threat report error: %s", exc)
        return 1
    except TransientBackendError as exc:
        logger.error("backend unavailable: %s", exc)
        return 2
    except BackendHTTPError as exc:
        logger.error(
            "backend rejected threat report: HTTP %s %s (%s)",
            exc.status_code,
            exc.code,
            exc.message,
        )
        return 1
    except BackendProtocolError as exc:
        logger.error("backend protocol error: %s", exc)
        return 1
    finally:
        client.close()
        state.close()

    duplicates = sum(1 for _detection, response in submitted if response.duplicate)
    print(
        f"Threat reports for {identity.name}: {len(submitted)} submitted "
        f"({duplicates} idempotent duplicate(s))"
    )
    for _detection, response in submitted:
        record = response.report
        status = "duplicate" if response.duplicate else "accepted"
        print(
            f"  - {status}: report_id={record.report_id} detection_id={record.detection_id}"
        )
        print(
            f"    rule={record.rule_id} severity={record.severity.value} "
            f"indicator={record.threat_indicator} engine={record.engine}"
        )
        print(f"    payload_sha256={record.payload_sha256}")
        print(f"    signature={record.signature}")
        print(f"    received_at={record.received_at.isoformat()}")
    return 0


def _cmd_sync_intel(args: argparse.Namespace) -> int:
    configure_logging(args.log_level)
    state_root = Path(args.state_root)
    try:
        validate_agent_name(args.name)
        identity, id_path, created = resolve_identity(
            state_root,
            args.name,
            seed_file=Path(args.seed_file) if args.seed_file else None,
            backend_url=args.backend_url,
        )
        if created:
            _clear_inherited_local_state(state_root, args.name)
        _ensure_registered(
            identity=identity,
            id_path=id_path,
            state_root=state_root,
            timeout=args.timeout,
        )
    except IdentityError as exc:
        logger.error("identity error: %s", exc)
        return 2
    except TransientBackendError as exc:
        logger.error("backend unavailable during registration: %s", exc)
        return 2
    except AgentFatalError as exc:
        logger.error("agent error: %s", exc)
        return 1

    client = BackendClient(identity.backend_url, identity.api_key, timeout=args.timeout)
    try:
        from aegis_agent.intel import sync_intel

        result = sync_intel(identity, client, state_root)
    except TransientBackendError as exc:
        logger.error("backend unavailable: %s", exc)
        return 2
    except BackendHTTPError as exc:
        logger.error("backend rejected sync: HTTP %s %s (%s)", exc.status_code, exc.code, exc.message)
        return 1
    except BackendProtocolError as exc:
        logger.error("backend protocol error: %s", exc)
        return 1
    finally:
        client.close()

    print(
        f"Threat intelligence for {identity.name}: "
        f"{result['received']} received, {result['rejected']} rejected, "
        f"{result['pages']} page(s) processed"
    )
    if not result.get("complete", False):
        logger.error("threat intelligence sync did not complete; cursor not fully advanced")
        return 1
    return 0


def _cmd_mitigate(args: argparse.Namespace) -> int:
    from aegis_agent.mitigation import (
        MitigationError,
        evaluate_policy_with_backend,
        mitigation_db_path,
        run_mitigation_cycle,
    )
    from aegis_agent.policy import PolicyError

    configure_logging(args.log_level)
    state_root = Path(args.state_root)
    try:
        validate_agent_name(args.name)
        identity, id_path, created = resolve_identity(
            state_root,
            args.name,
            seed_file=Path(args.seed_file) if args.seed_file else None,
            backend_url=args.backend_url,
        )
        if created:
            _clear_inherited_local_state(state_root, args.name)
        _ensure_registered(
            identity=identity,
            id_path=id_path,
            state_root=state_root,
            timeout=args.timeout,
        )
    except IdentityError as exc:
        logger.error("identity error: %s", exc)
        return 2
    except TransientBackendError as exc:
        logger.error("backend unavailable during registration: %s", exc)
        return 2
    except AgentFatalError as exc:
        logger.error("agent error: %s", exc)
        return 1

    client = BackendClient(identity.backend_url, identity.api_key, timeout=args.timeout)
    try:
        if args.dry_run:
            result = evaluate_policy_with_backend(identity, client, state_root)
        else:
            result = run_mitigation_cycle(identity, client, state_root)
    except TransientBackendError as exc:
        logger.error("backend unavailable: %s", exc)
        return 2
    except BackendHTTPError as exc:
        logger.error(
            "backend rejected mitigation operation: HTTP %s %s (%s)",
            exc.status_code,
            exc.code,
            exc.message,
        )
        return 1
    except BackendProtocolError as exc:
        logger.error("backend protocol error: %s", exc)
        return 1
    except (PolicyError, MitigationError) as exc:
        logger.error("mitigation refused (fail closed): %s", exc)
        return 1
    finally:
        client.close()

    print(json.dumps(result, indent=2, sort_keys=True))
    if args.dry_run:
        return 0
    deferred_types = [
        result.get("approvals", {}).get("sync_error_type"),
        result.get("operations", {}).get("sync_error_type"),
        result.get("audit_error_type"),
    ]
    deferred_types = [item for item in deferred_types if item]
    if not deferred_types:
        return 0
    if all(item == "TransientBackendError" for item in deferred_types):
        logger.error("some mitigation synchronization is pending retry")
        return 2
    logger.error("some mitigation synchronization failed")
    return 1


def _cmd_show_mitigations(args: argparse.Namespace) -> int:
    from aegis_agent.mitigation import MitigationError, MitigationStore, mitigation_db_path
    from aegis_agent.policy import PolicyError

    state_root = Path(args.state_root)
    path = identity_path(state_root, args.name)
    try:
        identity = load_identity(path)
    except IdentityError as exc:
        print(f"Cannot show mitigation state: {exc}", file=sys.stderr)
        return 2

    summary: dict[str, object] = {
        "name": identity.name,
        "node_id": str(identity.node_id),
        "cached_policy": None,
        "decisions": [],
        "actions": [],
        "simulated_blocks": [],
        "events": [],
        "pending_audit_events": 0,
        "schema_versions": [],
        "operations": [],
        "attempts": [],
        "transitions": [],
    }
    db_path = mitigation_db_path(state_root, args.name)
    if db_path.exists():
        try:
            with MitigationStore(db_path) as store:
                local = store.summary(identity.node_id)
        except (PolicyError, MitigationError) as exc:
            print(f"Cannot read mitigation state: {exc}", file=sys.stderr)
            return 1
        summary.update(local)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    state_root = Path(args.state_root)
    path = identity_path(state_root, args.name)
    try:
        identity = load_identity(path)
    except IdentityError as exc:
        print(f"Cannot show identity: {exc}", file=sys.stderr)
        return 2

    # Deliberately omit api_key and private_key_pem from this output.
    summary: dict[str, object] = {
        "name": identity.name,
        "node_id": str(identity.node_id),
        "backend_url": identity.backend_url,
        "public_key": identity.public_key,
        "key_fingerprint": identity.key_fingerprint,
        "registered": identity.registered,
        "registered_at": identity.registered_at,
        "created_at": identity.created_at,
        "identity_file": str(path),
    }
    state_path = _state_database_path(state_root, args.name)
    if state_path.exists():
        with LocalState(state_path) as state:
            summary["local_state"] = {
                "heartbeat_count": state.get_json("heartbeat_count", 0),
                "last_heartbeat": state.get_json("last_heartbeat"),
                "cached_policy": state.get_json("cached_policy"),
                "last_error": state.get_json("last_error"),
            }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis-agent",
        description="Run one independent AegisMesh agent process.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="Register (first run) and send heartbeats.")
    run_parser.add_argument("--name", required=True, help="Agent/node name, e.g. node-a")
    run_parser.add_argument(
        "--seed-file",
        help="One-time seed file from 'seed-nodes'; required only on first run.",
    )
    run_parser.add_argument(
        "--state-root",
        default="runtime/agents",
        help="Directory holding each agent's private local state (default: runtime/agents).",
    )
    run_parser.add_argument(
        "--backend-url",
        help="Override the backend URL from the seed file (first run only).",
    )
    run_parser.add_argument(
        "--heartbeat-interval",
        type=_positive_float,
        help="Override the backend-provided heartbeat interval (seconds).",
    )
    run_parser.add_argument("--timeout", type=_positive_float, default=5.0, help="HTTP timeout (seconds).")
    run_parser.add_argument(
        "--once",
        action="store_true",
        help="Register if needed, send one heartbeat, print the result and exit.",
    )
    run_parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    run_parser.set_defaults(handler=_cmd_run)

    replay_parser = subparsers.add_parser(
        "replay",
        help="Replay an offline PCAP/PCAPNG, extract flows, detect and submit detections.",
    )
    replay_parser.add_argument("--name", required=True, help="Agent/node name, e.g. node-a")
    replay_parser.add_argument("--pcap", required=True, help="PCAP or PCAPNG file to replay")
    replay_parser.add_argument(
        "--seed-file",
        help="Seed file for a first-time identity (not needed after 'run' has registered).",
    )
    replay_parser.add_argument(
        "--state-root",
        default="runtime/agents",
        help="Directory holding each agent's private local state (default: runtime/agents).",
    )
    replay_parser.add_argument(
        "--backend-url",
        help="Override the backend URL from the seed file (first run only).",
    )
    replay_parser.add_argument("--timeout", type=_positive_float, default=5.0, help="HTTP timeout (seconds).")
    replay_parser.add_argument(
        "--model-path",
        default="runtime/models/isolation_forest.joblib",
        help="Persisted Isolation Forest model to use for informational anomaly scoring.",
    )
    replay_parser.add_argument(
        "--skip-ml",
        action="store_true",
        help="Run rule-based detection only and do not load or run the ML model.",
    )
    replay_parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    replay_parser.set_defaults(handler=_cmd_replay)

    train_parser = subparsers.add_parser(
        "train-ml",
        help="Train and locally persist the informational Isolation Forest model on benign PCAP flows.",
    )
    train_parser.add_argument(
        "--benign-pcap",
        default="samples/pcap/benign-baseline.pcap",
        help="Benign PCAP used to extract training flows.",
    )
    train_parser.add_argument(
        "--model-path",
        default="runtime/models/isolation_forest.joblib",
        help="Where to write the joblib model and its metadata JSON sidecar.",
    )
    train_parser.add_argument("--n-estimators", type=int, default=100)
    train_parser.add_argument("--contamination", type=_positive_float, default=0.05)
    train_parser.add_argument("--random-state", type=int, default=42)
    train_parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    train_parser.set_defaults(handler=_cmd_train_ml)

    report_parser = subparsers.add_parser(
        "report",
        help="Create, sign and submit threat reports for actionable rule detections.",
    )
    report_parser.add_argument("--name", required=True, help="Agent/node name, e.g. node-a")
    report_parser.add_argument(
        "--detection-id",
        help=(
            "Report one specific detection. If it is already reported, the exact stored "
            "signed report is resubmitted idempotently."
        ),
    )
    report_parser.add_argument(
        "--seed-file",
        help="Seed file for a first-time identity (not needed after 'run' has registered).",
    )
    report_parser.add_argument(
        "--state-root",
        default="runtime/agents",
        help="Directory holding each agent's private local state (default: runtime/agents).",
    )
    report_parser.add_argument(
        "--backend-url",
        help="Override the backend URL from the seed file (first run only).",
    )
    report_parser.add_argument(
        "--limit",
        type=_report_limit,
        default=500,
        help="Maximum detections to inspect (1-500, default 500).",
    )
    report_parser.add_argument(
        "--timeout", type=_positive_float, default=5.0, help="HTTP timeout (seconds)."
    )
    report_parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    report_parser.set_defaults(handler=_cmd_report)

    sync_parser = subparsers.add_parser(
        "sync-intel",
        help="Fetch, independently verify and store shared threat intelligence.",
    )
    sync_parser.add_argument("--name", required=True, help="Agent/node name, e.g. node-b")
    sync_parser.add_argument(
        "--seed-file",
        help="Seed file for a first-time identity (not needed after 'run' has registered).",
    )
    sync_parser.add_argument(
        "--state-root",
        default="runtime/agents",
        help="Directory holding each agent's private local state (default: runtime/agents).",
    )
    sync_parser.add_argument(
        "--backend-url",
        help="Override the backend URL from the seed file (first run only).",
    )
    sync_parser.add_argument(
        "--timeout", type=_positive_float, default=5.0, help="HTTP timeout (seconds)."
    )
    sync_parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    sync_parser.set_defaults(handler=_cmd_sync_intel)

    mitigate_parser = subparsers.add_parser(
        "mitigate",
        help=(
            "Fetch policy, evaluate locally verified intel, simulate permitted "
            "blocks and synchronize approvals/audit."
        ),
    )
    mitigate_parser.add_argument("--name", required=True, help="Agent/node name, e.g. node-a")
    mitigate_parser.add_argument(
        "--seed-file",
        help="Seed file for a first-time identity (not needed after 'run' has registered).",
    )
    mitigate_parser.add_argument(
        "--state-root",
        default="runtime/agents",
        help="Directory holding each agent's private local state (default: runtime/agents).",
    )
    mitigate_parser.add_argument(
        "--backend-url",
        help="Override the backend URL from the seed file (first run only).",
    )
    mitigate_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Persist policy decisions only; do not create or execute mitigation actions.",
    )
    mitigate_parser.add_argument(
        "--timeout", type=_positive_float, default=5.0, help="HTTP timeout (seconds)."
    )
    mitigate_parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    mitigate_parser.set_defaults(handler=_cmd_mitigate)

    show_mitigations_parser = subparsers.add_parser(
        "show-mitigations",
        help="Show local policy decisions, simulated actions, blocks and audit outbox.",
    )
    show_mitigations_parser.add_argument("--name", required=True)
    show_mitigations_parser.add_argument("--state-root", default="runtime/agents")
    show_mitigations_parser.set_defaults(handler=_cmd_show_mitigations)

    show_parser = subparsers.add_parser(
        "show",
        help="Show non-secret local identity details and cached state.",
    )
    show_parser.add_argument("--name", required=True)
    show_parser.add_argument("--state-root", default="runtime/agents")
    show_parser.set_defaults(handler=_cmd_show)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":
    sys.exit(main())
