"""Command-line entry point for running one independent AegisMesh agent."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading
from pathlib import Path

from aegis_agent.client import BackendClient, TransientBackendError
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
    if value <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return value


def _state_database_path(state_root: Path, name: str) -> Path:
    return state_root / name / "state.sqlite3"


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
        # A new identity must not inherit cached policy/heartbeat data left by
        # a deleted identity file for the same name.
        state_path.unlink(missing_ok=True)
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
