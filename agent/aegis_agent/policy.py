"""Local policy validation and pure policy decision rules (M6).

Each agent evaluates its own policy snapshot. This module contains no trust in
backend approval decisions and no OS/network side effects.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Iterable

from aegis_contracts import (
    MitigationDecisionOutcome,
    MitigationDecisionReason,
    PolicyMode,
    PolicySnapshot,
)


class PolicyError(ValueError):
    """A local policy is invalid, corrupt, stale or conflicting."""


class PolicyStaleError(PolicyError):
    """A policy snapshot is older than the durable local policy version."""


class PolicyConflictError(PolicyError):
    """A policy snapshot reuses a version with different content."""


@dataclass(frozen=True)
class PolicyEvaluation:
    outcome: MitigationDecisionOutcome
    reason: MitigationDecisionReason


def _ip_network_strict(entry: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        return ipaddress.ip_network(entry, strict=False)
    except (ValueError, TypeError) as exc:
        raise PolicyError(f"Invalid allowlist CIDR entry: {entry!r}") from exc


def is_allowlisted(indicator: str, allowlist: Iterable[str]) -> bool:
    """Return True when the IP belongs to any allowlist CIDR.

    Invalid indicators return True (fail closed: never simulate a block for an
    unparseable indicator). Invalid allowlist entries raise :class:`PolicyError`
    so callers refuse mitigation instead of silently ignoring a broken list.
    """

    try:
        address = ipaddress.ip_address(indicator)
    except ValueError:
        return True
    entries = list(allowlist)
    networks = [_ip_network_strict(entry) for entry in entries]
    for network in networks:
        try:
            if address in network:
                return True
        except TypeError:
            # IPv4 address versus IPv6 network, or the reverse.
            continue
    return False


def evaluate_policy(
    policy: PolicySnapshot,
    indicator: str,
    *,
    verified_actionable: bool,
    existing_action: bool,
) -> PolicyEvaluation:
    """Evaluate the ordered local mitigation gates.

    Precedence is deliberately conservative: unverified/non-actionable input,
    kill switch, off mode, allowlist, duplicate action, then mode-specific
    execution (auto) or approval requirement.
    """

    if not verified_actionable:
        return PolicyEvaluation(
            MitigationDecisionOutcome.NO_ACTION,
            MitigationDecisionReason.REPORT_NOT_ACTIONABLE_OR_UNVERIFIED,
        )
    if policy.kill_switch:
        return PolicyEvaluation(
            MitigationDecisionOutcome.NO_ACTION,
            MitigationDecisionReason.KILL_SWITCH,
        )
    if policy.mode == PolicyMode.OFF:
        return PolicyEvaluation(
            MitigationDecisionOutcome.NO_ACTION,
            MitigationDecisionReason.MODE_OFF,
        )
    if is_allowlisted(indicator, policy.allowlist):
        return PolicyEvaluation(
            MitigationDecisionOutcome.NO_ACTION,
            MitigationDecisionReason.ALLOWLISTED,
        )
    if existing_action:
        return PolicyEvaluation(
            MitigationDecisionOutcome.NO_ACTION,
            MitigationDecisionReason.DUPLICATE_ACTION,
        )
    if policy.mode == PolicyMode.AUTO:
        return PolicyEvaluation(
            MitigationDecisionOutcome.EXECUTE,
            MitigationDecisionReason.AUTO_MODE,
        )
    if policy.mode == PolicyMode.APPROVAL:
        return PolicyEvaluation(
            MitigationDecisionOutcome.APPROVAL_REQUIRED,
            MitigationDecisionReason.APPROVAL_MODE,
        )
    raise PolicyError(f"Unsupported policy mode: {policy.mode!r}")
