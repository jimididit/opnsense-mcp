"""Plans for config writes (Phase 5, design in docs/HANDOFF.md): pure logic, no network and no server import.

A plan is built from the saved config only (the alias, the rules that use it, the management settings). It holds the
one change a human may approve: add or delete ONE address of an existing host or network alias. Plans live in memory,
expire, and can be applied once. The text shown for approval is built here from validated fields, never from text that
the firewall or the model supplied.
"""

from __future__ import annotations

import ipaddress
import re
import secrets
import threading
from dataclasses import dataclass
from typing import Any

from .api_client import _ALIAS_NAME_RE, ApiError, check_alias_address
from .configscan import (
    Alias,
    ConfigScanError,
    ManagementSettings,
    Rule,
    aliases,
    legacy_rules,
    management_settings,
    mvc_rules,
    parse_config,
)

PLAN_TTL_SECONDS = 600
PLAN_CAPACITY = 5
ACTIONS = ("add", "delete")
_REVISION_RE = re.compile(r"config-[0-9A-Za-z._-]{1,60}\.xml")
_ALIAS_TYPES = ("host", "network")


class PlanError(ApiError):
    """A plan could not be made, found or used. The message names the rule, never a secret."""


@dataclass(frozen=True)
class Plan:
    plan_id: str
    action: str
    alias: str
    address: str
    alias_type: str
    entries_before: int
    before_revision: str
    created: float
    guard: tuple[str, ...]

    def approval_text(self) -> str:
        verb = "ADD" if self.action == "add" else "DELETE"
        prep = "to" if self.action == "add" else "from"
        return (
            f"Approve this change to the firewall? {verb} the entry {self.address} {prep} the {self.alias_type} alias "
            f"{self.alias} (it holds {self.entries_before} entries now). The saved configuration before the change is "
            f"{self.before_revision}; restore it from System > Configuration > Backups to undo. Nothing else changes."
        )

    def summary(self, now: float) -> dict[str, Any]:
        after = self.entries_before + (1 if self.action == "add" else -1)
        return {
            "plan_id": self.plan_id,
            "action": self.action,
            "alias": self.alias,
            "alias_type": self.alias_type,
            "address": self.address,
            "call": (f"POST firewall/alias_util/{self.action}/{self.alias} with the single address {self.address}"),
            "entries_before": self.entries_before,
            "entries_after": after,
            "before_revision": self.before_revision,
            "guard": list(self.guard),
            "expires_in_seconds": max(0, int(self.created + PLAN_TTL_SECONDS - now)),
            "next_step": "Call opn_apply_plan with this plan_id. You are asked to approve the change first.",
        }


class PlanStore:
    """In-memory plans: at most PLAN_CAPACITY, PLAN_TTL_SECONDS each, one use each. Nothing is written to disk."""

    def __init__(self) -> None:
        self._plans: dict[str, Plan] = {}
        self._lock = threading.Lock()

    def add(self, plan: Plan, now: float) -> None:
        with self._lock:
            self._drop_expired(now)
            while len(self._plans) >= PLAN_CAPACITY:
                self._plans.pop(next(iter(self._plans)))
            self._plans[plan.plan_id] = plan

    def take(self, plan_id: str, now: float) -> Plan:
        with self._lock:
            self._drop_expired(now)
            plan = self._plans.pop(plan_id, None) if isinstance(plan_id, str) else None
        if plan is None:
            raise PlanError("no such plan: it was never made here, has expired, or was already used")
        return plan

    def _drop_expired(self, now: float) -> None:
        for key in [k for k, p in self._plans.items() if now - p.created > PLAN_TTL_SECONDS]:
            del self._plans[key]

    def __len__(self) -> int:
        return len(self._plans)


def _network(entry: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None


def _holds(entries: tuple[str, ...], address: str) -> bool:
    """Does the alias already hold the address? A network alias stores a bare address as /32 (/128): compare as
    networks."""
    wanted = _network(address)
    return wanted is not None and any(_network(entry) == wanted for entry in entries)


def _references(rule: Rule, alias: str) -> bool:
    return alias in (rule.source, rule.destination)


def _reaches_management(rule: Rule, settings: ManagementSettings | None) -> bool:
    """A rule that may govern access to the web GUI or SSH. Anything that cannot be ruled out counts."""
    if rule.floating or rule.interface_not or not rule.interfaces:
        return True
    effective = settings or ManagementSettings("https", "", (), False, "", False, False, ())
    return any(effective.web_reaches(i) or effective.ssh_reaches(i) for i in rule.interfaces)


def _targets_firewall(rule: Rule) -> bool:
    destination = rule.destination
    return destination == "(self)" or (destination.endswith("ip") and destination[:-2] in rule.interfaces)


def check_lockout_guard(
    alias: str, known: dict[str, Alias], rules: list[Rule], settings: ManagementSettings | None
) -> list[str]:
    """Reasons the change is refused (empty list: allowed). Fail closed: alias groups, whose members this server
    does not read, and any rule that uses the alias on an interface that carries management or that targets the
    firewall."""
    reasons = []
    groups = sorted(a.name for a in known.values() if a.type == "networkgroup")
    if groups:
        reasons.append("the configuration has alias groups, whose members are not read, so a rule could reach this "
                       f"alias through one of them ({', '.join(groups[:3])})")
    if any(alias in other.content for name, other in known.items() if name != alias):
        reasons.append("another alias lists this alias as a member, so rules that use that alias could be affected")
    for rule in rules:
        if not rule.enabled or not _references(rule, alias):
            continue
        if _targets_firewall(rule):
            reasons.append(
                f"an enabled rule ({rule.uuid or rule.sequence}) uses it with the firewall itself as destination")
        elif _reaches_management(rule, settings):
            reasons.append(f"an enabled rule ({rule.uuid or rule.sequence}) uses it on an interface that carries "
                           "management (web GUI or SSH), a floating rule, or an inverted interface list")
    return reasons


def build_alias_plan(
    config_text: str, before_revision: str, action: str, alias: str, address: str, now: float
) -> Plan:
    if action not in ACTIONS:
        raise PlanError("action must be add or delete")
    if not _REVISION_RE.fullmatch(before_revision or ""):
        raise PlanError("the newest saved revision could not be identified: the before state cannot be proved")
    if not isinstance(alias, str) or not _ALIAS_NAME_RE.fullmatch(alias):
        raise PlanError("alias name is not valid")
    canonical = check_alias_address(address)
    try:
        root = parse_config(config_text)
        known = aliases(root)
        rules = mvc_rules(root) + legacy_rules(root)
        settings = management_settings(root)
    except ConfigScanError:
        raise PlanError("the saved configuration could not be read: the change is refused") from None
    found = known.get(alias)
    if found is None:
        raise PlanError("no enabled alias with this name exists in the saved configuration")
    if found.type not in _ALIAS_TYPES:
        raise PlanError("only host and network aliases can be changed (other types are not stored by this call)")
    present = _holds(found.content, canonical)
    if action == "add" and present:
        raise PlanError("the alias already holds this entry: nothing to add")
    if action == "delete" and not present:
        raise PlanError("the alias does not hold this entry: nothing to delete")
    reasons = check_lockout_guard(alias, known, rules, settings)
    if reasons:
        raise PlanError("lockout guard refused the change: " + "; ".join(reasons))
    return Plan(
        plan_id=secrets.token_urlsafe(12), action=action, alias=alias, address=canonical, alias_type=found.type,
        entries_before=len(found.content), before_revision=before_revision, created=now,
        guard=("no enabled rule uses this alias on a management interface or towards the firewall itself",
               "no alias group or nested alias could hide such a rule"),
    )


def alias_holds(config_text: str, alias: str, address: str) -> bool | None:
    """Does the saved config hold the address in the alias? None when the config or alias cannot be read."""
    try:
        found = aliases(parse_config(config_text)).get(alias)
    except ConfigScanError:
        return None
    return None if found is None else _holds(found.content, check_alias_address(address))


__all__ = ["ACTIONS", "PLAN_TTL_SECONDS", "Plan", "PlanError", "PlanStore", "alias_holds", "build_alias_plan",
           "check_lockout_guard"]
