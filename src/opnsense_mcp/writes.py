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

from .api_client import _ALIAS_NAME_RE, RULE_UUID_RE, ApiError, check_alias_address
from .configscan import (
    Alias,
    ConfigScanError,
    ManagementSettings,
    Rule,
    aliases,
    interface_names,
    legacy_rules,
    management_settings,
    mvc_rules,
    parse_config,
)
from .sanitize import clean_text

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


@dataclass(frozen=True)
class RulePlan:
    """Enable or disable ONE new-style (MVC) firewall rule. Rule fields come from the saved config and are cleaned
    again here; the description is data from the firewall and is shown quoted and trimmed."""

    plan_id: str
    rule_uuid: str
    enable: bool
    interfaces: tuple[str, ...]
    rule_action: str
    direction: str
    protocol: str
    source: str
    destination: str
    description: str
    before_revision: str
    created: float
    guard: tuple[str, ...]

    def _rule_text(self) -> str:
        where = ", ".join(clean_text(i, 20) for i in self.interfaces)
        return (f"{clean_text(self.rule_action, 10)} {clean_text(self.direction, 10)} on {where}, protocol "
                f"{clean_text(self.protocol, 20) or 'any'}, from {clean_text(self.source, 60)} to "
                f"{clean_text(self.destination, 60)}")

    def approval_text(self) -> str:
        verb, now = ("ENABLE", "disabled") if self.enable else ("DISABLE", "enabled")
        return (
            f"Approve this change to the firewall? {verb} the firewall rule {self.rule_uuid} ({self._rule_text()}; "
            f'description, data from the firewall: "{clean_text(self.description, 60)}"). It is {now} now. The change '
            "is saved and then applied, and applying also reloads any other rule changes that were saved but not yet "
            f"applied. The saved configuration before the change is {self.before_revision}; to undo, restore it from "
            "System > Configuration > Backups, then press Apply changes on Firewall > Rules. Nothing else changes."
        )

    def summary(self, now: float) -> dict[str, Any]:
        flag = "1" if self.enable else "0"
        return {
            "plan_id": self.plan_id,
            "action": "enable" if self.enable else "disable",
            "rule_uuid": self.rule_uuid,
            "rule": self._rule_text(),
            "description": clean_text(self.description, 60),
            "enabled_before": not self.enable,
            "enabled_after": self.enable,
            "call": (f"POST firewall/filter/toggle_rule/{self.rule_uuid}/{flag}, then POST firewall/filter/apply "
                     "(applying also reloads other saved rule changes)"),
            "before_revision": self.before_revision,
            "guard": list(self.guard),
            "expires_in_seconds": max(0, int(self.created + PLAN_TTL_SECONDS - now)),
            "next_step": "Call opn_apply_plan with this plan_id. You are asked to approve the change first.",
        }


AnyPlan = Plan | RulePlan


class PlanStore:
    """In-memory plans: at most PLAN_CAPACITY, PLAN_TTL_SECONDS each, one use each. Nothing is written to disk."""

    def __init__(self) -> None:
        self._plans: dict[str, AnyPlan] = {}
        self._lock = threading.Lock()

    def add(self, plan: AnyPlan, now: float) -> None:
        with self._lock:
            self._drop_expired(now)
            while len(self._plans) >= PLAN_CAPACITY:
                self._plans.pop(next(iter(self._plans)))
            self._plans[plan.plan_id] = plan

    def take(self, plan_id: str, now: float) -> AnyPlan:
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


def check_rule_guard(rule: Rule, settings: ManagementSettings | None, known: frozenset[str]) -> list[str]:
    """Reasons a rule must not be toggled (empty list: allowed). Fail closed. The same checks apply to enabling and
    disabling: enabling a block rule can cut access as surely as disabling a pass rule."""
    reasons = []
    if not rule.interfaces:
        reasons.append("the rule has no interface (a floating rule applies everywhere, including management)")
    if rule.interface_not:
        reasons.append("the rule's interface list is inverted, so it applies to every other interface")
    if any(i not in known for i in rule.interfaces):
        reasons.append("the rule uses an interface that is not a configured interface (an interface group or a "
                       "VPN interface), so what it covers cannot be told")
    effective = settings or ManagementSettings("https", "", (), False, "", False, False, ())
    carrying = [clean_text(i, 20) for i in rule.interfaces if effective.web_reaches(i) or effective.ssh_reaches(i)]
    if carrying:
        reason = f"the rule is on an interface where the web GUI or SSH listens ({', '.join(carrying)})"
        if not effective.web_interfaces:
            reason += (": the web GUI listens on all interfaces until a list is set under "
                       "System > Settings > Administration")
        reasons.append(reason)
    if _targets_firewall(rule):
        reasons.append("the rule's destination is the firewall itself")
    return reasons


def build_rule_plan(config_text: str, before_revision: str, rule_uuid: str, enable: bool, now: float) -> RulePlan:
    if not isinstance(rule_uuid, str) or not RULE_UUID_RE.fullmatch(rule_uuid):
        raise PlanError("rule id is not a valid uuid")
    if not _REVISION_RE.fullmatch(before_revision or ""):
        raise PlanError("the newest saved revision could not be identified: the before state cannot be proved")
    try:
        root = parse_config(config_text)
        rules = mvc_rules(root)
        settings = management_settings(root)
        known = interface_names(root)
    except ConfigScanError:
        raise PlanError("the saved configuration could not be read: the change is refused") from None
    rule = next((r for r in rules if r.uuid == rule_uuid), None)
    if rule is None:
        raise PlanError("no new-style rule with this id exists in the saved configuration (legacy rules cannot be "
                        "toggled through the API: use the web interface)")
    if rule.enabled == enable:
        raise PlanError(f"the rule is already {'enabled' if enable else 'disabled'}: nothing to do")
    reasons = check_rule_guard(rule, settings, known)
    if reasons:
        raise PlanError("lockout guard refused the change: " + "; ".join(reasons))
    return RulePlan(
        plan_id=secrets.token_urlsafe(12), rule_uuid=rule_uuid, enable=enable, interfaces=rule.interfaces,
        rule_action=rule.action, direction=rule.direction, protocol=rule.protocol,
        source=rule.source + (f":{rule.source_port}" if rule.source_port else ""),
        destination=rule.destination + (f":{rule.destination_port}" if rule.destination_port else ""),
        description=rule.description, before_revision=before_revision, created=now,
        guard=("the rule is on configured interfaces where neither the web GUI nor SSH listens",
               "the rule is not floating, not inverted and does not target the firewall itself"),
    )


def rule_enabled(config_text: str, rule_uuid: str) -> bool | None:
    """Is the rule enabled in the saved config? None when the config or the rule cannot be read."""
    try:
        rule = next((r for r in mvc_rules(parse_config(config_text)) if r.uuid == rule_uuid), None)
    except ConfigScanError:
        return None
    return None if rule is None else rule.enabled


def alias_holds(config_text: str, alias: str, address: str) -> bool | None:
    """Does the saved config hold the address in the alias? None when the config or alias cannot be read."""
    try:
        found = aliases(parse_config(config_text)).get(alias)
    except ConfigScanError:
        return None
    return None if found is None else _holds(found.content, check_alias_address(address))


__all__ = ["ACTIONS", "PLAN_TTL_SECONDS", "AnyPlan", "Plan", "PlanError", "PlanStore", "RulePlan", "alias_holds",
           "build_alias_plan", "build_rule_plan", "check_lockout_guard", "check_rule_guard", "rule_enabled"]
