"""Review an OPNsense config.xml and return findings only. Pure code: no network.

The XML is parsed in memory with defusedxml (DTDs and entities forbidden). The whole document is parsed in
memory; nothing from it is extracted or returned except the fields of firewall rules and port forwards that are
listed below (interfaces, action, addresses, ports, protocol, targets, a cleaned description), counts of outbound
and 1:1 NAT entries, and a few revision fields. Every check is a small function over parsed rules.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from xml.etree.ElementTree import Element  # noqa: S405  (type only; parsing uses defusedxml)

import defusedxml.ElementTree as ET  # noqa: N817

from .sanitize import clean_text

_MVC_RULES = "OPNsense/Firewall/Filter/rules/rule"
_LEGACY_RULES = "filter/rule"
_TEXT_MAX = 80
_NAT_RULES = "nat/rule"
_WAN_IDENTIFIERS = ("wan",)
_NOT_ANALYSED = ("outbound NAT rules", "1:1 NAT rules", "automatic rules", "all non-rule settings")
_LEGACY_WARNING = (
    "Legacy-style filter rules were read with a parser built from OPNsense's own source and not yet confirmed "
    "on real data: check that `legacy_rules` matches the number of rules you expect."
)
_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
_INTERFACE_ADDRESS = re.compile(r"^(wan|lan|opt\d+)(ip)?$")


class ConfigScanError(RuntimeError):
    """The config could not be parsed. The message never includes any of the document."""


@dataclass(frozen=True)
class Rule:
    origin: str  # "mvc" (new rules page) or "legacy" (config.xml filter/rule)
    uuid: str
    sequence: str
    enabled: bool
    action: str
    interfaces: tuple[str, ...]
    interface_not: bool
    direction: str
    ipprotocol: str
    protocol: str
    source: str
    source_not: bool
    source_port: str
    destination: str
    destination_not: bool
    destination_port: str
    log: bool
    description: str

    def applies_to_wan(self) -> bool:
        """Does the rule apply to the WAN? A rule with no interface (floating) applies to all of them, and an
        inverted interface list applies to every interface not in the list."""
        if not self.interfaces:
            return True
        return ("wan" not in self.interfaces) if self.interface_not else ("wan" in self.interfaces)

    def summary(self) -> dict[str, Any]:
        return {
            "origin": self.origin,
            "uuid": self.uuid,
            "sequence": self.sequence,
            "interfaces": list(self.interfaces),
            "interface_not": self.interface_not,
            "direction": self.direction,
            "ipprotocol": self.ipprotocol,
            "protocol": self.protocol,
            "source": self.source,
            "source_not": self.source_not,
            "source_port": self.source_port,
            "destination": self.destination,
            "destination_not": self.destination_not,
            "destination_port": self.destination_port,
            "description": self.description,
        }


@dataclass(frozen=True)
class PortForward:
    """A destination NAT entry (config.xml nat/rule). origin is always "nat"."""

    uuid: str
    sequence: str
    enabled: bool
    nordr: bool  # a "no redirect" exemption, not a forward
    interfaces: tuple[str, ...]
    ipprotocol: str
    protocol: str
    source: str
    source_not: bool
    source_port: str
    destination: str
    destination_not: bool
    destination_port: str
    target: str
    local_port: str
    # "auto" and "registered": OPNsense generates the pass rule itself and none is stored in the config (lab);
    # "linked": a stored filter rule is referenced (older form, unconfirmed); "manual": no pass rule is added.
    rule_link: str
    reflection: str
    log: bool
    description: str
    origin: str = "nat"

    def applies_to_wan(self) -> bool:
        return not self.interfaces or "wan" in self.interfaces

    def summary(self) -> dict[str, Any]:
        return {
            "uuid": self.uuid,
            "sequence": self.sequence,
            "interfaces": list(self.interfaces),
            "ipprotocol": self.ipprotocol,
            "protocol": self.protocol,
            "source": self.source,
            "source_not": self.source_not,
            "source_port": self.source_port,
            "destination": self.destination,
            "destination_not": self.destination_not,
            "destination_port": self.destination_port,
            "target": self.target,
            "local_port": self.local_port,
            "rule_link": self.rule_link,
            "reflection": self.reflection or "default",
            "log": self.log,
            "description": self.description,
        }


@dataclass(frozen=True)
class WanInterface:
    """The WAN interface's two address-blocking settings. A box that is not ticked has no element at all."""

    identifier: str
    block_private: bool
    block_bogons: bool
    sequence: str = "0"
    origin: str = "interface"

    def summary(self) -> dict[str, Any]:
        return {"identifier": self.identifier, "block_private": self.block_private,
                "block_bogons": self.block_bogons}


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    text: str
    subject: Rule | PortForward | WanInterface

    def output(self) -> dict[str, Any]:
        key = {PortForward: "port_forward", WanInterface: "interface"}.get(type(self.subject), "rule")
        return {"check": self.check, "severity": self.severity, "text": self.text, key: self.subject.summary()}


def parse_config(xml_text: str) -> Element:
    try:
        return ET.fromstring(xml_text, forbid_dtd=True)
    except Exception:
        raise ConfigScanError("config could not be parsed") from None


def _text(rule: Element, tag: str, limit: int = _TEXT_MAX) -> str:
    return clean_text((rule.findtext(tag) or "").strip(), limit)


def _flag(rule: Element, tag: str) -> bool:
    return (rule.findtext(tag) or "").strip() == "1"


def mvc_rules(root: Element) -> list[Rule]:
    rules = []
    for el in root.findall(_MVC_RULES):
        interfaces = tuple(
            clean_text(i.strip(), 20) for i in (el.findtext("interface") or "").split(",") if i.strip()
        )
        rules.append(
            Rule(
                origin="mvc",
                uuid=clean_text(el.get("uuid", ""), 36),
                sequence=_text(el, "sequence", 10),
                enabled=(el.findtext("enabled") or "").strip() == "1",
                action=_text(el, "action", 10).lower(),
                interfaces=interfaces,
                interface_not=_flag(el, "interfacenot"),
                direction=_text(el, "direction", 10),
                ipprotocol=_text(el, "ipprotocol", 10),
                protocol=_text(el, "protocol", 20),
                source=_text(el, "source_net") or "any",
                source_not=_flag(el, "source_not"),
                source_port=_text(el, "source_port"),
                destination=_text(el, "destination_net") or "any",
                destination_not=_flag(el, "destination_not"),
                destination_port=_text(el, "destination_port"),
                log=_flag(el, "log"),
                description=_text(el, "description"),
            )
        )
    return rules


def _side(rule: Element, tag: str, *, not_by_presence: bool) -> tuple[str, bool, str]:
    """(address, negated, port) of a source or destination element. Legacy filter rules mark negation by the
    presence of a <not/> child; the NAT model stores it as a 0/1 value."""
    side = rule.find(tag)
    if side is None:
        return "any", False, ""
    if side.find("any") is not None:
        address = "any"
    else:
        address = _text(side, "network") or _text(side, "address") or "any"
    port = _text(side, "port").replace("-any", "-65535")
    if port.startswith("any-"):
        port = "1-" + port[4:]
    negation = side.find("not")
    negated = negation is not None and (not_by_presence or (negation.text or "").strip() == "1")
    return address, negated, port


def _legacy_flag(rule: Element, tag: str) -> bool:
    """PHP-style truthiness as used by OPNsense: present, non-empty and not "0"."""
    return (rule.findtext(tag) or "").strip() not in ("", "0")


def legacy_rules(root: Element) -> list[Rule]:
    """Legacy-style rules (config.xml filter/rule), read the way OPNsense's own list_legacy_rules.php reads them
    (26.7 source). Built from that source and not yet confirmed on real data."""
    rules = []
    for index, el in enumerate(root.findall(_LEGACY_RULES), start=1):
        source, source_not, source_port = _side(el, "source", not_by_presence=True)
        dest, dest_not, dest_port = _side(el, "destination", not_by_presence=True)
        rules.append(
            Rule(
                origin="legacy",
                uuid=clean_text(el.get("uuid", ""), 36),
                sequence=str(index),
                enabled=not _legacy_flag(el, "disabled"),
                action=(_text(el, "type", 10) or "pass").lower(),
                interfaces=tuple(
                    clean_text(i.strip(), 20) for i in (el.findtext("interface") or "").split(",") if i.strip()
                ),
                interface_not=_legacy_flag(el, "interfacenot"),
                direction=_text(el, "direction", 10) or "in",
                ipprotocol=_text(el, "ipprotocol", 10) or "inet",
                protocol=(_text(el, "protocol", 20) or "any").upper(),
                source=source,
                source_not=source_not,
                source_port=source_port,
                destination=dest,
                destination_not=dest_not,
                destination_port=dest_port,
                log=_legacy_flag(el, "log"),
                description=_text(el, "descr"),
            )
        )
    return rules


def port_forwards(root: Element) -> list[PortForward]:
    """Port forwards (destination NAT, config.xml nat/rule) as the 26.7 DNat model stores them. Layout confirmed
    on the lab; the pass mode of an older stored form (associated-rule-id "pass" or a rule id) is from OPNsense's
    source."""
    forwards = []
    for index, el in enumerate(root.findall(_NAT_RULES), start=1):
        source, source_not, source_port = _side(el, "source", not_by_presence=False)
        dest, dest_not, dest_port = _side(el, "destination", not_by_presence=False)
        linked = _text(el, "associated-rule-id", 40)
        mode = _text(el, "pass", 10) or ("pass" if linked == "pass" else "rule" if linked else "")
        if mode == "pass" or linked == "pass":
            rule_link = "auto"
        elif linked:
            rule_link = "linked"
        else:
            rule_link = "registered" if mode == "rule" else "manual"
        forwards.append(
            PortForward(
                uuid=clean_text(el.get("uuid", ""), 36),
                sequence=_text(el, "sequence", 10) or str(index),
                enabled=not _legacy_flag(el, "disabled"),
                nordr=_legacy_flag(el, "nordr"),
                interfaces=tuple(
                    clean_text(i.strip(), 20) for i in (el.findtext("interface") or "").split(",") if i.strip()
                ),
                ipprotocol=_text(el, "ipprotocol", 10),
                protocol=_text(el, "protocol", 20).upper() or "ANY",
                source=source,
                source_not=source_not,
                source_port=source_port,
                destination=dest,
                destination_not=dest_not,
                destination_port=dest_port,
                target=_text(el, "target", 60),
                local_port=_text(el, "local-port", 20),
                rule_link=rule_link,
                reflection=_text(el, "natreflection", 10),
                log=_legacy_flag(el, "log"),
                description=_text(el, "descr"),
            )
        )
    return forwards


def wan_interfaces(root: Element) -> list[WanInterface]:
    """The interface(s) treated as the WAN (identifier `wan` only) when present and enabled. Layout confirmed on
    the lab: blockpriv and blockbogons are "1" when ticked and the element is absent or "0" when not."""
    found = []
    for identifier in _WAN_IDENTIFIERS:
        el = root.find(f"interfaces/{identifier}")
        if el is None:
            continue
        enable = el.find("enable")
        if enable is None or (enable.text or "").strip() == "0":
            continue
        found.append(WanInterface(identifier, _legacy_flag(el, "blockpriv"), _legacy_flag(el, "blockbogons")))
    return found


def check_wan_interface_blocking(interfaces: list[WanInterface]) -> list[Finding]:
    findings = []
    for wan in interfaces:
        if not wan.block_bogons:
            findings.append(Finding("wan_block_bogons", "medium", "The WAN interface does not block bogon networks.",
                                    wan))
        if not wan.block_private:
            findings.append(Finding(
                "wan_block_private", "low",
                "The WAN interface does not block private networks (this can be intentional when the WAN sits "
                "behind another router).", wan))
    return findings


def _address_kind(value: str, negated: bool) -> str:
    """any (including everything-except-X), host, network or alias (a name that is not resolved here)."""
    if negated or value in ("", "any"):
        return "any"
    if value == "(self)" or _INTERFACE_ADDRESS.match(value):
        return "host" if value.endswith("ip") or value == "(self)" else "network"
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return "alias"
    return "host" if network.prefixlen == network.max_prefixlen else "network"


def _port_kind(value: str) -> str:
    """any, specific (number or range) or named (a service name or alias that is not resolved here)."""
    if value in ("", "any", "1-65535"):
        return "any"
    return "specific" if re.fullmatch(r"\d{1,5}(-\d{1,5})?", value) else "named"


_WAN_PASS_TEXTS = {
    ("any", "any"): ("high", "Pass rule on the WAN accepts traffic from any source on any port."),
    ("any", "specific"): ("medium", "Pass rule on the WAN accepts traffic from any source on specific ports."),
    ("any", "named"): ("medium", "Pass rule on the WAN accepts traffic from any source on a named port or alias "
                                 "(not resolved here)."),
}


def check_wan_pass_rule(rules: list[Rule]) -> list[Finding]:
    """Enabled pass rules that apply to the WAN and are not outbound-only. A source alias is never resolved:
    it is reported as unverified."""
    findings = []
    for rule in rules:
        if not (rule.enabled and rule.action == "pass" and rule.direction != "out" and rule.applies_to_wan()):
            continue
        source = _address_kind(rule.source, rule.source_not)
        port = _port_kind(rule.destination_port)
        if source == "any":
            severity, text = _WAN_PASS_TEXTS[("any", port)]
        elif source == "alias":
            severity, text = ("medium", "Pass rule on the WAN with a source alias (contents not resolved here): "
                                        "check that it limits the source.")
        elif source == "host" and port != "any":
            severity, text = "info", "Pass rule on the WAN limited to one source address and specific ports."
        else:
            severity, text = "low", "Pass rule on the WAN limited to a specific source."
        findings.append(Finding("wan_pass_rule", severity, text, rule))
    return findings


def check_port_forward(forwards: list[PortForward]) -> list[Finding]:
    """Enabled port forwards (exemptions skipped). On the WAN the severity follows who may connect and whether
    OPNsense adds the pass rule itself (an automatic pass rule is not in the rules list)."""
    findings = []
    for pf in forwards:
        if not pf.enabled or pf.nordr:
            continue
        if not pf.applies_to_wan():
            findings.append(Finding("port_forward", "info",
                                    "Port forward on an internal interface: a redirect, not an exposure.", pf))
            continue
        source = _address_kind(pf.source, pf.source_not)
        if source == "any" and pf.rule_link in ("auto", "registered"):
            severity, text = "high", ("Port forward on the WAN from any source with a generated pass rule: it "
                                      "opens the port without a separate filter rule in the config.")
        elif source == "any":
            severity, text = "medium", ("Port forward on the WAN from any source: the matching filter rule is "
                                        "separate, check it.")
        elif source == "alias":
            severity, text = "medium", ("Port forward on the WAN with a source alias (contents not resolved "
                                        "here): check that it limits the source.")
        else:
            severity, text = "low", "Port forward on the WAN limited to a specific source."
        findings.append(Finding("port_forward", severity, text, pf))
    return findings


def check_pass_rule_logging_off(rules: list[Rule]) -> list[Finding]:
    """An enabled pass rule without logging leaves no trace of the traffic it allows. On the WAN that matters
    most; on internal interfaces it is usually a deliberate choice, so it is reported as information."""
    findings = []
    for rule in rules:
        if rule.enabled and rule.action == "pass" and not rule.log:
            wan = rule.applies_to_wan()
            findings.append(
                Finding(
                    "pass_rule_logging_off",
                    "medium" if wan else "info",
                    "Pass rule on the WAN has logging off: traffic it allows is not logged."
                    if wan
                    else "Pass rule has logging off: traffic it allows is not logged.",
                    rule,
                )
            )
    return findings


RULE_CHECKS = (
    ("pass_rule_logging_off", check_pass_rule_logging_off),
    ("wan_pass_rule", check_wan_pass_rule),
)
NAT_CHECKS = (("port_forward", check_port_forward),)
INTERFACE_CHECKS = (
    ("wan_block_bogons", check_wan_interface_blocking),
    ("wan_block_private", check_wan_interface_blocking),
)
CHECKS = RULE_CHECKS + NAT_CHECKS + INTERFACE_CHECKS


def _revision(root: Element) -> dict[str, str]:
    rev = root.find("revision")
    stamp = (rev.findtext("time") or "").strip() if rev is not None else ""
    iso = ""
    try:
        iso = datetime.fromtimestamp(float(stamp), UTC).strftime("%Y-%m-%dT%H:%M:%S+00:00") if stamp else ""
    except (ValueError, OverflowError, OSError):
        iso = ""
    return {
        "time": iso,
        "username": clean_text((rev.findtext("username") or "") if rev is not None else "", 100),
        "description": clean_text((rev.findtext("description") or "") if rev is not None else "", 200),
    }


def review(xml_text: str, max_findings: int = 100) -> dict[str, Any]:
    root = parse_config(xml_text)
    new_rules = mvc_rules(root)
    old_rules = legacy_rules(root)
    rules = new_rules + old_rules
    forwards = port_forwards(root)
    wans = wan_interfaces(root)
    findings = sorted(
        [f for _, rule_check in RULE_CHECKS for f in rule_check(rules)]
        + [f for _, nat_check in NAT_CHECKS for f in nat_check(forwards)]
        + check_wan_interface_blocking(wans),
        key=lambda f: (_SEVERITY_ORDER[f.severity], f.check, f.subject.origin, f.subject.sequence.zfill(10)),
    )
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "revision": _revision(root),
        "coverage": {
            "rules_analysed": len(rules),
            "mvc_rules": len(new_rules),
            "legacy_rules": len(old_rules),
            "wan_interfaces_assumed": list(_WAN_IDENTIFIERS),
            "wan_interface_found": bool(wans),
            "port_forwards": len(forwards),
            "outbound_nat": {"mode": _text(root, "nat/outbound/mode", 20) or "unset",
                             "rules": len(root.findall("nat/outbound/rule"))},
            "one_to_one_nat_rules": len(root.findall("nat/onetoone")),
            "not_analysed": list(_NOT_ANALYSED),
            "checks_run": [name for name, _ in CHECKS],
            **({"warning": _LEGACY_WARNING} if old_rules else {}),
        },
        "finding_counts": counts,
        "findings_returned": min(len(findings), max_findings),
        "findings": [f.output() for f in findings[:max_findings]],
    }
