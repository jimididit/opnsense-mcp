"""Review an OPNsense config.xml and return findings only. Pure code: no network.

The XML is parsed in memory with defusedxml (DTDs and entities forbidden). Nothing from the document is
returned except the fields of firewall rules that are listed below (interfaces, action, addresses, ports,
protocol, a cleaned description) and a few revision fields; sections that hold secrets (users, certificates,
VPNs, API keys) are never read. Every check is a small function over parsed rules.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from xml.etree.ElementTree import Element  # noqa: S405  (type only; parsing uses defusedxml)

import defusedxml.ElementTree as ET  # noqa: N817

from .sanitize import clean_text

_MVC_RULES = "OPNsense/Firewall/Filter/rules/rule"
_LEGACY_RULES = "filter/rule"
_TEXT_MAX = 80
_NOT_ANALYSED = ("NAT port forwards and outbound NAT", "automatic rules", "all non-rule settings")
_LEGACY_WARNING = (
    "Legacy-style filter rules were read with a parser built from OPNsense's own source and not yet confirmed "
    "on real data: check that `legacy_rules` matches the number of rules you expect."
)
_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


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
class Finding:
    check: str
    severity: str
    text: str
    rule: Rule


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


def _legacy_side(rule: Element, tag: str) -> tuple[str, bool, str]:
    """(address, negated, port) of a legacy source or destination element."""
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
    return address, side.find("not") is not None, port


def _legacy_flag(rule: Element, tag: str) -> bool:
    """PHP-style truthiness as used by OPNsense: present, non-empty and not "0"."""
    return (rule.findtext(tag) or "").strip() not in ("", "0")


def legacy_rules(root: Element) -> list[Rule]:
    """Legacy-style rules (config.xml filter/rule), read the way OPNsense's own list_legacy_rules.php reads them
    (26.7 source). Built from that source and not yet confirmed on real data."""
    rules = []
    for index, el in enumerate(root.findall(_LEGACY_RULES), start=1):
        source, source_not, source_port = _legacy_side(el, "source")
        dest, dest_not, dest_port = _legacy_side(el, "destination")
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


CHECKS = (("pass_rule_logging_off", check_pass_rule_logging_off),)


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
    findings = sorted(
        (f for _, check in CHECKS for f in check(rules)),
        key=lambda f: (_SEVERITY_ORDER[f.severity], f.rule.origin, f.rule.sequence.zfill(10)),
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
            "not_analysed": list(_NOT_ANALYSED),
            "checks_run": [name for name, _ in CHECKS],
            **({"warning": _LEGACY_WARNING} if old_rules else {}),
        },
        "finding_counts": counts,
        "findings_returned": min(len(findings), max_findings),
        "findings": [
            {"check": f.check, "severity": f.severity, "text": f.text, "rule": f.rule.summary()}
            for f in findings[:max_findings]
        ],
    }
