"""Review an OPNsense config.xml and return findings only. Pure code: no network.

The XML is parsed in memory with defusedxml (DTDs and entities forbidden). The whole document is parsed in
memory; nothing from it is extracted or returned except the fields of firewall rules and port forwards that are
listed below (interfaces, action, addresses, ports, protocol, targets, a cleaned description), counts of outbound
and 1:1 NAT entries, and a few revision fields. Every check is a small function over parsed rules.
"""

from __future__ import annotations

import base64
import binascii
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
# Source NAT, 1:1 NAT and NPTv6 rules of the 26.7 Filter model (GUI pages under Firewall > NAT; layout confirmed on
# the lab for source NAT and 1:1). Legacy nat/outbound/rule is still rendered by filter.inc and is only counted.
_SNAT_RULES = "OPNsense/Firewall/Filter/snatrules/rule"
_ONE_TO_ONE_RULES = "OPNsense/Firewall/Filter/onetoone/rule"
_NPT_RULES = "OPNsense/Firewall/Filter/npt/rule"
_LEGACY_SNAT_RULES = "nat/outbound/rule"
_OUTBOUND_MODES = ("automatic", "hybrid", "advanced", "disabled")
_DYNAMIC_IPV4 = ("dhcp", "pppoe", "pptp", "l2tp")
# Device name prefixes of tunnels (VPN providers are a common reason for manual outbound NAT).
_TUNNEL_DEVICES = ("wg", "ovpn", "tun", "ipsec", "gif", "gre")
# Stored gateways: the legacy list and the 26.x Gateways model (path from OPNsense's source, not seen on the lab,
# whose WAN gateway is learned by DHCP and not stored).
_GATEWAY_PATHS = ("gateways/gateway_item", "OPNsense/Gateways/gateway_item")
_AUTOMATIC_SNAT_NOTE = ("Automatic outbound NAT rules are generated at run time (automatic and hybrid modes): IPv4 "
                        "only, on every interface that has a gateway, for the networks of interfaces without one, "
                        "127.0.0.0/8 and OpenVPN tunnel networks. They are not stored and not listed here.")
_WAN_IDENTIFIERS = ("wan",)
_ALIAS_PATH = "OPNsense/Firewall/Alias/aliases/alias"
_LEGACY_ALIAS_PATH = "aliases/alias"
_PRIVATE_RANGES = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_NOT_ANALYSED = (
    "automatic outbound NAT rules (generated at run time)", "NPTv6 rules (counted only)",
    "legacy outbound NAT rules (counted only)", "order between source NAT, 1:1 NAT and port forwards",
    "automatic and system rules (anti-lockout, bogon and private-network blocks, port-forward passes)",
    "whether a later rule overrides a non-quick rule", "pass rules with specific destinations",
    "settings other than web GUI, SSH, default-block logging, remote syslog, lockout protection, DNS listen "
    "interfaces, users and intrusion detection settings (certificates, VPN, DHCP, NTP, ...)",
)
_SYSLOG_DESTINATIONS = "OPNsense/Syslog/destinations/destination"
_NOT_PRESENT_PROBES = ("upnp", "snmp")
_LEGACY_WARNING = (
    "Legacy-style filter rules were read with a parser built from OPNsense's own source and not yet confirmed "
    "on real data: check that `legacy_rules` matches the number of rules you expect."
)
_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
_INTERFACE_ADDRESS = re.compile(r"^(wan|lan|opt\d+)(ip)?$")
# pf priority buckets from the 26.7 source (Plugin.php, FilterRuleField.php, filter.lib.inc): lower runs first.
# (600000, rules on an interface missing from the live config, is not used: VPN and plugin interfaces are added
# to the live config at run time and need not be in the saved one.)
_FLOATING, _GROUP, _INTERFACE = 200000, 300000, 400000
# ipaddrv6 values written by interfaces.php besides a static address; linklocal gives no routed address.
_IPV6_MODES = ("track6", "idassoc6", "dhcp6", "slaac", "6rd", "6to4", "pppoev6", "linklocal")
_IPV6_NOT_ROUTED = ("none", "linklocal")
# Match conditions this module does not read: an earlier rule that has one matches only part of the traffic.
_NARROWING_TAGS = ("sched", "tagged", "os", "icmptype", "icmp6-type", "tcpflags1", "tcpflags2")
_RULE_ORDER_NOTE = (
    "Rules are put in pf order as the 26.7 source builds it: floating rules, then interface-group rules, then the "
    "interface's own rules; new-style rules before legacy rules inside each (new-style by sequence, legacy in "
    "config order). A new-style rule with more or fewer than one interface, or an inverted list, is a floating "
    "rule. Only quick rules decide on first match. Mixed new-style and legacy ordering is from source, not "
    "lab-confirmed.")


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
    floating: bool = False  # legacy floating rule (new-style floating rules have no interface)
    quick: bool = True  # first match wins; a non-quick rule can be overridden by a later matching rule
    narrowed: bool = False  # also matches on a schedule, tag, OS, ICMP type or TCP flags (not read here)

    def applies_to_wan(self) -> bool:
        return self.applies_to("wan")

    def applies_to(self, interface: str) -> bool:
        """Does the rule apply to this interface? A rule with no interface (floating) applies to all of them, and an
        inverted interface list applies to every interface not in the list."""
        if not self.interfaces:
            return True
        return (interface not in self.interfaces) if self.interface_not else (interface in self.interfaces)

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
            "quick": self.quick,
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
class NatRule:
    """A source NAT rule (origin "snat") or 1:1 NAT rule (origin "onetoone") of the 26.7 Filter model."""

    origin: str
    uuid: str
    sequence: str
    enabled: bool
    interface: str
    ipprotocol: str
    source: str
    source_not: bool
    destination: str
    destination_not: bool
    translation: str  # source NAT: target ("" = interface address); 1:1: the external address or network
    kind: str  # source NAT: "nat" or "nonat" (do not NAT); 1:1: "binat" or "nat" (outbound only)
    reflection: str
    description: str

    def summary(self) -> dict[str, Any]:
        return {
            "type": "source_nat" if self.origin == "snat" else "one_to_one",
            "uuid": self.uuid,
            "sequence": self.sequence,
            "enabled": self.enabled,
            "interface": self.interface,
            "ipprotocol": self.ipprotocol,
            "source": self.source,
            "source_not": self.source_not,
            "destination": self.destination,
            "destination_not": self.destination_not,
            ("target" if self.origin == "snat" else "external"): self.translation or "interface address",
            "kind": self.kind,
            **({"reflection": self.reflection or "default"} if self.origin == "onetoone" else {}),
            "description": self.description,
        }


@dataclass(frozen=True)
class OutboundNat:
    """The outbound (source) NAT mode and rule counts."""

    mode: str
    rules_enabled: int
    rules_disabled: int
    legacy_enabled: int
    legacy_disabled: int
    origin: str = "nat_settings"
    sequence: str = "0"

    def summary(self) -> dict[str, Any]:
        return {"mode": self.mode, "manual_rules_enabled": self.rules_enabled,
                "manual_rules_disabled": self.rules_disabled, "legacy_rules_enabled": self.legacy_enabled,
                "legacy_rules_disabled": self.legacy_disabled}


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
class ManagementSettings:
    """Web GUI and SSH settings. An empty interface list means all interfaces; an absent element means the
    default (GUI on all interfaces, SSH off)."""

    web_protocol: str
    web_port: str
    web_interfaces: tuple[str, ...]
    ssh_enabled: bool
    ssh_port: str
    ssh_root_login: bool
    ssh_password_login: bool
    ssh_interfaces: tuple[str, ...]
    sequence: str = "0"
    origin: str = "management"

    def web_reaches(self, interface: str) -> bool:
        return not self.web_interfaces or interface in self.web_interfaces

    def ssh_reaches(self, interface: str) -> bool:
        return self.ssh_enabled and (not self.ssh_interfaces or interface in self.ssh_interfaces)

    def summary(self) -> dict[str, Any]:
        return {
            "web_gui": {"protocol": self.web_protocol, "port": self.web_port or "default",
                        "interfaces": list(self.web_interfaces) or ["all"]},
            "ssh": {"enabled": self.ssh_enabled, "port": self.ssh_port or "22",
                    "root_login": self.ssh_root_login, "password_login": self.ssh_password_login,
                    "interfaces": list(self.ssh_interfaces) or ["all"]},
        }


@dataclass(frozen=True)
class Resolver:
    """A DNS resolver (Unbound or Dnsmasq). An empty interface list means all interfaces."""

    name: str
    enabled: bool
    serves_dns: bool
    port: str
    interfaces: tuple[str, ...]


@dataclass(frozen=True)
class SystemSettings:
    """Logging, lockout and DNS settings. Layout confirmed on the lab by toggling each setting: the root `syslog`
    element holds `nologdefaultblock` only when default-block logging is off; `system/webgui/noantilockout` and
    `system/no_sshlockout` exist only when ticked; remote syslog destinations are `OPNsense/Syslog/destinations/
    destination` entries (host name and certificate are never read)."""

    default_block_logged: bool
    anti_lockout_disabled: bool
    ssh_lockout_disabled: bool
    syslog_transports: tuple[str, ...]
    resolvers: tuple[Resolver, ...]
    sequence: str = "0"
    origin: str = "settings"

    def summary(self) -> dict[str, Any]:
        return {
            "default_block_logged": self.default_block_logged,
            "anti_lockout_disabled": self.anti_lockout_disabled,
            "ssh_lockout_disabled": self.ssh_lockout_disabled,
            "remote_syslog_destinations": len(self.syslog_transports),
            "resolvers": [
                {"name": r.name, "enabled": r.enabled, "serves_dns": r.serves_dns, "port": r.port or "default",
                 "interfaces": list(r.interfaces) or ["all"]}
                for r in self.resolvers
            ],
        }


@dataclass(frozen=True)
class UserAccount:
    """A local user, read as flags only. Layout confirmed on the lab (users with and without OTP seed and
    authorized keys): `system/user` entries with uid, name, disabled, scope, otp_seed, authorizedkeys, apikeys, priv;
    `system/group` entries with member (comma-separated uids) and priv. Passwords, hashes, OTP seeds, keys, e-mail,
    descriptions and comments are never copied: only whether the seed and keys are set, and a count of key entries."""

    name: str
    uid: str
    enabled: bool
    scope: str
    administrator: bool
    otp_set: bool
    ssh_keys_set: bool
    api_keys: int
    sequence: str = "0"
    origin: str = "user"

    def summary(self) -> dict[str, Any]:
        return {"name": self.name, "enabled": self.enabled, "scope": self.scope, "administrator": self.administrator,
                "otp_seed_set": self.otp_set, "ssh_keys_set": self.ssh_keys_set, "api_keys": self.api_keys}


@dataclass(frozen=True)
class IdsPolicy:
    """One intrusion detection policy. Layout confirmed on the client backup 2026-12-14: `enabled`, `prio`, `action`
    (a filter on the rules' current action; empty means no filter), `rulesets` (comma separated uuids of
    `files/file` entries, not file names), `content` (metadata filters) and `new_action` (default, alert, drop,
    disable). Only these fields and the cleaned description are read."""

    description: str
    enabled: bool
    prio: int
    new_action: str
    action_filter: tuple[str, ...]
    rulesets: tuple[str, ...]  # file names, resolved from the uuids
    rulesets_unresolved: int
    content_filters: int

    def summary(self) -> dict[str, Any]:
        return {"description": self.description, "enabled": self.enabled, "priority": self.prio,
                "new_action": self.new_action, "applies_to_rules_with_action": list(self.action_filter),
                "rulesets": list(self.rulesets[:_IDS_POLICY_RULESETS_SHOWN]),
                "rulesets_count": len(self.rulesets), "rulesets_not_found": self.rulesets_unresolved,
                "content_filters": self.content_filters}


_IDS_POLICY_RULESETS_SHOWN = 30
_IDS_OVERRIDES_MANY = 100  # OPNsense itself advises policies over per-rule changes beyond this
_IDS_SID_RE = re.compile(r"[0-9]{1,10}")


@dataclass(frozen=True)
class IdsSettings:
    """Intrusion detection (Suricata) settings. Layout confirmed on the lab: `OPNsense/IDS/general` holds enabled,
    mode ("pcap" is IDS only; any other value inspects in line, so it can block), interfaces (comma separated) and
    homenet; `OPNsense/IDS/files/file` entries are rule sets (filename, enabled); `userDefinedRules/rule` entries
    have enabled and action. Only flags, counts and the interface names are read."""

    present: bool
    enabled: bool
    mode: str
    interfaces: tuple[str, ...]
    homenet_set: bool
    rulesets: int
    rulesets_enabled: int
    user_rules_enabled: int
    sequence: str = "0"
    origin: str = "ids"
    policies: tuple[IdsPolicy, ...] = ()
    overrides: int = 0  # per-rule changes (`rules/rule`)
    overrides_disabled_sids: tuple[str, ...] = ()
    overrides_drop: int = 0

    @property
    def drop_policies(self) -> tuple[IdsPolicy, ...]:
        return tuple(p for p in self.policies if p.enabled and p.new_action == "drop")

    def summary(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "mode": "IDS only (detects, never blocks)" if self.mode == "pcap"
                else f"inline ({self.mode or 'unset'}): can block", "interfaces": list(self.interfaces),
                "home_networks_set": self.homenet_set, "rulesets": self.rulesets,
                "rulesets_enabled": self.rulesets_enabled, "user_rules_enabled": self.user_rules_enabled,
                "ruleset_note": "Rule sets are counted from the config. An entry for a rule set that no longer "
                                "exists upstream stays in the config, so the GUI can list fewer.",
                "policies": [p.summary() for p in self.policies],
                "rule_overrides": {"total": self.overrides, "set_to_drop": self.overrides_drop,
                                   "disabled_sids": list(self.overrides_disabled_sids[:20]),
                                   "disabled": len(self.overrides_disabled_sids)}}


@dataclass(frozen=True)
class Alias:
    """A network or host alias, read for its name, type and address list only. Other alias types (URL tables,
    GeoIP, ports, ...) are recorded by name and type but their content is never read."""

    name: str
    type: str
    content: tuple[str, ...]


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    text: str
    subject: (Rule | PortForward | NatRule | OutboundNat | WanInterface | ManagementSettings | SystemSettings
              | UserAccount | IdsSettings)
    detail: dict[str, Any] | None = None

    def output(self) -> dict[str, Any]:
        key = {PortForward: "port_forward", NatRule: "nat", OutboundNat: "nat", WanInterface: "interface",
               ManagementSettings: "management",
               SystemSettings: "settings", UserAccount: "user", IdsSettings: "ids"}.get(
            type(self.subject), "rule")
        out = {"check": self.check, "severity": self.severity, "text": self.text, key: self.subject.summary()}
        if self.detail:
            out["detail"] = self.detail
        return out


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
                quick=(el.findtext("quick") or "1").strip() != "0",  # model default 1, always stored (Filter.xml)
                narrowed=any(_legacy_flag(el, tag) for tag in _NARROWING_TAGS),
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
        floating = _legacy_flag(el, "floating")
        # FilterRule.php: an absent <quick> means quick except for floating rules; a present but empty or "0"
        # value means not quick (parseBool).
        quick = (not floating) if el.find("quick") is None else _legacy_flag(el, "quick")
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
                floating=floating,
                quick=quick,
                narrowed=any(_legacy_flag(el, tag) for tag in _NARROWING_TAGS),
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


def nat_rules(root: Element) -> list[NatRule]:
    """Source NAT and 1:1 NAT rules of the 26.7 Filter model, in stored order."""
    found = []
    for path, origin in ((_SNAT_RULES, "snat"), (_ONE_TO_ONE_RULES, "onetoone")):
        for el in root.findall(path):
            if origin == "snat":
                translation, kind = _text(el, "target", 64), "nonat" if _flag(el, "nonat") else "nat"
            else:
                translation, kind = _text(el, "external", 64), (_text(el, "type", 10) or "binat").lower()
            found.append(NatRule(
                origin=origin,
                uuid=clean_text(el.get("uuid", ""), 36),
                sequence=_text(el, "sequence", 10),
                enabled=(el.findtext("enabled") or "1").strip() != "0",
                interface=_text(el, "interface", 20) or ("" if origin == "snat" else "wan"),
                ipprotocol=_text(el, "ipprotocol", 10) or "inet",
                source=_text(el, "source_net", 64) or "any",
                source_not=_flag(el, "source_not"),
                destination=_text(el, "destination_net", 64) or "any",
                destination_not=_flag(el, "destination_not"),
                translation=translation,
                kind=kind,
                reflection=_text(el, "natreflection", 10) if origin == "onetoone" else "",
                description=_text(el, "description"),
            ))
    return found


def outbound_nat(root: Element, rules: list[NatRule]) -> OutboundNat:
    """The mode is stored only in nat/outbound/mode (the model's snat_mode is volatile); empty means automatic."""
    mode = (root.findtext("nat/outbound/mode") or "").strip().lower() or "automatic"
    legacy = root.findall(_LEGACY_SNAT_RULES)
    legacy_disabled = sum(1 for el in legacy if _legacy_flag(el, "disabled"))
    snat = [r for r in rules if r.origin == "snat"]
    return OutboundNat(mode if mode in _OUTBOUND_MODES else clean_text(mode, 20),
                       sum(1 for r in snat if r.enabled), sum(1 for r in snat if not r.enabled),
                       len(legacy) - legacy_disabled, legacy_disabled)


def uplink_interfaces(root: Element) -> frozenset[str]:
    """Interfaces that can carry traffic out: the WAN, any with a gateway (set on the interface or named by a stored
    gateway entry), any with a dynamic IPv4 setup (gateway learned at run time) and any tunnel device."""
    found = set(_WAN_IDENTIFIERS)
    for path in _GATEWAY_PATHS:
        found |= {clean_text((el.findtext("interface") or "").strip(), 20) for el in root.findall(path)}
    ifs = root.find("interfaces")
    for child in ifs if ifs is not None else []:
        device = (child.findtext("if") or "").strip().lower()
        if ((child.findtext("gateway") or "").strip() or (child.findtext("ipaddr") or "").strip() in _DYNAMIC_IPV4
                or device.startswith(_TUNNEL_DEVICES)):
            found.add(child.tag)
    return frozenset(found - {""})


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


def interface_names(root: Element) -> frozenset[str]:
    """Identifiers of the configured interfaces (children of <interfaces>, e.g. wan, lan, opt1). The loopback is not
    user-assigned and is left out. Interface groups and VPN pseudo-interfaces are not in this element."""
    parent = root.find("interfaces")
    if parent is None:
        return frozenset()
    return frozenset(clean_text(child.tag, 20) for child in parent if child.tag != "lo0")


@dataclass(frozen=True)
class RuleContext:
    """What rule order and IPv6 isolation need besides the rules. `configured` and `ipv6` are None when the config
    has no <interfaces> element; then nothing is assumed about interfaces."""

    groups: dict[str, tuple[tuple[str, ...], int]]  # group name: (member interfaces, group sequence)
    configured: frozenset[str] | None
    ipv6: dict[str, tuple[str, Any]] | None  # interface: (IPv6 mode, static network or None)
    ipv6_allowed: bool


_NO_CONTEXT = RuleContext({}, None, None, True)


def interface_groups(root: Element) -> dict[str, tuple[tuple[str, ...], int]]:
    """Interface groups (name: members, sequence). Both layouts are read from OPNsense's source; neither is
    confirmed on real data (the lab and the client have no groups)."""
    found: dict[str, tuple[tuple[str, ...], int]] = {}
    for path in ("OPNsense/Firewall/Group/ifgroupentry", "ifgroups/ifgroupentry"):
        for el in root.findall(path):
            name = _text(el, "ifname", 32)
            if not name:
                continue
            members = tuple(clean_text(m, 20) for m in re.split(r"[\s,]+", el.findtext("members") or "") if m)
            sequence = _text(el, "sequence", 6)
            found.setdefault(name, (members, min(int(sequence), 99999) if sequence.isdigit() else 0))
    return found


def interface_ipv6(root: Element) -> dict[str, tuple[str, Any]] | None:
    """IPv6 mode per interface from `ipaddrv6`: none, a dynamic mode (track6, dhcp6, slaac, 6rd, 6to4) or static
    (with its network when it parses)."""
    parent = root.find("interfaces")
    if parent is None:
        return None
    modes: dict[str, tuple[str, Any]] = {}
    for child in parent:
        if child.tag == "lo0":
            continue
        value = (child.findtext("ipaddrv6") or "").strip()
        network = None
        if not value:
            mode = "none"
        elif value in _IPV6_MODES:
            mode = value
        else:
            try:
                parsed = ipaddress.ip_network(f"{value}/{(child.findtext('subnetv6') or '128').strip()}", strict=False)
                network = parsed if parsed.version == 6 else None
            except ValueError:
                network = None
            mode = "static" if network is not None else "unknown"  # not an address: treat as a run-time prefix
        modes[clean_text(child.tag, 20)] = (mode, network)
    return modes


def rule_context(root: Element) -> RuleContext:
    names = interface_names(root)
    disabled = (root.findtext("OPNsense/Interfaces/settings/disableipv6") or "").strip()
    return RuleContext(interface_groups(root), names if root.find("interfaces") is not None else None,
                       interface_ipv6(root), disabled in ("", "0"))  # util.inc is_ipv6_allowed(): PHP empty()


def rule_bucket(rule: Rule, ctx: RuleContext) -> int:
    """The pf priority bucket of a rule (26.7 source)."""
    single = rule.interfaces[0] if len(rule.interfaces) == 1 else ""
    if rule.origin == "legacy":
        if rule.floating:
            return _FLOATING
        return _GROUP + ctx.groups[single][1] if single in ctx.groups else _INTERFACE
    if not single or rule.interface_not:
        return _FLOATING
    if single in ctx.groups:
        return _GROUP + ctx.groups[single][1]
    return _INTERFACE


def _applies_on(rule: Rule, interface: str, ctx: RuleContext, bucket: int) -> bool:
    if bucket == _FLOATING:
        if not rule.interfaces:
            return True
        return (interface not in rule.interfaces) if rule.interface_not else interface in rule.interfaces
    if bucket < _INTERFACE:
        return interface in ctx.groups[rule.interfaces[0]][0]
    return interface in rule.interfaces


def rules_for_interface(rules: list[Rule], interface: str, ctx: RuleContext) -> list[Rule]:
    """The rules pf evaluates for traffic on one interface, in pf order: by bucket, then new-style before legacy,
    then new-style by sequence and legacy in config order."""
    keyed = []
    for rule in rules:
        bucket = rule_bucket(rule, ctx)
        if _applies_on(rule, interface, ctx, bucket):
            keyed.append(((bucket, 0 if rule.origin == "mvc" else 1, _order_key(rule)), rule))
    return [rule for _, rule in sorted(keyed, key=lambda item: item[0])]


def _owned_by(rule: Rule, interface: str, ctx: RuleContext) -> bool:
    """The rule is one of the interface's own rules (not floating or group)."""
    return rule_bucket(rule, ctx) == _INTERFACE and interface in rule.interfaces


def _before(path: list[Rule], rule: Rule) -> list[Rule]:
    for index, other in enumerate(path):
        if other is rule:
            return path[:index]
    return []


def _candidate_interfaces(rules: list[Rule], ctx: RuleContext) -> list[str]:
    """Internal interfaces to walk: those named by rules plus the configured ones (floating rules with no interface
    or an inverted list apply to them too)."""
    named = {i for r in rules if not r.interface_not for i in r.interfaces}
    return sorted((named | set(ctx.configured or ())) - {"wan"})


def _merge_worst(found: dict[tuple[int, str], tuple[Finding, list[str]]], finding: Finding, interface: str) -> None:
    """Keep one finding per floating or group rule and IP family: the worst over the interfaces it applies to."""
    key = (id(finding.subject), str((finding.detail or {}).get("family", "IPv4")))
    if key not in found:
        found[key] = (finding, [interface])
        return
    current, interfaces = found[key]
    worse = _SEVERITY_ORDER[finding.severity] < _SEVERITY_ORDER[current.severity]
    found[key] = (finding if worse else current, interfaces + [interface])


def _merged(found: dict[tuple[int, str], tuple[Finding, list[str]]]) -> list[Finding]:
    out = []
    for finding, interfaces in found.values():
        detail = dict(finding.detail or {})
        detail["rated_on_interfaces"] = interfaces
        out.append(Finding(finding.check, finding.severity,
                           "Floating or interface-group rule, rated on each interface it applies to (worst shown). "
                           + finding.text, finding.subject, detail))
    return out


def _family_covers(early: Rule, family: str) -> bool:
    return early.ipprotocol in ("inet46", "") or early.ipprotocol == family


def _interface_list(parent: Element | None, tag: str) -> tuple[str, ...]:
    raw = parent.findtext(tag) if parent is not None else None
    return tuple(clean_text(i.strip(), 20) for i in (raw or "").split(",") if i.strip())


def management_settings(root: Element) -> ManagementSettings | None:
    """Web GUI (system/webgui) and SSH (system/ssh) settings; None when neither element exists. Layout confirmed
    on the lab: values are stored only when they differ from the defaults. Nothing else under system is read
    (users, keys, certificates, ciphers are never touched)."""
    web = root.find("system/webgui")
    ssh = root.find("system/ssh")
    if web is None and ssh is None:
        return None
    return ManagementSettings(
        web_protocol=(_text(web, "protocol", 10) if web is not None else "") or "https",
        web_port=_text(web, "port", 6) if web is not None else "",
        web_interfaces=_interface_list(web, "interfaces"),
        ssh_enabled=ssh is not None and _legacy_flag(ssh, "enabled"),
        ssh_port=_text(ssh, "port", 6) if ssh is not None else "",
        ssh_root_login=ssh is not None and _legacy_flag(ssh, "permitrootlogin"),
        ssh_password_login=ssh is not None and _legacy_flag(ssh, "passwordauth"),
        ssh_interfaces=_interface_list(ssh, "interfaces"),
    )


def _resolver(root: Element, path: str, name: str, enabled_tag: str, port_tag: str, interface_tag: str,
              default_port: str) -> Resolver | None:
    el = root.find(path)
    if el is None:
        return None
    port = _text(el, port_tag, 6)
    enabled = _legacy_flag(el, enabled_tag)
    return Resolver(name, enabled, enabled and (port or default_port) != "0", port,
                    _interface_list(el, interface_tag))


def system_settings(root: Element) -> SystemSettings:
    syslog = root.find("syslog")
    web = root.find("system/webgui")
    lockout = root.find("system/no_sshlockout")
    resolvers = [
        r for r in (
            _resolver(root, "OPNsense/unboundplus/general", "unbound", "enabled", "port", "active_interface", "53"),
            _resolver(root, "dnsmasq", "dnsmasq", "enable", "port", "interface", "53"),
        ) if r is not None
    ]
    return SystemSettings(
        default_block_logged=not (syslog is not None and _legacy_flag(syslog, "nologdefaultblock")),
        anti_lockout_disabled=web is not None and _legacy_flag(web, "noantilockout"),
        ssh_lockout_disabled=lockout is not None and bool((lockout.text or "").strip()) and lockout.text != "0",
        syslog_transports=tuple(
            _text(d, "transport", 10) or "udp4"
            for d in root.findall(_SYSLOG_DESTINATIONS) if _legacy_flag(d, "enabled")
        ),
        resolvers=tuple(resolvers),
    )


def ids_settings(root: Element) -> IdsSettings:
    general = root.find("OPNsense/IDS/general")
    if general is None:
        return IdsSettings(False, False, "", (), False, 0, 0, 0)
    files = root.findall("OPNsense/IDS/files/file")
    names = {(f.get("uuid") or ""): _text(f, "filename", 60) for f in files}
    policies = []
    for el in root.findall("OPNsense/IDS/policies/policy"):
        uuids = [u.strip() for u in (el.findtext("rulesets") or "").split(",") if u.strip()]
        found = [names[u] for u in uuids if names.get(u)]
        prio = (el.findtext("prio") or "").strip()
        policies.append(IdsPolicy(
            description=_text(el, "description", 40),
            enabled=_flag(el, "enabled"),
            prio=int(prio) if prio.isdigit() and len(prio) <= 6 else 0,
            new_action=_text(el, "new_action", 10),
            action_filter=_interface_list(el, "action"),
            rulesets=tuple(found),
            rulesets_unresolved=len(uuids) - len(found),
            content_filters=len([c for c in (el.findtext("content") or "").split(",") if c.strip()]),
        ))
    overrides = root.findall("OPNsense/IDS/rules/rule")
    disabled = []
    for r in overrides:
        sid = (r.findtext("sid") or "").strip()
        if not _flag(r, "enabled") and _IDS_SID_RE.fullmatch(sid):
            disabled.append(sid)
    return IdsSettings(
        present=True,
        enabled=_flag(general, "enabled"),
        mode=_text(general, "mode", 20),
        interfaces=_interface_list(general, "interfaces"),
        homenet_set=bool((general.findtext("homenet") or "").strip()),
        rulesets=len(files),
        rulesets_enabled=sum(1 for f in files if _flag(f, "enabled")),
        user_rules_enabled=sum(1 for r in root.findall("OPNsense/IDS/userDefinedRules/rule")
                               if _flag(r, "enabled") and _text(r, "action", 10) != "pass"),
        policies=tuple(policies),
        overrides=len(overrides),
        overrides_disabled_sids=tuple(disabled),
        overrides_drop=sum(1 for r in overrides if _flag(r, "enabled") and _text(r, "action", 10) == "drop"),
    )


def check_ids_settings(ids: IdsSettings) -> list[Finding]:
    if not ids.present:
        return []
    if not ids.enabled:
        return [Finding("ids_disabled", "info", "Intrusion detection (Suricata) is not enabled.", ids)]
    findings = []
    if not ids.interfaces:
        findings.append(Finding(
            "ids_no_interface", "medium", "Intrusion detection is enabled but listens on no interface, so it "
            "inspects no traffic.", ids))
    elif ids.mode == "pcap":
        findings.append(Finding(
            "ids_detect_only", "info", "Intrusion detection runs in IDS-only mode on " + ", ".join(ids.interfaces)
            + ": it raises alerts but never blocks traffic.", ids))
    if ids.rulesets_enabled == 0 and ids.user_rules_enabled == 0:
        findings.append(Finding(
            "ids_no_rules", "medium", "Intrusion detection is enabled but no rule set or user rule is enabled, so "
            "it can detect nothing.", ids))
    if not ids.homenet_set:
        findings.append(Finding(
            "ids_homenet_empty", "low", "No home networks are set for intrusion detection, so rules that depend on "
            "inside and outside addresses cannot match correctly.", ids))
    drops = ids.drop_policies
    if ids.interfaces and ids.mode == "pcap" and (drops or ids.overrides_drop):
        names = ", ".join(p.description or "(no description)" for p in drops) or "per-rule overrides"
        findings.append(Finding(
            "ids_drop_policy_detect_only", "info", "Drop is configured (" + names + ") but intrusion detection is in "
            "IDS-only mode, which cannot block: those rules only raise alerts until the mode is changed to inline.",
            ids))
    if ids.interfaces and ids.mode != "pcap" and not drops and not ids.overrides_drop:
        findings.append(Finding(
            "ids_ips_no_drop", "low", "Intrusion detection runs inline but no enabled policy or rule override sets "
            "the action to drop, so nothing is blocked.", ids))
    if ids.overrides > _IDS_OVERRIDES_MANY:
        findings.append(Finding(
            "ids_rule_overrides_many", "info", f"{ids.overrides} individual rules are changed by hand. OPNsense "
            "advises policies instead: each override adds to the size of config.xml.", ids))
    return findings


def _set(el: Element, tag: str) -> bool:
    return bool((el.findtext(tag) or "").strip())


def _keys_set(user: Element) -> bool:
    """True when authorizedkeys holds a key. OPNsense stores the field base64 encoded: it counts as set only when
    the decoded text has content (text that is not valid base64 counts as set). The value is never returned."""
    raw = (user.findtext("authorizedkeys") or "").strip()
    if not raw:
        return False
    try:
        return bool(base64.b64decode(raw, validate=True).strip())
    except (ValueError, binascii.Error):
        return True


def user_accounts(root: Element) -> tuple[list[UserAccount], int, int]:
    """Local users, plus the number of groups and of groups restricted by source networks."""
    groups = root.findall("system/group")
    admin_uids: set[str] = set()
    for group in groups:
        if "page-all" in (group.findtext("priv") or "").split(","):
            admin_uids.update(m.strip() for m in (group.findtext("member") or "").split(",") if m.strip())
    users = []
    for user in root.findall("system/user"):
        uid = _text(user, "uid", 10)
        apikeys = user.find("apikeys")
        users.append(UserAccount(
            name=_text(user, "name", 40) or "?",
            uid=uid,
            enabled=not _legacy_flag(user, "disabled"),
            scope=_text(user, "scope", 10),
            administrator=uid in admin_uids or "page-all" in (user.findtext("priv") or "").split(","),
            otp_set=_set(user, "otp_seed"),
            ssh_keys_set=_keys_set(user),
            api_keys=len(apikeys) if apikeys is not None else 0,
            sequence=uid or "0",
        ))
    restricted = sum(1 for g in groups if _set(g, "source_networks"))
    return users, len(groups), restricted


def check_user_accounts(users: list[UserAccount]) -> list[Finding]:
    findings = []
    for u in users:
        if not u.enabled:
            continue
        if u.administrator and not u.otp_set:
            findings.append(Finding(
                "admin_without_second_factor", "low",
                f"Administrator '{u.name}' (full access) has no OTP seed, so a password alone opens the account.", u))
        if u.api_keys:
            findings.append(Finding(
                "user_api_keys", "info",
                f"User '{u.name}' has {u.api_keys} API key(s); an API key carries all of that user's privileges.", u))
        if u.ssh_keys_set:
            findings.append(Finding("user_ssh_keys", "info", f"User '{u.name}' has authorized SSH keys.", u))
    return findings


def check_default_block_logging(settings: SystemSettings) -> list[Finding]:
    if settings.default_block_logged:
        return []
    return [Finding(
        "default_block_logging", "medium",
        "Packets dropped by the default block rules are not logged. Traffic the firewall drops without a matching "
        "logged rule leaves no log entry, so log review cannot see it (rules with their own logging still log).",
        settings)]


def check_remote_logging(settings: SystemSettings) -> list[Finding]:
    count = len(settings.syslog_transports)
    if count == 0:
        return [Finding(
            "remote_logging", "info",
            "No remote syslog destination is enabled: logs exist only on this firewall and are lost if its disk "
            "fails or an attacker clears them.", settings)]
    plain = [t for t in settings.syslog_transports if t.startswith(("udp", "tcp"))]
    return [Finding(
        "remote_logging", "info",
        f"{count} remote syslog destination(s) enabled" + (
            f"; {len(plain)} send logs unencrypted (UDP or TCP)." if plain else "."), settings)]


def check_lockout_protection(settings: SystemSettings, management: ManagementSettings | None) -> list[Finding]:
    findings = []
    if settings.anti_lockout_disabled:
        findings.append(Finding(
            "lockout_protection", "low",
            "The anti-lockout rule is disabled: nothing keeps the web GUI and SSH reachable from the LAN if a rule "
            "blocks them, so a bad rule can lock the administrator out.", settings))
    if settings.ssh_lockout_disabled and management is not None and management.ssh_enabled:
        findings.append(Finding(
            "lockout_protection", "low",
            "The SSH brute-force lockout is disabled: repeated failed SSH logins are not blocked.", settings))
    return findings


def check_dns_listen(settings: SystemSettings) -> list[Finding]:
    findings = []
    for r in settings.resolvers:
        if not r.enabled:
            continue
        if not r.serves_dns:
            findings.append(Finding("dns_listen", "info", f"{r.name} is enabled but DNS is off (port 0).", settings))
        elif "wan" in r.interfaces:
            findings.append(Finding(
                "dns_listen", "medium",
                f"{r.name} answers DNS on the WAN (port {r.port or '53'}): an open resolver can be abused for "
                "amplification attacks if a WAN rule lets queries in.", settings))
        elif not r.interfaces:
            findings.append(Finding(
                "dns_listen", "info",
                f"{r.name} answers DNS on all interfaces (port {r.port or '53'}). The WAN default block stops "
                "outside queries unless a WAN pass rule allows that port.", settings))
    return findings


def wan_inbound_closed(wans: list[WanInterface], rules: list[Rule], forwards: list[PortForward]) -> bool:
    """True only when the WAN exists and nothing in the config lets traffic in from it: no enabled non-outbound pass
    rule that applies to the WAN (floating rules count) and no enabled WAN port forward. The default block then
    applies. Rule order, automatic rules and anything upstream (another router) are not seen, so this is "no
    configured path", not proof."""
    if not wans:
        return False
    if any(r.enabled and r.action == "pass" and r.direction != "out" and r.applies_to_wan() for r in rules):
        return False
    return not any(f.enabled and not f.nordr and f.applies_to_wan() for f in forwards)


_WAN_CLOSED_NOTE = (" No pass rule or port forward lets traffic in from the WAN, so the default block keeps it "
                    "unreachable from the internet; a rule added later would expose it.")


def check_ssh_settings(settings: ManagementSettings | None, wan_closed: bool = False) -> list[Finding]:
    if settings is None or not settings.ssh_enabled:
        return []
    findings = []
    if settings.ssh_password_login:
        findings.append(Finding("ssh_settings", "medium", "SSH allows password login.", settings))
    if settings.ssh_root_login:
        findings.append(Finding(
            "ssh_settings", "low" if settings.ssh_password_login else "info",
            "SSH permits root login" + ("." if settings.ssh_password_login else " (key only: password login is off)."),
            settings))
    if not settings.ssh_interfaces or "wan" in settings.ssh_interfaces:
        findings.append(Finding(
            "ssh_settings", "low" if wan_closed else "medium",
            "SSH listens on all interfaces, the WAN included: it is reachable from any network a firewall rule "
            "allows." + (_WAN_CLOSED_NOTE if wan_closed else ""), settings))
    return findings


def check_webgui_settings(settings: ManagementSettings | None, wan_closed: bool = False) -> list[Finding]:
    if settings is None:
        return []
    findings = []
    if settings.web_protocol != "https":
        findings.append(Finding("webgui_settings", "high", "The web GUI does not use HTTPS.", settings))
    if not settings.web_interfaces or "wan" in settings.web_interfaces:
        findings.append(Finding(
            "webgui_settings", "info",
            "The web GUI listens on all interfaces, the WAN included: it is reachable from any network a firewall "
            "rule allows." + (_WAN_CLOSED_NOTE if wan_closed else ""), settings))
    return findings


def _blocks_all_to_firewall(early: Rule, interface: str, rule: Rule) -> bool:
    return (
        early.enabled and early.quick and not early.narrowed and early.action in ("block", "reject")
        and early.direction in ("in", "any", "") and _family_covers(early, rule.ipprotocol)
        and early.protocol.upper() == "ANY" and not early.destination_port and _from_whole_interface(early, interface)
        and not early.destination_not and early.destination in ("any", "(self)", f"{interface}ip")
    )


def check_firewall_services_open(
    rules: list[Rule], settings: ManagementSettings | None, ctx: RuleContext = _NO_CONTEXT
) -> list[Finding]:
    """Enabled pass rules from a non-WAN interface to the firewall itself on any protocol and port. The web GUI and
    SSH are then reachable from that interface if they listen on it, unless an earlier quick rule on the same path
    blocks that traffic first. Floating and group rules to `(self)` are rated on each interface they apply to."""
    effective = settings or ManagementSettings("https", "", (), False, "", False, False, ())
    findings: list[Finding] = []
    shared: dict[tuple[int, str], tuple[Finding, list[str]]] = {}
    for interface in _candidate_interfaces(rules, ctx):
        path = rules_for_interface(rules, interface, ctx)
        for rule in path:
            owned = _owned_by(rule, interface, ctx)
            if owned and (rule.interfaces[0] != interface or "wan" in rule.interfaces):
                continue
            targets = ("(self)", f"{interface}ip") if owned else ("(self)",)
            if not (_is_pass_from_interface(rule, interface) and rule.destination in targets
                    and not rule.destination_not and _is_unrestricted(rule)):
                continue
            finding = _services_finding(rule, interface, path, effective, owned)
            if owned:
                findings.append(finding)
            else:
                _merge_worst(shared, finding, interface)
    return findings + _merged(shared)


def _services_finding(
    rule: Rule, interface: str, path: list[Rule], effective: ManagementSettings, owned: bool
) -> Finding:
    blocker = next((e for e in _before(path, rule) if _blocks_all_to_firewall(e, interface, rule)), None)
    reach = rule.interfaces if owned else (interface,)
    web = any(effective.web_reaches(i) for i in reach)
    ssh = any(effective.ssh_reaches(i) for i in reach)
    detail: dict[str, Any] = {
        "web_gui_reachable": web, "ssh_reachable": ssh,
        "web_gui_port": effective.web_port or "default", "ssh_port": effective.ssh_port or "22"}
    if blocker is not None:
        detail["earlier_block"] = {"origin": blocker.origin, "sequence": blocker.sequence,
                                   "description": blocker.description}
        return Finding(
            "firewall_services_open", "info",
            "Pass rule to the firewall itself on any protocol and port, but an earlier quick block rule on this "
            "interface stops that traffic first, so this rule has no effect.", rule, detail)
    severity = "medium" if (web or ssh) and interface != "lan" else "low"
    text = ("Pass rule to the firewall itself on any protocol and port: "
            + ("the web GUI and SSH listen on this interface and are reachable from it."
               if web and ssh else
               "the web GUI listens on this interface and is reachable from it." if web else
               "SSH listens on this interface and is reachable from it." if ssh else
               "neither the web GUI nor SSH listens on this interface."))
    if web or ssh:
        text += (" No earlier quick rule on this interface blocks it." if rule.quick else
                 " The rule is not quick, so a later matching rule decides instead.")
    return Finding("firewall_services_open", severity, text, rule, detail)


def aliases(root: Element) -> dict[str, Alias]:
    """Enabled network and host aliases by name. Content of any other alias type is not read (URL table
    aliases can carry credentials). The new-style layout is confirmed on the lab; the older one (address list
    separated by spaces) is from OPNsense's source."""
    found: dict[str, Alias] = {}
    for path in (_ALIAS_PATH, _LEGACY_ALIAS_PATH):
        for el in root.findall(path):
            name = _text(el, "name", 40)
            kind = _text(el, "type", 20).lower()
            if not name or (el.find("enabled") is not None and (el.findtext("enabled") or "").strip() == "0"):
                continue
            lines: list[str] = []
            if kind in ("network", "host"):
                raw = el.findtext("content") if path == _ALIAS_PATH else el.findtext("address")
                lines = [clean_text(x, 64) for x in (raw or "").split()][:500]
            found.setdefault(name, Alias(name, kind, tuple(lines)))
    return found


def _alias_networks(
    name: str, known: dict[str, Alias], depth: int = 0, version: int = 4
) -> tuple[list[Any], set[str]]:
    """Networks of one IP version an alias covers, and the alias names that could not be fully resolved."""
    alias = known.get(name)
    if alias is None or alias.type not in ("network", "host"):
        return [], {name}
    networks: list[Any] = []
    unresolved: set[str] = set()
    for entry in alias.content:
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            if depth < 1 and entry in known:
                nested, missing = _alias_networks(entry, known, depth + 1, version)
                networks += nested
                unresolved |= missing
            else:
                unresolved.add(name)
    return [n for n in networks if n.version == version], unresolved


def _destination_networks(value: str, known: dict[str, Alias], version: int = 4) -> tuple[list[Any], set[str]]:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        if _address_kind(value, False) == "alias":
            return _alias_networks(value, known, version=version)
        return [], set()
    return ([network] if network.version == version else []), set()


def _covers_all_private(networks: list[Any]) -> bool:
    return all(any(private.subnet_of(n) for n in networks) for private in _PRIVATE_RANGES)


def _order_key(rule: Rule) -> int:
    return int(rule.sequence) if rule.sequence.isdigit() else 0


def _from_whole_interface(rule: Rule, interface: str) -> bool:
    return not rule.source_not and rule.source in ("any", interface) and not rule.source_port


def _is_pass_from_interface(rule: Rule, interface: str) -> bool:
    return (
        rule.action == "pass" and rule.enabled and rule.direction in ("in", "any", "")
        and _from_whole_interface(rule, interface)
    )


def _is_any_destination(rule: Rule) -> bool:
    """Destination any (not negated), on any protocol and port or limited to some."""
    return rule.destination == "any" and not rule.destination_not


def _is_unrestricted(rule: Rule) -> bool:
    return not rule.destination_port and rule.protocol.upper() == "ANY"


def _is_internal_block(rule: Rule, interface: str) -> bool:
    """An enabled quick block of all traffic from the interface to some destination (any family)."""
    return (
        rule.action in ("block", "reject") and rule.enabled and rule.quick and not rule.narrowed
        and rule.direction in ("in", "any", "") and _from_whole_interface(rule, interface)
        and not rule.destination_not and not rule.destination_port and rule.protocol.upper() == "ANY"
    )


def _is_private_block(rule: Rule, interface: str) -> bool:
    return _is_internal_block(rule, interface) and rule.ipprotocol in ("inet", "inet46", "")


def _is_v6_block(rule: Rule, interface: str) -> bool:
    return _is_internal_block(rule, interface) and rule.ipprotocol in ("inet6", "inet46", "")


def check_wide_open_pass(
    rules: list[Rule], known: dict[str, Alias], ctx: RuleContext = _NO_CONTEXT
) -> list[Finding]:
    """For each non-WAN interface, find the interface's own enabled pass rules from the interface to any destination
    (any protocol and port, or limited to some). The rules pf evaluates for the interface are walked in pf order
    (floating, group, then the interface's own rules). IPv4: the earlier enabled quick block rules must together
    cover 10/8, 172.16/12 and 192.168/16; earlier pass rules to specific destinations are listed because they are
    exceptions. IPv6 (for inet6 and inet46 rules): see `_ipv6_isolation_finding`. Floating and group pass rules are
    rated on every interface they apply to; one finding per rule and family keeps the worst."""
    findings: list[Finding] = []
    shared: dict[tuple[int, str], tuple[Finding, list[str]]] = {}
    for interface in _candidate_interfaces(rules, ctx):
        blocks: list[Rule] = []
        blocks6: list[Rule] = []
        exceptions: list[Rule] = []
        for rule in rules_for_interface(rules, interface, ctx):
            if _is_internal_block(rule, interface):
                if _is_private_block(rule, interface):
                    blocks.append(rule)
                if _is_v6_block(rule, interface):
                    blocks6.append(rule)
                continue
            if not _is_pass_from_interface(rule, interface):
                continue
            if not _is_any_destination(rule):
                if rule.quick:
                    exceptions.append(rule)
                continue
            family = rule.ipprotocol or "inet46"
            rated = []
            if family in ("inet", "inet46"):
                rated.append(_isolation_finding(rule, interface, blocks, exceptions, known))
            if family in ("inet6", "inet46"):
                rated.append(_ipv6_isolation_finding(rule, interface, blocks6, blocks, ctx, known))
            if _owned_by(rule, interface, ctx):
                findings += rated
            else:
                for finding in rated:
                    _merge_worst(shared, finding, interface)
    return findings + _merged(shared)


def _ipv6_isolation_finding(
    rule: Rule, interface: str, blocks6: list[Rule], blocks4: list[Rule], ctx: RuleContext, known: dict[str, Alias]
) -> Finding:
    """IPv6 side of a pass rule to any destination. Other internal interfaces with IPv6 count as blocked when an
    earlier quick IPv6-capable block names the interface itself, or (static prefixes only) a network or alias that
    covers its prefix. Prefixes the ISP hands out at run time are not in the config."""
    lead = "IPv6 side of a pass rule to any destination: "
    v4_note = (" The block rules before it on this interface are IPv4 only and do not apply to IPv6."
               if blocks4 and not blocks6 else "")
    detail: dict[str, Any] = {"family": "IPv6"}
    modes = ctx.ipv6
    if modes is None or interface not in modes:
        return Finding("wide_open_pass", "low", lead + "the IPv6 setup of this interface was not found in the config, "
                       "so IPv6 isolation is not analysed." + v4_note, rule, detail)
    if not ctx.ipv6_allowed:
        return Finding("wide_open_pass", "info", lead + "IPv6 is disabled on this firewall, so no IPv6 traffic "
                       "passes." + v4_note, rule, detail)
    detail["interface_ipv6"] = modes[interface][0]
    if modes[interface][0] in _IPV6_NOT_ROUTED:
        return Finding("wide_open_pass", "info", lead + "this interface has no routed IPv6 address, so the rule "
                       "passes no routed IPv6 traffic today; it would if IPv6 were added to this interface." + v4_note,
                       rule, detail)
    others = {name: mode for name, (mode, _) in modes.items()
              if name not in (interface, "wan") and mode not in _IPV6_NOT_ROUTED}
    if not others:
        return Finding("wide_open_pass", "info", lead + "no other internal network has IPv6, so there is nothing "
                       "internal to reach over IPv6." + v4_note, rule, detail)
    named = {b.destination for b in blocks6}
    networks: list[Any] = []
    unresolved: set[str] = set()
    for block in blocks6:
        found, missing = _destination_networks(block.destination, known, 6)
        networks += found
        unresolved |= missing
    covered = sorted(
        name for name in others
        if name in named or (modes[name][1] is not None and any(modes[name][1].subnet_of(n) for n in networks))
    )
    uncovered = sorted(set(others) - set(covered))
    detail.update({
        "other_ipv6_interfaces": others, "covered": covered, "not_covered": uncovered,
        "blocking_rules": [{"origin": b.origin, "sequence": b.sequence, "destination": b.destination,
                            "description": b.description} for b in blocks6],
        "unresolved_aliases": sorted(unresolved),
    })
    if not uncovered:
        return Finding("wide_open_pass", "info", lead + "earlier IPv6 block rules on this interface cover every other "
                       "internal IPv6 network.", rule, detail)
    if not blocks6 and _is_unrestricted(rule):
        severity, text = "medium", ("no IPv6 block rule before it on this interface, so this network can reach the "
                                    "other internal IPv6 networks.")
    elif not blocks6:
        severity, text = "low", ("no IPv6 block rule before it on this interface: those protocols or ports reach the "
                                 "other internal IPv6 networks.")
    else:
        severity, text = "low", "earlier IPv6 block rules do not cover every other internal IPv6 network."
    if any(others[name] != "static" for name in uncovered):
        text += (" Networks whose IPv6 prefix comes from the ISP at run time (track6, DHCPv6, SLAAC) count as blocked "
                 "only when a block rule names the interface itself; a fixed prefix cannot confirm it.")
    return Finding("wide_open_pass", severity, lead + text + v4_note, rule, detail)


def _isolation_finding(
    rule: Rule, interface: str, blocks: list[Rule], exceptions: list[Rule], known: dict[str, Alias]
) -> Finding:
    networks: list[Any] = []
    unresolved: set[str] = set()
    for block in blocks:
        found, missing = _destination_networks(block.destination, known)
        networks += found
        unresolved |= missing
    detail = {
        "blocking_rules": [{"sequence": b.sequence, "destination": b.destination, "description": b.description}
                           for b in blocks],
        "private_ranges_covered": [str(p) for p in _PRIVATE_RANGES if any(p.subnet_of(n) for n in networks)],
        "unresolved_aliases": sorted(unresolved),
        "earlier_exceptions": [
            {"sequence": e.sequence, "destination": e.destination, "destination_port": e.destination_port,
             "description": e.description}
            for e in exceptions[:10]
        ],
    }
    full = _is_unrestricted(rule)
    if _covers_all_private(networks):
        severity = "info"
        text = ("Pass rule to any destination: earlier block rules on this interface cover all private ranges, "
                "so this rule cannot reach them.")
        if exceptions:
            text += " Earlier pass rules on this interface allow the specific destinations listed."
    elif interface == "lan":
        severity, text = "low", ("Pass rule from the LAN to any destination, without block rules for all private "
                                 "ranges before it: expected for an admin network.")
    elif not blocks and full:
        severity, text = "medium", ("Pass rule to any destination with no block rule before it on this interface: "
                                    "this network can reach every other internal network and the firewall.")
    elif not blocks:
        severity, text = "low", ("Pass rule to any destination on specific protocols or ports, with no block rule "
                                 "before it on this interface: those ports are reachable on every other internal "
                                 "network and the firewall.")
    else:
        severity, text = "low", ("Pass rule to any destination: earlier block rules do not cover all private "
                                 "ranges, or use an alias that is not resolved here.")
    return Finding("wide_open_pass", severity, text, rule, detail)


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


def check_outbound_nat(
    outbound: OutboundNat, rules: list[NatRule], uplinks: frozenset[str], configured: frozenset[str] | None = None
) -> list[Finding]:
    """Outbound NAT mode against the manual rules, and manual source NAT on internal interfaces. A rule on an
    interface that is not configured (VPN and plugin interfaces such as wireguard or openvpn) is not rated."""
    findings = []
    manual = outbound.rules_enabled + outbound.legacy_enabled
    if outbound.mode in ("automatic", "disabled") and manual:
        findings.append(Finding(
            "nat_manual_rules_ignored", "info",
            f"Outbound NAT is in {outbound.mode} mode, so the enabled manual outbound NAT rules are not used "
            "(they apply only in hybrid and manual mode).", outbound))
    if outbound.mode == "disabled" or (outbound.mode == "advanced" and not manual):
        findings.append(Finding(
            "nat_outbound_off", "info",
            "Outbound NAT is " + ("disabled" if outbound.mode == "disabled" else "in manual mode with no enabled rule")
            + ": traffic from internal networks leaves with its internal source address, which is normal only "
            "when those networks use routed public addresses.", outbound))
    if outbound.mode in ("hybrid", "advanced"):
        for rule in rules:
            if (rule.origin == "snat" and rule.enabled and rule.kind == "nat" and rule.interface not in uplinks
                    and (configured is None or rule.interface in configured)):
                findings.append(Finding(
                    "nat_outbound_internal", "low",
                    "Source NAT rule on an internal interface (no gateway, not a tunnel): traffic leaving through it "
                    "shows the firewall's address instead of the real source, which hides who sent it from logs and "
                    "rules on the other side.", rule))
    return findings


def _internal_networks(value: str, known: dict[str, Alias]) -> tuple[list[Any], bool]:
    """Networks of a 1:1 internal side, and whether that was fully resolved."""
    networks, unresolved = _destination_networks(value, known)
    return networks, bool(networks) and not unresolved


def _pass_reaches(rule: Rule, internal: list[Any], known: dict[str, Alias]) -> str:
    """Does a WAN pass rule's destination include the 1:1 internal side? yes, no or unknown."""
    if _address_kind(rule.destination, rule.destination_not) == "any":
        return "yes"
    match = _INTERFACE_ADDRESS.match(rule.destination)
    if rule.destination == "(self)" or (match is not None and match.group(2)):
        return "no"  # the firewall's own addresses, never the 1:1 internal host
    if not internal:
        return "unknown"
    networks, unresolved = _destination_networks(rule.destination, known)
    if any(n.version == i.version and i.subnet_of(n) for i in internal for n in networks):
        return "yes"
    return "unknown" if unresolved or not networks else "no"


def check_one_to_one(
    nat: list[NatRule], rules: list[Rule], known: dict[str, Alias],
    uplinks: frozenset[str] = frozenset(_WAN_IDENTIFIERS),
) -> list[Finding]:
    """Enabled 1:1 (binat) rules on an uplink, rated by the enabled pass rules of that interface whose destination
    includes the internal side: 1:1 NAT adds no pass rule of its own, and filter rules see the internal address.
    Earlier block rules are not taken into account."""
    findings = []
    for one in nat:
        if one.origin != "onetoone" or not one.enabled or one.kind != "binat" or one.interface not in uplinks:
            continue
        wan_pass = [r for r in rules
                    if r.enabled and r.action == "pass" and r.direction != "out" and r.applies_to(one.interface)]
        internal, resolved = _internal_networks(one.source, known) if not one.source_not else ([], False)
        reach: dict[str, list[Rule]] = {"yes": [], "unknown": []}
        for rule in wan_pass:
            verdict = _pass_reaches(rule, internal if resolved else [], known)
            if verdict in reach:
                reach[verdict].append(rule)
        open_rules = [r for r in reach["yes"] if _address_kind(r.source, r.source_not) == "any" and _is_unrestricted(r)]
        if open_rules:
            severity, text = "medium", ("1:1 NAT maps a public address to an internal host, and a WAN pass rule "
                                        "from any source on any protocol and port lets everything through to it.")
        elif reach["yes"]:
            severity, text = "low", ("1:1 NAT maps a public address to an internal host; WAN pass rules let some "
                                     "traffic through to it (limited by source, protocol or port).")
        elif reach["unknown"]:
            severity, text = "low", ("1:1 NAT maps a public address to an internal host; whether WAN pass rules "
                                     "reach it could not be decided (alias, interface network or unresolved "
                                     "internal side): check them.")
        else:
            severity, text = "info", ("1:1 NAT maps a public address to an internal host, but no WAN pass rule "
                                      "lets traffic in to it: translation only.")
        size = max((n.num_addresses for n in internal), default=1)
        detail: dict[str, Any] = {
            "pass_rules_reaching": [_rule_ref(r) for r in reach["yes"]][:20],
            "pass_rules_unknown": [_rule_ref(r) for r in reach["unknown"]][:20],
            "internal_addresses": size if resolved else "not resolved",
        }
        if resolved and size > 1:
            text += f" The rule maps a whole network ({size} addresses)."
        if one.reflection == "enable":
            text += " NAT reflection is enabled for it."
        if reach["yes"] or reach["unknown"]:
            text += " Earlier block rules are not checked."
        findings.append(Finding("one_to_one_exposure", severity, text, one, detail))
    return findings


def _rule_ref(rule: Rule) -> dict[str, Any]:
    return {"origin": rule.origin, "sequence": rule.sequence, "source": rule.source,
            "destination": rule.destination, "protocol": rule.protocol, "port": rule.destination_port,
            "description": rule.description}


def _side_covers(addr: str, negated: bool, port: str, other_addr: str, other_negated: bool, other_port: str) -> bool:
    address = (addr == "any" and not negated) or (addr == other_addr and negated == other_negated)
    return address and (not port or port == other_port)


def _covers(early: Rule, rule: Rule) -> bool:
    """Does the earlier rule match every packet the later rule matches? Addresses and aliases are compared by name,
    so cover that hides behind an alias is missed, never invented."""
    direction = early.direction or "in"
    return (
        not early.narrowed
        and (direction == "any" or direction == (rule.direction or "in"))
        and _family_covers(early, rule.ipprotocol)
        and (early.protocol.upper() == "ANY" or early.protocol.upper() == rule.protocol.upper())
        and _side_covers(early.source, early.source_not, early.source_port,
                         rule.source, rule.source_not, rule.source_port)
        and _side_covers(early.destination, early.destination_not, early.destination_port,
                         rule.destination, rule.destination_not, rule.destination_port)
    )


def check_rule_shadowed(rules: list[Rule], ctx: RuleContext = _NO_CONTEXT) -> list[Finding]:
    """An enabled rule of an interface that can never match: an earlier enabled quick rule on the same path matches
    all of its traffic and has a different action (pass versus block or reject). Same-action duplicates are not
    reported."""
    findings = []
    for interface in sorted(set(_candidate_interfaces(rules, ctx)) | {"wan"}):
        path = rules_for_interface(rules, interface, ctx)
        for index, rule in enumerate(path):
            if not rule.enabled or rule.interfaces != (interface,) or not _owned_by(rule, interface, ctx):
                continue
            early = next((e for e in path[:index] if e.enabled and e.quick
                          and (e.action == "pass") != (rule.action == "pass") and _covers(e, rule)), None)
            if early is not None:
                findings.append(Finding(
                    "rule_shadowed", "low",
                    "This rule never matches: an earlier quick rule with a different action matches all of its "
                    "traffic first.", rule,
                    {"earlier_rule": {"origin": early.origin, "sequence": early.sequence, "action": early.action,
                                      "interfaces": list(early.interfaces), "description": early.description}}))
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
NAT_CHECKS = (
    ("port_forward", check_port_forward),
    ("one_to_one_exposure", check_one_to_one),
    ("nat_manual_rules_ignored", check_outbound_nat),
    ("nat_outbound_off", check_outbound_nat),
    ("nat_outbound_internal", check_outbound_nat),
)
ISOLATION_CHECKS = (("wide_open_pass", check_wide_open_pass), ("rule_shadowed", check_rule_shadowed))
MANAGEMENT_CHECKS = (
    ("firewall_services_open", check_firewall_services_open),
    ("ssh_settings", check_ssh_settings),
    ("webgui_settings", check_webgui_settings),
)
SETTINGS_CHECKS = (
    ("admin_without_second_factor", check_user_accounts),
    ("user_api_keys", check_user_accounts),
    ("user_ssh_keys", check_user_accounts),
    ("default_block_logging", check_default_block_logging),
    ("remote_logging", check_remote_logging),
    ("lockout_protection", check_lockout_protection),
    ("dns_listen", check_dns_listen),
    ("ids_settings", check_ids_settings),
)
INTERFACE_CHECKS = (
    ("wan_block_bogons", check_wan_interface_blocking),
    ("wan_block_private", check_wan_interface_blocking),
)
CHECKS = RULE_CHECKS + NAT_CHECKS + INTERFACE_CHECKS + ISOLATION_CHECKS + MANAGEMENT_CHECKS + SETTINGS_CHECKS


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
    nats = nat_rules(root)
    outbound = outbound_nat(root, nats)
    wans = wan_interfaces(root)
    known_aliases = aliases(root)
    management = management_settings(root)
    settings = system_settings(root)
    users, group_count, restricted_groups = user_accounts(root)
    ids = ids_settings(root)
    wan_closed = wan_inbound_closed(wans, rules, forwards)
    ctx = rule_context(root)
    uplinks = uplink_interfaces(root)
    buckets = [rule_bucket(r, ctx) for r in rules]
    present = {tag.lower() for tag in (e.tag for e in root.iter()) if isinstance(tag, str)}
    findings = sorted(
        [f for _, rule_check in RULE_CHECKS for f in rule_check(rules)]
        + check_port_forward(forwards)
        + check_one_to_one(nats, rules, known_aliases, uplinks)
        + check_outbound_nat(outbound, nats, uplinks, ctx.configured)
        + check_wan_interface_blocking(wans)
        + check_wide_open_pass(rules, known_aliases, ctx)
        + check_rule_shadowed(rules, ctx)
        + check_firewall_services_open(rules, management, ctx)
        + check_ssh_settings(management, wan_closed)
        + check_webgui_settings(management, wan_closed)
        + check_default_block_logging(settings)
        + check_remote_logging(settings)
        + check_lockout_protection(settings, management)
        + check_dns_listen(settings)
        + check_user_accounts(users)
        + check_ids_settings(ids),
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
            "wan_inbound_closed": wan_closed,
            "aliases_read": len(known_aliases),
            "management_settings_found": management is not None,
            "rule_order": _RULE_ORDER_NOTE,
            "floating_rules": buckets.count(_FLOATING),
            "group_rules": sum(1 for b in buckets if _GROUP <= b < _INTERFACE),
            "non_quick_rules": sum(1 for r in rules if r.enabled and not r.quick),
            # VPN or plugin interface (added at run time), or an interface that is not configured: not checked
            "rules_on_unrecognised_interfaces": sum(
                1 for r in rules if ctx.configured is not None and len(r.interfaces) == 1
                and r.interfaces[0] not in ctx.configured and r.interfaces[0] not in ctx.groups),
            "ipv6_allowed": ctx.ipv6_allowed,
            "port_forwards": len(forwards),
            "nat": {
                "outbound": {**outbound.summary(), "automatic_rules": _AUTOMATIC_SNAT_NOTE},
                "one_to_one": {
                    "enabled": sum(1 for r in nats if r.origin == "onetoone" and r.enabled),
                    "disabled": sum(1 for r in nats if r.origin == "onetoone" and not r.enabled),
                    "outbound_only": sum(1 for r in nats if r.origin == "onetoone" and r.kind == "nat"),
                    # binat on an interface without a gateway: a translation between internal networks, not rated
                    "not_rated_internal": sum(1 for r in nats if r.origin == "onetoone" and r.enabled
                                              and r.kind == "binat" and r.interface not in uplinks),
                },
                "npt": {"enabled": sum(1 for el in root.findall(_NPT_RULES)
                                       if (el.findtext("enabled") or "1").strip() != "0"),
                        "disabled": sum(1 for el in root.findall(_NPT_RULES)
                                        if (el.findtext("enabled") or "1").strip() == "0")},
            },
            "system_settings": settings.summary(),
            "accounts": {
                "users": len(users), "enabled_users": sum(1 for u in users if u.enabled),
                "administrators": sum(1 for u in users if u.enabled and u.administrator),
                "groups": group_count, "groups_with_source_networks": restricted_groups,
                "api_keys_counted": sum(u.api_keys for u in users),
                "api_key_note": "API keys are counted from child entries of each user's apikeys element; the lab's "
                                "own working key does not appear in its config download, so a count of 0 is not proof "
                                "that no API key exists.",
            },
            "intrusion_detection": ids.summary() if ids.present else "not configured",
            "other_services": {
                name: "present in config, not analysed" if any(name in tag for tag in present) else "not present"
                for name in _NOT_PRESENT_PROBES
            },
            "not_analysed": list(_NOT_ANALYSED),
            "checks_run": [name for name, _ in CHECKS],
            **({"warning": _LEGACY_WARNING} if old_rules else {}),
        },
        "finding_counts": counts,
        "findings_returned": min(len(findings), max_findings),
        "findings": [f.output() for f in findings[:max_findings]],
    }
