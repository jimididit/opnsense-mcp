"""Parse OPNsense pf `filterlog` CSV lines and aggregate them. Pure code: no network, stdlib only.

Field order is taken from opnsense/core `src/opnsense/scripts/filter/read_log.py`:
  general : rulenr,subrulenr,anchorname,rid,interface,reason,action,dir,ipversion
  IPv4    : + tos,ecn,ttl,id,offset,ipflags,protonum,protoname,length,src,dst
  IPv6    : + class,flow,hoplimit,protoname,protonum,length,src,dst
  TCP/UDP : + srcport,dstport,...
Only validated tokens leave this module (addresses, integers, protocol names, rule ids, interface
names); raw log text is never copied into a result, so log content cannot inject instructions.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

_IFACE_RE = re.compile(r"[A-Za-z0-9_.-]{1,16}")
_ACTION_RE = re.compile(r"[a-z]{1,10}")
# Built-in rules carry an md5 hex id; rules you create carry a UUID; a few lines carry a small integer.
_RID_RE = re.compile(r"[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9]{1,12}")
_PROTO_RE = re.compile(r"[a-z0-9_-]{1,12}")
_TS_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")
_BLOCK_ACTIONS = frozenset({"block", "reject"})
_PORT_PROTOCOLS = frozenset({"6", "17"})  # TCP, UDP


@dataclass(frozen=True)
class Packet:
    rulenr: int | None  # empty when no rule matched (for example ip-option blocks)
    rid: str
    interface: str
    action: str
    direction: str
    ipversion: int
    proto: str
    src: str
    dst: str
    sport: int | None
    dport: int | None


def _port(value: str) -> int | None:
    if value.isascii() and value.isdigit() and int(value) <= 65535:
        return int(value)
    return None


def _addr(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def parse_filterlog(line: str) -> Packet | None:
    """Return a Packet, or None when the line does not match the expected layout."""
    parts = line.strip().split(",")
    if len(parts) < 9:
        return None
    rulenr, _sub, _anchor, rid, interface, _reason, action, direction, version = parts[:9]
    if rulenr and not (rulenr.isascii() and rulenr.isdigit()):
        return None
    if not _IFACE_RE.fullmatch(interface):
        return None
    if not _ACTION_RE.fullmatch(action) or direction not in {"in", "out"}:
        return None
    if rid and not _RID_RE.fullmatch(rid):
        return None
    if version == "4":
        if len(parts) < 20:
            return None
        protonum, proto, src, dst, rest = parts[15], parts[16], parts[18], parts[19], parts[20:]
    elif version == "6":
        if len(parts) < 17:
            return None
        proto, protonum, src, dst, rest = parts[12], parts[13], parts[15], parts[16], parts[17:]
    else:
        return None
    proto = proto.lower()
    src_ip, dst_ip = _addr(src), _addr(dst)
    if src_ip is None or dst_ip is None or not _PROTO_RE.fullmatch(proto):
        return None
    sport = dport = None
    if protonum in _PORT_PROTOCOLS:
        if len(rest) < 2:
            return None
        sport, dport = _port(rest[0]), _port(rest[1])
        if sport is None or dport is None:
            return None
    return Packet(
        int(rulenr) if rulenr else None, rid, interface, action, direction, int(version), proto, src_ip, dst_ip,
        sport, dport,
    )


def _top(counter: Counter[Any], n: int) -> list[tuple[Any, int]]:
    # Ties broken by key so results are stable.
    return sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0])))[:n]


@dataclass
class Aggregator:
    """Collects counts from log rows. `top_scope` is 'blocked' or 'all' for the top lists."""

    top_scope: str = "blocked"
    by_day: bool = False
    scanned: int = 0
    parsed: int = 0
    unparsed: int = 0
    newest: str = ""
    oldest: str = ""
    actions: Counter[str] = field(default_factory=Counter)
    interfaces: Counter[tuple[str, str]] = field(default_factory=Counter)
    buckets: dict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    rules: Counter[tuple[str, str]] = field(default_factory=Counter)  # (rid, action); rule numbers can shift
    rule_numbers: dict[tuple[str, str], set[int]] = field(default_factory=lambda: defaultdict(set))
    sources: Counter[str] = field(default_factory=Counter)
    services: Counter[tuple[str, int | None]] = field(default_factory=Counter)
    flows: Counter[tuple[str, str, int | None, str]] = field(default_factory=Counter)
    blocked_by_src: Counter[str] = field(default_factory=Counter)
    src_ports: dict[str, set[tuple[str, int]]] = field(default_factory=lambda: defaultdict(set))
    src_hosts: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))

    def add(self, timestamp: object, line: object) -> None:
        self.scanned += 1
        packet = parse_filterlog(line) if isinstance(line, str) else None
        if packet is None:
            self.unparsed += 1
            return
        self.parsed += 1
        ts = timestamp[:19] if isinstance(timestamp, str) and _TS_RE.match(timestamp) else ""
        if ts:
            self.newest = max(self.newest, ts)
            self.oldest = min(self.oldest, ts) if self.oldest else ts
        bucket = (ts[:10] if self.by_day else ts[:13]) if ts else "unknown"
        blocked = packet.action in _BLOCK_ACTIONS
        group = "block" if blocked else ("pass" if packet.action == "pass" else "other")
        self.actions[packet.action] += 1
        self.interfaces[(packet.interface, packet.direction)] += 1
        self.buckets[bucket][group] += 1
        self.rules[(packet.rid, packet.action)] += 1
        if packet.rulenr is not None:
            self.rule_numbers[(packet.rid, packet.action)].add(packet.rulenr)
        if self.top_scope == "all" or blocked:
            self.sources[packet.src] += 1
            self.services[(packet.proto, packet.dport)] += 1
            self.flows[(packet.src, packet.dst, packet.dport, packet.proto)] += 1
        if blocked:
            self.blocked_by_src[packet.src] += 1
            self.src_hosts[packet.src].add(packet.dst)
            if packet.dport is not None:
                self.src_ports[packet.src].add((packet.proto, packet.dport))

    def result(self, top_n: int) -> dict[str, Any]:
        scan = sorted(
            self.src_hosts,
            key=lambda s: (-len(self.src_ports.get(s, ())), -len(self.src_hosts[s]), s),
        )[:top_n]
        return {
            "rows": {"scanned": self.scanned, "parsed": self.parsed, "unparsed": self.unparsed},
            "oldest": self.oldest or None,
            "newest": self.newest or None,
            "by_action": dict(sorted(self.actions.items())),
            "by_interface_direction": [
                {"interface": i, "direction": d, "count": c} for (i, d), c in _top(self.interfaces, 50)
            ],
            "by_period": {k: dict(v) for k, v in sorted(self.buckets.items())},
            "top_rules": [
                {"rid": rid, "action": a, "count": c, "rulenrs": sorted(self.rule_numbers.get((rid, a), ()))[:10]}
                for (rid, a), c in _top(self.rules, top_n)
            ],
            "top_sources": [{"src": s, "count": c} for s, c in _top(self.sources, top_n)],
            "top_services": [{"proto": p, "dport": d, "count": c} for (p, d), c in _top(self.services, top_n)],
            "top_flows": [
                {"src": s, "dst": d, "dport": dp, "proto": p, "count": c}
                for (s, d, dp, p), c in _top(self.flows, top_n)
            ],
            "scan_signal": [
                {
                    "src": s,
                    "blocked": self.blocked_by_src[s],
                    "distinct_dst_ports": len(self.src_ports.get(s, ())),
                    "distinct_dst_hosts": len(self.src_hosts[s]),
                }
                for s in scan
            ],
        }


@dataclass
class PassReview:
    """Counts allowed (pass) traffic: inbound on WAN devices, per rule, to the firewall, and outbound by host.

    A pass line is logged once per connection (when pf creates the state), unlike block lines, which are one
    per packet. pf logs a pass only for rules with logging enabled, so absence of a pass line proves nothing.
    """

    wan_devices: frozenset[str]
    firewall_addrs: frozenset[str] = frozenset()
    scanned: int = 0
    parsed: int = 0
    unparsed: int = 0
    passes: int = 0
    newest: str = ""
    oldest: str = ""
    wan_in_sources: Counter[str] = field(default_factory=Counter)
    wan_in_flows: Counter[tuple[str, str, int | None, str]] = field(default_factory=Counter)
    wan_in_rules: Counter[str] = field(default_factory=Counter)
    rules: Counter[tuple[str, str, str]] = field(default_factory=Counter)  # (rid, interface, direction)
    rule_numbers: dict[str, set[int]] = field(default_factory=lambda: defaultdict(set))
    to_firewall: Counter[str] = field(default_factory=Counter)
    hosts: Counter[str] = field(default_factory=Counter)
    host_dsts: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    host_ports: dict[str, set[tuple[str, int]]] = field(default_factory=lambda: defaultdict(set))
    host_flows: Counter[tuple[str, str, int | None, str]] = field(default_factory=Counter)

    def add(self, timestamp: object, line: object) -> None:
        self.scanned += 1
        packet = parse_filterlog(line) if isinstance(line, str) else None
        if packet is None:
            self.unparsed += 1
            return
        self.parsed += 1
        ts = timestamp[:19] if isinstance(timestamp, str) and _TS_RE.match(timestamp) else ""
        if ts:
            self.newest = max(self.newest, ts)
            self.oldest = min(self.oldest, ts) if self.oldest else ts
        if packet.action != "pass":
            return
        self.passes += 1
        self.rules[(packet.rid, packet.interface, packet.direction)] += 1
        if packet.rulenr is not None:
            self.rule_numbers[packet.rid].add(packet.rulenr)
        flow = (packet.src, packet.dst, packet.dport, packet.proto)
        if packet.direction != "in":
            return  # on a WAN-out pass the source is already NAT-rewritten; attribute by the inbound LAN line
        if packet.interface in self.wan_devices:
            self.wan_in_sources[packet.src] += 1
            self.wan_in_flows[flow] += 1
            self.wan_in_rules[packet.rid] += 1
        elif packet.dst in self.firewall_addrs:
            self.to_firewall[packet.src] += 1  # management traffic: GUI, DNS, NTP to the firewall itself
        else:
            self.hosts[packet.src] += 1
            self.host_dsts[packet.src].add(packet.dst)
            self.host_flows[flow] += 1
            if packet.dport is not None:
                self.host_ports[packet.src].add((packet.proto, packet.dport))

    def result(self, top_n: int, labels: dict[str, str]) -> dict[str, Any]:
        def rule_row(rid: str, count: int) -> dict[str, Any]:
            return {"rid": rid, "label": labels.get(rid, ""), "rulenrs": sorted(self.rule_numbers.get(rid, ()))[:10],
                    "connections": count}

        return {
            "rows": {"scanned": self.scanned, "parsed": self.parsed, "unparsed": self.unparsed},
            "oldest": self.oldest or None,
            "newest": self.newest or None,
            "pass_lines": self.passes,
            "inbound_wan_passes": {
                "connections": sum(self.wan_in_sources.values()),
                "top_sources": [{"src": s, "connections": c} for s, c in _top(self.wan_in_sources, top_n)],
                "top_flows": [
                    {"src": s, "dst": d, "dport": dp, "proto": p, "connections": c}
                    for (s, d, dp, p), c in _top(self.wan_in_flows, top_n)
                ],
                "top_rules": [rule_row(rid, c) for rid, c in _top(self.wan_in_rules, top_n)],
            },
            "passes_by_rule": [
                {**rule_row(rid, c), "interface": i, "direction": d} for (rid, i, d), c in _top(self.rules, top_n)
            ],
            "to_firewall": [{"src": s, "connections": c} for s, c in _top(self.to_firewall, top_n)],
            "outbound_by_host": [
                {
                    "src": h,
                    "connections": c,
                    "distinct_dst_hosts": len(self.host_dsts[h]),
                    "distinct_dst_ports": len(self.host_ports.get(h, ())),
                }
                for h, c in _top(self.hosts, top_n)
            ],
            "outbound_top_flows": [
                {"src": s, "dst": d, "dport": dp, "proto": p, "connections": c}
                for (s, d, dp, p), c in _top(self.host_flows, top_n)
            ],
        }
