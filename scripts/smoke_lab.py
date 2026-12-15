"""Lab smoke test: call one MCP tool, or probe one registered endpoint. Lab VM only.

Usage (from the repo root):
    uv run python scripts/smoke_lab.py opn_system_status --env E:/path/to/.env
    uv run python scripts/smoke_lab.py <tool_name> '{"arg": "value"}' --env E:/path/to/.env
    uv run python scripts/smoke_lab.py --endpoint firmware_status --env E:/path/to/.env

Tool mode calls the tool through an in-memory FastMCP client and prints its result.
Endpoint mode calls OPNsenseAPI.call (registry, write gate and blocklist still apply) and
prints only the response shape (key names, list lengths) plus any product_version values.
Config comes from load_config (process env wins over the .env file). Never prints the API
key or secret.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import defusedxml.ElementTree as ET  # noqa: N817
from fastmcp import Client

from opnsense_mcp import server
from opnsense_mcp.api_client import ENDPOINTS, OPNsenseAPI, RawBody
from opnsense_mcp.config import ConfigError, load_config

REPO_ROOT = Path(__file__).resolve().parents[1]
LAB_HOST = "192.168.71.2"


def _types(obj: dict[str, Any]) -> dict[str, str]:
    """Type name of each value (no values)."""
    return {k: type(v).__name__ for k, v in sorted(obj.items())}


def _parse_args(pairs: list[str]) -> dict[str, Any]:
    """key=value pairs; a value that parses as JSON is used as JSON, otherwise as a string."""
    out: dict[str, Any] = {}
    for pair in pairs:
        key, sep, raw = pair.partition("=")
        if not sep or not key:
            raise SystemExit(f"--arg needs key=value, got: {pair}")
        try:
            out[key] = json.loads(raw)
        except ValueError:
            out[key] = raw
    return out


_RULE_PATHS = (
    "filter/rule", "OPNsense/Firewall/Filter/rules/rule", "nat/rule", "OPNsense/Firewall/Filter/snatrules/rule",
)


def _rule_shapes(root: Any) -> dict[str, Any]:
    """Firewall rule layout for check design: per rule location, how many rules, and for each rule the tag
    names and the values of fields that are not secrets (action, interface, log, protocol, source, destination,
    description). Lab diagnostic only."""
    plain = {"type", "action", "interface", "log", "enabled", "disabled", "protocol", "ipprotocol", "direction",
             "quick", "descr", "description", "sequence", "statetype", "floating", "gateway", "nordr", "pass",
             "natreflection", "associated-rule-id", "poolopts"}
    out: dict[str, Any] = {}
    for path in _RULE_PATHS:
        rules = root.findall(path)
        if not rules:
            continue
        shown = []
        for rule in rules[:15]:
            item: dict[str, Any] = {"uuid": rule.get("uuid", ""), "tags": [c.tag for c in rule]}
            for child in rule:
                if child.tag in plain:
                    item[child.tag] = (child.text or "")[:80]
                elif child.tag.startswith(("source", "destination")) or child.tag in {"target", "local-port"}:
                    item[child.tag] = {c.tag: (c.text or "")[:60] for c in child} or (child.text or "")[:60]
            shown.append(item)
        out[path] = {"count": len(rules), "first_rules": shown}
    out["nat_other"] = _nat_other(root)
    return out


def _nat_other(root: Any) -> dict[str, Any]:
    """Outbound NAT mode and the layout of outbound and 1:1 NAT entries (tag names; plain fields only)."""
    result: dict[str, Any] = {}
    nat = root.find("nat")
    result["nat_children"] = sorted({c.tag for c in nat}) if nat is not None else []
    mode = root.find("nat/outbound/mode")
    result["outbound_mode"] = (mode.text or "")[:20] if mode is not None else None
    for name, path in (("outbound_rules", "nat/outbound/rule"), ("onetoone", "nat/onetoone")):
        entries = root.findall(path)
        result[name] = {
            "count": len(entries),
            "first_tags": [[c.tag for c in e] for e in entries[:3]],
        }
    return result


def _interface_shapes(root: Any) -> dict[str, Any]:
    """Per interface: tag names plus the values of plain, non-secret settings (lab diagnostic only)."""
    plain = {"enable", "descr", "blockpriv", "blockbogons", "if", "ipaddr", "ipaddrv6", "mtu", "spoofmac"}
    out: dict[str, Any] = {}
    interfaces = root.find("interfaces")
    for iface in list(interfaces) if interfaces is not None else []:
        item: dict[str, Any] = {"tags": [c.tag for c in iface]}
        for child in iface:
            if child.tag in plain:
                item[child.tag] = "(set)" if child.tag == "spoofmac" else (child.text or "")[:40]
        out[iface.tag] = item
    return out


def _management_shapes(root: Any) -> dict[str, Any]:
    """Web GUI and SSH settings layout for the management check: tag names plus the values of plain settings.
    Never prints certificates, keys, ciphers or anything else. Lab diagnostic only."""
    plain = {
        "webgui": {"protocol", "port", "interfaces", "disablehttpredirect", "session_timeout", "nohttpreferercheck",
                   "althostnames", "noantilockout", "compression", "accesslog", "serverlog"},
        "ssh": {"enabled", "port", "permitrootlogin", "passwordauth", "interfaces", "sshdkeyonly", "group",
                "noauto", "kex", "ciphers"},
    }
    out: dict[str, Any] = {}
    for name, fields in plain.items():
        el = root.find(f"system/{name}")
        if el is None:
            out[name] = None
            continue
        item: dict[str, Any] = {"tags": [c.tag for c in el]}
        for child in el:
            if child.tag in fields and child.tag not in {"kex", "ciphers"}:
                item[child.tag] = (child.text or "")[:60]
        out[name] = item
    return out


def _plain_children(el: Any, hide: frozenset[str] = frozenset()) -> dict[str, Any]:
    """Tag names plus short values of an element's direct children; names in hide print as (set) or (empty)."""
    item: dict[str, Any] = {"tags": [c.tag for c in el]}
    for child in el:
        if len(child) == 0:
            text = (child.text or "").strip()
            item[child.tag] = ("(set)" if text else "(empty)") if child.tag in hide else text[:60]
    return item


def _priv_summary(text: str) -> dict[str, Any]:
    entries = [x for x in text.split(",") if x]
    return {"page_all": "page-all" in entries, "entries": len(entries)}


def _users_shapes(root: Any) -> dict[str, Any]:
    """Local users and groups for the user-account check. Plain fields print their value; secrets (password, OTP
    seed, SSH keys, API key items) print only set or empty, or a count. Privilege lists print only whether they
    contain page-all and how many entries they have. Lab diagnostic only."""
    plain_user = {"uid", "name", "disabled", "scope", "expires", "shell", "language"}
    plain_group = {"gid", "name", "scope", "member", "source_networks"}
    users = []
    for user in root.findall("system/user"):
        item: dict[str, Any] = {"tags": [c.tag for c in user]}
        for child in user:
            text = (child.text or "").strip()
            if child.tag in plain_user:
                item[child.tag] = text[:40]
            elif child.tag == "apikeys":
                items = list(child)
                item["apikeys"] = {"items": len(items), "item_tags": sorted({c.tag for i in items for c in i})}
            elif child.tag == "priv":
                item["priv"] = _priv_summary(text)
            elif child.tag in {"password", "otp_seed", "authorizedkeys", "pwd_changed_at"}:
                item[child.tag] = "(set)" if text else "(empty)"
        users.append(item)
    groups = []
    for group in root.findall("system/group"):
        item = {"tags": [c.tag for c in group]}
        for child in group:
            text = (child.text or "").strip()
            if child.tag in plain_group:
                item[child.tag] = text[:60]
            elif child.tag == "priv":
                item["priv"] = _priv_summary(text)
        groups.append(item)
    return {"users": users, "groups": groups}


def _tag_paths(el: Any, prefix: str) -> Any:
    for child in el:
        path = f"{prefix}/{child.tag}"
        yield path
        yield from _tag_paths(child, path)


def _services_shapes(root: Any) -> dict[str, Any]:
    """Layout of the logging and exposed-service settings (default block logging, syslog, anti-lockout, DNS, NTP).
    Plain values only; destination host names, community strings and secrets print as (set). Lab diagnostic only."""
    secret = frozenset({"hostname", "certificate", "password", "community", "rfc5424"})
    out: dict[str, Any] = {}
    for path in ("syslog", "ntpd", "dnsmasq", "OPNsense/Syslog/general", "OPNsense/Firewall/Filter/general",
                 "OPNsense/unboundplus/general", "OPNsense/unboundplus/forwarding"):
        el = root.find(path)
        out[path] = None if el is None else _plain_children(el, secret)
    destinations = root.findall("OPNsense/Syslog/destinations/destination")
    first = [_plain_children(d, secret) for d in destinations[:3]]
    out["syslog destinations"] = {"count": len(destinations), "first": first}
    anti = root.find("system/disableantilockout")
    out["system/disableantilockout"] = None if anti is None else (anti.text or "")[:20]
    for tag in ("noantilockout", "disablechecksumoffloading"):
        el = root.find(f"system/webgui/{tag}")
        out[f"system/webgui/{tag}"] = None if el is None else (el.text or "")[:20]
    # Every element path in the document, names only (no text, no attributes), to diff between two runs of the lab.
    out["all_tag_paths"] = sorted({path for path in _tag_paths(root, "")})
    out["root tags with upnp, snmp or similar"] = sorted(
        {e.tag for e in root.iter() if any(k in e.tag.lower() for k in ("upnp", "snmp", "miniupnpd", "netsnmp"))}
    )
    return out


def _ids_shapes(root: Any) -> dict[str, Any]:
    """Layout of the IDS (Suricata) settings for the IDS config checks. Plain values for the general block,
    ruleset files, policies and user rules (first three each). Lab diagnostic only."""
    out: dict[str, Any] = {}
    general = root.find("OPNsense/IDS/general")
    out["general"] = None if general is None else _plain_children(general)
    for name, path in (("rulesets", "OPNsense/IDS/files/file"), ("policies", "OPNsense/IDS/policies/policy"),
                       ("user rules", "OPNsense/IDS/userDefinedRules/rule")):
        items = root.findall(path)
        out[name] = {"count": len(items), "first": [_plain_children(i) for i in items[:3]]}
    out["IDS child tags"] = [c.tag for c in root.find("OPNsense/IDS") or []]
    return out


_ALIAS_PATHS = ("OPNsense/Firewall/Alias/aliases/alias", "aliases/alias")


def _alias_shapes(root: Any) -> dict[str, Any]:
    """Alias layout for the isolation check: per location the count, and for each alias (first 20) the tag
    names plus name, type, enabled and a short content preview (lab diagnostic only)."""
    out: dict[str, Any] = {}
    for path in _ALIAS_PATHS:
        aliases = root.findall(path)
        if not aliases:
            continue
        shown = []
        for alias in aliases[:20]:
            item: dict[str, Any] = {"uuid": alias.get("uuid", ""), "tags": [c.tag for c in alias]}
            for child in alias:
                if child.tag in {"name", "type", "enabled", "proto", "updatefreq", "counters", "description", "descr"}:
                    item[child.tag] = (child.text or "")[:60]
                elif child.tag in {"content", "address", "detail"}:
                    item[child.tag] = (child.text or "")[:100]
            shown.append(item)
        out[path] = {"count": len(aliases), "first_aliases": shown}
    return out


def _raw_shape(body: RawBody, newest_id: str) -> dict[str, Any]:
    """Shape of a raw XML body: size, content type, file name, root tag and the NAMES of its direct children.
    Never prints any element text, attribute or value."""
    root = ET.fromstring(body.text, forbid_dtd=True)
    revision = root.find("revision")
    rev: dict[str, str] = {}
    if revision is not None:
        rev = {c.tag: (c.text or "")[:120] for c in revision if c.tag in {"time", "username", "description"}}
    return {
        "characters": len(body),
        "content_type": body.content_type,
        "filename": body.filename,
        "root_tag": root.tag,
        "child_tags": [child.tag for child in root],
        "rules": _rule_shapes(root),
        "interfaces": _interface_shapes(root),
        "aliases": _alias_shapes(root),
        "management": _management_shapes(root),
        "services": _services_shapes(root),
        "accounts": _users_shapes(root),
        "ids": _ids_shapes(root),
        "revision (time, username, description only)": rev,
        "newest id from backup_list": newest_id,
        # The header name is config-<hostname>.<domain>-<backup file name without its own "config-" prefix>.
        "header filename matches newest id": bool(newest_id)
        and body.filename.endswith("-" + newest_id.removeprefix("config-")),
    }


def _shape(data: Any) -> dict[str, Any]:
    """Key names and list lengths only, one level down; no values except product_version."""
    if isinstance(data, list):
        out_list: dict[str, Any] = {"type": "list", "len": len(data)}
        if data and isinstance(data[0], dict):
            out_list["[0].keys"] = sorted(data[0])
            out_list["[0] value types"] = _types(data[0])
        return out_list
    if not isinstance(data, dict):
        return {"type": type(data).__name__}
    out: dict[str, Any] = {"top_level_keys": sorted(data), "top_level value types": _types(data)}
    ints = {k: v for k, v in data.items() if isinstance(v, int) and not isinstance(v, bool)}
    if ints:
        out["top_level integer values"] = ints
    for key, value in data.items():
        if isinstance(value, dict):
            out[f"{key}.keys"] = sorted(value)
            first = next(iter(value.values()), None)
            if isinstance(first, dict):
                out[f"{key}[first value].keys"] = sorted(first)
        elif isinstance(value, list):
            out[f"{key}.len"] = len(value)
            if value and isinstance(value[0], dict):
                out[f"{key}[0].keys"] = sorted(value[0])
                out[f"{key}[0] value types"] = _types(value[0])
    product = data.get("product")
    out["product.product_version"] = product.get("product_version") if isinstance(product, dict) else None
    out["product_version (top level)"] = data.get("product_version")
    return out


async def _run(tool: str, args: dict[str, Any], auto_accept: bool = False) -> Any:
    async with Client(server.mcp) as client:
        result = await client.call_tool(tool, args)
        out = result.structured_content if result.structured_content is not None else result.data
    if not auto_accept:
        return out
    # Lab harness only: plans live in this process, so a plan can only be applied by the same run. A client that
    # answers the approval request itself stands in for the human; the real human path is the interactive Claude Code
    # acceptance run (docs/HANDOFF.md, Phase 5c).
    planners = ("opn_plan_alias_entry", "opn_plan_rule_toggle")
    if tool not in planners or not isinstance(out, dict) or "plan_id" not in out:
        raise SystemExit("--auto-accept-elicitation applies to opn_plan_alias_entry and opn_plan_rule_toggle only")
    print(json.dumps({"plan": out}, indent=2, default=str))

    async def accept(message: str, response_type: Any, params: Any, context: Any) -> Any:
        print(f"approval asked: {message}")
        return {} if response_type is None else response_type()

    async with Client(server.mcp, elicitation_handler=accept) as client:
        applied = await client.call_tool("opn_apply_plan", {"plan_id": out["plan_id"]})
        return applied.structured_content if applied.structured_content is not None else applied.data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("tool", nargs="?")
    parser.add_argument("--endpoint", help="registered endpoint name to probe instead of a tool")
    parser.add_argument("args", nargs="?", default="{}", help="tool arguments as a JSON object")
    parser.add_argument("--arg", action="append", default=[], metavar="KEY=VALUE",
                        help="tool input, or JSON body with --endpoint; repeatable; JSON values are parsed")
    parser.add_argument("--suffix", help="path suffix for --endpoint (for example a host id)")
    parser.add_argument("--env", type=Path, default=REPO_ROOT / ".env", help="path to the .env file")
    parser.add_argument("--auto-accept-elicitation", action="store_true",
                        help="with opn_plan_alias_entry or opn_plan_rule_toggle: also apply the plan, answering "
                             "the approval request with Accept (lab harness stand-in for the human)")
    ns = parser.parse_args()
    if bool(ns.tool) == bool(ns.endpoint):
        parser.error("give either a tool name or --endpoint NAME")
    call_args = {**json.loads(ns.args), **_parse_args(ns.arg)}

    try:
        config = load_config(dotenv_path=ns.env)
    except ConfigError as exc:
        found = "found" if ns.env.is_file() else "NOT FOUND (pass --env PATH)"
        print(f"ERROR ConfigError: {exc}\n.env file: {ns.env} ({found})", file=sys.stderr)
        return 2
    if urlsplit(config.url).hostname != LAB_HOST:
        print(f"refusing: OPNSENSE_URL host is not the lab VM ({LAB_HOST})", file=sys.stderr)
        return 2
    print(f"target: {config.url}  verify_tls: {config.verify is not False}  writes: {config.allow_writes}  "
          f"probes: {config.allow_probes} (allowed networks: {len(config.probe_allow)})  "
          f"write scopes: {list(config.write_scopes)}")

    server._api = OPNsenseAPI(config)
    try:
        if ns.endpoint:
            spec = ENDPOINTS.get(ns.endpoint)
            if spec is not None and spec.raw:
                listing = server._api.call("backup_list", suffix="this")
                items = listing.get("items") if isinstance(listing, dict) else None
                first = items[0] if isinstance(items, list) and items else None
                newest = str(first.get("id", "")) if isinstance(first, dict) else ""
                out = _raw_shape(server._api.call_raw(ns.endpoint, ns.suffix or ""), newest)
            else:
                out = _shape(server._api.call(ns.endpoint, suffix=ns.suffix, json=call_args or None))
        else:
            out = asyncio.run(_run(ns.tool, call_args, ns.auto_accept_elicitation))
    except Exception as exc:
        print(f"ERROR {type(exc).__name__}: {exc}")
        return 1
    finally:
        server._api.close()
    print(json.dumps(out, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
