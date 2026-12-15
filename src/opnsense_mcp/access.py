"""Who can do what: groups, users and privileges, read from a saved config.xml (offline, in memory).

Layout confirmed on the lab (tag names and plain values only): `system/group` has gid, name, scope, description,
member (comma-separated user ids), priv (ONE element, comma-separated page ids) and source_networks;
`system/user` has uid, name, scope, descr, disabled, expires, priv (same format, usually empty) and secrets that are
never read here: password, otp_seed, authorizedkeys, apikeys contents, email, comment.

OPNsense privileges are page-level: a group's privilege list is the real access boundary. Page ids come from the
config; they are shown only when they look like one (`page-...` or `user-...`), so admin-written text cannot ride in
a privilege field.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from xml.etree.ElementTree import Element  # noqa: S405  (type only; parsing uses defusedxml)

from .configscan import _keys_set, _legacy_flag, _revision, _set, _text, parse_config

_PRIV_RE = re.compile(r"(?:page|user)-[A-Za-z0-9_.-]{1,80}")
_FILTER_RE = re.compile(r"[A-Za-z0-9_.-]{1,80}")
_FULL_ACCESS = "page-all"
_MAX_LIST = 500
_MATCH_SHOWN = 20
_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# Substrings of page ids that grant more than reading, or reach identity, backups, power, key material, traffic
# capture, scheduled commands or the shell. Checked against the 26.7 privilege list (System > Access > Privileges,
# 141 entries, 2026-12-15) but still a judgement call: a privilege that matches nothing here is reported as is, never
# called safe. Page-level write privileges (rules, aliases, PF tables) are NOT listed: they are not admin escalation
# and the write key uses them.
SENSITIVE_MARKERS = (
    "page-all", "usermanager", "groupmanager", "authservers", "authentication", "backup", "configurationhistory",
    "defaults", "halt", "reboot", "firmware", "command", "shell", "ssh", "page-system-advanced", "packetcapture",
    "cron", "trust", "xmlrpc", "editkeys", "keypairs", "client-export", "snapshots", "wizard",
)
# Ids that contain a marker but are not sensitive: a user's own password change (authority "limited") and the HA
# status page.
NOT_SENSITIVE = frozenset({"page-system-usermanager-passwordmg", "page-status-habackup"})
# Deny privilege: a holder cannot write the config. A mitigating fact, shown as such.
_DENY_WRITE = "user-config-readonly"


def _ids(text: str) -> list[str]:
    return [part.strip() for part in text.split(",") if part.strip()]


def _privileges(el: Element) -> tuple[list[str], int]:
    """Page ids of one group or user (sorted, unique) and how many entries did not look like a page id."""
    found: set[str] = set()
    odd = 0
    for node in el.findall("priv"):
        for token in _ids(node.text or ""):
            if _PRIV_RE.fullmatch(token):
                found.add(token)
            else:
                odd += 1
    return sorted(found), odd


def _networks(text: str) -> tuple[list[str], int]:
    good, bad = [], 0
    for token in _ids(text):
        try:
            good.append(str(ipaddress.ip_network(token, strict=False)))
        except ValueError:
            bad += 1
    return good, bad


def _sensitive(privileges: list[str]) -> list[str]:
    return [p for p in privileges if p not in NOT_SENSITIVE and any(marker in p for marker in SENSITIVE_MARKERS)]


def _finding(check: str, severity: str, text: str, kind: str, name: str) -> dict[str, Any]:
    return {"check": check, "severity": severity, "text": text, "subject": {"kind": kind, "name": name}}


def access_review(
    xml_text: str, privilege: str = "", max_groups: int = 100, max_users: int = 100, name: str = ""
) -> dict[str, Any]:
    if privilege and not _FILTER_RE.fullmatch(privilege):
        raise ValueError("privilege may only contain letters, digits and . _ - (at most 80)")
    if name and not _FILTER_RE.fullmatch(name):
        raise ValueError("name may only contain letters, digits and . _ - (at most 80)")
    needle = privilege.lower()
    wanted = name.lower()  # `name` is reused as a loop variable below
    name_filter = name
    root = parse_config(xml_text)
    group_els = root.findall("system/group")
    user_els = root.findall("system/user")
    names = {_text(u, "uid", 10): _text(u, "name", 40) or "?" for u in user_els}

    findings: list[dict[str, Any]] = []
    groups: list[dict[str, Any]] = []
    user_groups: dict[str, list[dict[str, Any]]] = {}
    unrecognised = 0
    for g in group_els:
        name = _text(g, "name", 40) or "?"
        privs, odd = _privileges(g)
        nets, bad_nets = _networks(g.findtext("source_networks") or "")
        member_ids = _ids(g.findtext("member") or "")
        unknown = [m for m in member_ids if m not in names]
        unrecognised += odd
        entry = {
            "name": name, "scope": _text(g, "scope", 10), "description": _text(g, "description"),
            "members": [names[m] for m in member_ids if m in names],
            "unknown_member_ids": [m for m in unknown if m.isdigit()][:20],
            "source_networks": nets, "full_access": _FULL_ACCESS in privs,
            "privileges": privs, "privilege_count": len(privs), "sensitive_privileges": _sensitive(privs),
            "config_write_denied": _DENY_WRITE in privs,
        }
        groups.append(entry)
        if entry["config_write_denied"]:
            findings.append(_finding(
                "config_write_denied", "info",
                f"Group '{name}' holds '{_DENY_WRITE}' (System: Deny config write): its members cannot save "
                "config changes. A mitigating setting; check that no other group of theirs lifts it.", "group", name))
        for m in member_ids:
            user_groups.setdefault(m, []).append(entry)
        if unknown:
            findings.append(_finding(
                "stale_group_member", "low",
                f"Group '{name}' lists {len(unknown)} member id(s) that match no user (for example a deleted account).",
                "group", name))
        if not member_ids:
            findings.append(_finding("empty_group", "info", f"Group '{name}' has no members.", "group", name))
        if entry["full_access"] and not nets:
            findings.append(_finding(
                "full_access_group_unrestricted", "info",
                f"Group '{name}' holds all pages and has no Source Networks restriction.", "group", name))
        if bad_nets:
            findings.append(_finding(
                "source_networks_invalid", "low",
                f"Group '{name}' has {bad_nets} Source Networks entr(ies) that are not an address or network.",
                "group", name))

    users: list[dict[str, Any]] = []
    for u in user_els:
        uid = _text(u, "uid", 10)
        name = names[uid] if uid in names else (_text(u, "name", 40) or "?")
        direct, odd = _privileges(u)
        unrecognised += odd
        memberships = user_groups.get(uid, [])
        effective = sorted(set(direct).union(*(g["privileges"] for g in memberships)))
        full = _FULL_ACCESS in effective
        restricting = [g["name"] for g in memberships if g["source_networks"]]
        apikeys = u.find("apikeys")
        api_keys = len(apikeys) if apikeys is not None else 0
        enabled = not _legacy_flag(u, "disabled")
        users.append({
            "name": name, "enabled": enabled, "scope": _text(u, "scope", 10), "expires_set": _set(u, "expires"),
            "groups": [g["name"] for g in memberships], "direct_privileges": direct,
            "effective_privileges": [_FULL_ACCESS] if full else effective, "full_access": full,
            "privilege_count": 1 if full else len(effective),
            "sensitive_privileges": [_FULL_ACCESS] if full else _sensitive(effective),
            "config_write_denied": _DENY_WRITE in effective,
            "restricted_by_groups": restricting,
            "otp_seed_set": _set(u, "otp_seed"), "ssh_keys_set": _keys_set(u), "api_keys": api_keys,
        })
        if direct:
            findings.append(_finding(
                "direct_user_privileges", "low",
                f"User '{name}' holds {len(direct)} privilege(s) directly. Source Networks belongs to groups, so "
                "privileges set on the user are outside every group's restriction.", "user", name))
        if memberships and restricting and len(restricting) < len(memberships):
            findings.append(_finding(
                "mixed_group_restrictions", "info",
                f"User '{name}' belongs to groups with and without Source Networks; the unrestricted group's "
                "privileges are not limited by the restricted ones.", "user", name))
        if not enabled and full:
            findings.append(_finding(
                "disabled_user_full_access", "info",
                f"User '{name}' is disabled but would hold all pages if enabled.", "user", name))
        if enabled and api_keys and not restricting:
            findings.append(_finding(
                "api_user_without_source_networks", "low",
                f"User '{name}' has {api_keys} API key entr(ies) and no group with a Source Networks restriction"
                + (" while holding all pages." if full else "."), "user", name))
    if unrecognised:
        findings.append(_finding(
            "privilege_not_a_page_id", "low",
            f"{unrecognised} privilege entr(ies) do not look like an OPNsense page id and were not listed.",
            "config", "system"))
    findings.sort(key=lambda f: (_SEVERITY_ORDER[f["severity"]], f["check"], f["subject"]["name"]))

    holders = len(groups) + len(users)
    if wanted:
        hit_users = {u["name"] for u in users if u["name"].lower() == wanted}
        hit_groups = {g["name"] for g in groups if g["name"].lower() == wanted}
        groups = [g for g in groups if g["name"] in hit_groups or hit_users.intersection(g["members"])]
        users = [u for u in users if u["name"] in hit_users or hit_groups.intersection(u["groups"])]
        kept = {g["name"] for g in groups} | {u["name"] for u in users}
        findings = [f for f in findings if f["subject"]["name"] in kept]
    if needle:
        groups = [g for g in groups if g["full_access"] or any(needle in p.lower() for p in g["privileges"])]
        users = [u for u in users if u["full_access"] or any(needle in p.lower() for p in u["effective_privileges"])]
        for row in groups + users:
            held = row["privileges"] if "members" in row else row["effective_privileges"]
            hits = [p for p in held if needle in p.lower()]
            row["matched_by"] = [_FULL_ACCESS] if row["full_access"] and not hits else hits[:_MATCH_SHOWN]
    shown_groups, shown_users = groups[:max_groups], users[:max_users]
    out: dict[str, Any] = {"revision": _revision(root)}
    if needle or wanted:
        out["filter"] = {"groups_matching": len(groups), "users_matching": len(users)}
        if needle:
            out["filter"]["privilege"] = privilege
        if wanted:
            out["filter"]["name"] = name_filter
    by_severity: dict[str, int] = {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
    out |= {
        "groups": shown_groups, "users": shown_users, "findings": findings, "findings_by_severity": by_severity,
        "coverage": {
            "groups_total": len(group_els), "users_total": len(user_els),
            "groups_shown": len(shown_groups), "users_shown": len(shown_users),
            "truncated": len(shown_groups) < len(groups) or len(shown_users) < len(users),
            "records_checked": holders,
            "not_analysed": ["authentication servers", "per-user preferences", "privileges of other config sections"],
            "sensitive_privileges_note": "The sensitive list is a judgement call over the 26.7 ACL "
                                         "list, not a safety proof; read `privileges` as well.",
            "source_networks_note": "Source Networks is the saved setting. Whether it applies to API key logins on "
                                    "26.7 is confirmed on the lab: a call from an address outside it gets HTTP 403.",
            "api_key_note": "API keys are counted from child entries of each user's apikeys element; a count of 0 "
                            "is not proof.",
        },
    }
    return out

