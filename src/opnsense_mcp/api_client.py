"""OPNsense API client. ALL safety checks live here, not in individual tools.

Rules enforced on every request:
  1. Only endpoints in ENDPOINTS can be called (no free-form paths from tools).
  2. Endpoints flagged write=True are refused unless OPNSENSE_ALLOW_WRITES is on.
  3. A blocklist (halt, reboot, firmware update, config restore, ...) is always refused,
     checked after path normalization.
  4. Path suffixes (UUIDs etc.) must match a single-segment allowlist regex.
  5. Probe endpoints (ping, traceroute: the one approved exception to "no write tools", see docs/HANDOFF.md) are
     refused by call() and call_raw(). They run only through probe_slot(): OPNSENSE_ALLOW_PROBES, a target allowlist
     (empty by default), a total budget, one probe in flight and a minimum spacing.
  6. Raw (non-JSON) responses exist only for endpoints registered raw=True, through call_raw(), with a
     size cap, a content-type check and a body that never appears in repr, str or error messages.
  7. Config writes (Phase 5, approved design in docs/HANDOFF.md) exist only as write=True endpoints with a scope and run
     only through OPNsenseAPI.write(): OPNSENSE_ALLOW_WRITES, a listed scope, a listed API host, the separate write
     API key, a fixed request body built here, a budget and one write in flight. call() and call_raw() refuse them.

Target release: OPNsense 26.7.x (snake_case endpoints, no savepoint API).
"""

from __future__ import annotations

import ipaddress
import logging
import posixpath
import re
import ssl
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

import httpx

from .config import Config
from .sanitize import clean_text

_SUFFIX_RE = re.compile(r"[A-Za-z0-9_.,-]+")

BLOCKED_PATTERNS = [
    re.compile(r"^core/firmware/(update|upgrade|reboot|poweroff|audit|install|remove|reinstall)"),
    # The controller actions are revertBackup/deleteBackup: match both spellings, any case.
    re.compile(r"^core/backup/(revert_?backup|delete_?backup|restore)", re.IGNORECASE),
    re.compile(r"^core/system/(halt|reboot|poweroff)"),
    re.compile(r"^core/service/(start|stop|restart)"),
    re.compile(r"^(auth|core/user)/"),
    re.compile(r"^diagnostics/log/[^/]+/[^/]+/clear"),  # never wipe logs (evidence)
    re.compile(r"^firewall/migration/flush", re.IGNORECASE),  # deletes all legacy rules / legacy outbound NAT
    # The privilege that allows alias entry add/delete also allows emptying a whole table: never reachable.
    re.compile(r"^firewall/alias_util/flush", re.IGNORECASE),
    # Suricata: the one privilege "Services: Intrusion Detection" also allows these, so they are blocked here.
    # Controller actions are camelCase (dropAlertLog); the doc names use underscores: match both.
    re.compile(r"^ids/service/(start|stop|restart|reconfigure|reload_?rules|update_?rules|drop_?alert_?log)",
               re.IGNORECASE),
    re.compile(r"^ids/settings/(set|add|del|toggle)", re.IGNORECASE),
]


class ApiError(RuntimeError):
    """API failure. Messages never include credentials."""


class WritesDisabled(ApiError):
    pass


class BlockedEndpoint(ApiError):
    pass


class ProbesDisabled(ApiError):
    pass


class ProbeRefused(ApiError):
    """A probe was refused by the target policy or the budget. The message names the rule, never a secret."""


class WriteRefused(ApiError):
    """A write was refused by a gate, the input policy or the budget. The message names the rule, never a secret."""


# OpenSSL verify codes (x509_vfy.h) that point at a cause the user can fix.
_CERT_NAME_CODES = {62, 64}  # hostname mismatch, IP address mismatch
_CERT_TIME_CODES = {9, 10}  # not yet valid, expired
_CERT_TRUST_CODES = {2, 18, 19, 20, 21}  # issuer unknown, self-signed, untrusted chain


def transport_error_message(exc: httpx.HTTPError) -> str:
    """A message naming the likely cause of a failed request. Built from the exception type and the TLS verify
    code only, never from the exception text (which can echo addresses or server data)."""
    name = type(exc).__name__
    cause: BaseException | None = exc
    while cause is not None and not isinstance(cause, ssl.SSLCertVerificationError):
        cause = cause.__cause__ or cause.__context__
    if isinstance(cause, ssl.SSLCertVerificationError):
        code = cause.verify_code
        if code in _CERT_TRUST_CODES:
            return (f"TLS certificate check failed ({name}): the firewall's certificate is not signed by a CA this "
                    "server trusts. Set the firewall's CA certificate (OPNSENSE_CA_BUNDLE, or the CA certificate "
                    "setting of the Claude Desktop extension).")
        if code in _CERT_NAME_CODES:
            return (f"TLS certificate check failed ({name}): the address in the firewall URL is not one of the "
                    "names in the firewall's certificate. Use an address the certificate lists, or add this one "
                    "to its alternative names.")
        if code in _CERT_TIME_CODES:
            return (f"TLS certificate check failed ({name}): the firewall's certificate has expired or is not "
                    "valid yet. Renew it on the firewall, or check this computer's clock.")
        return f"TLS certificate check failed ({name}): the firewall's certificate was rejected."
    if isinstance(exc, httpx.TimeoutException):
        return (f"request timed out ({name}): the firewall did not answer. Check the address, the network path "
                "(VPN) and that a firewall rule allows this computer to reach the web GUI port.")
    if isinstance(exc, httpx.ConnectError):
        return (f"could not connect to the firewall ({name}): check the address and port, the network path (VPN) "
                "and that a firewall rule allows this computer to reach the web GUI port.")
    return f"request failed: {name}"


@dataclass(frozen=True)
class Endpoint:
    path: str
    method: str = "GET"
    write: bool = False
    # Probe endpoints start an active probe from the firewall (ping, traceroute). Not a read and not a config write:
    # their own gate (OPNSENSE_ALLOW_PROBES) and typed entry point (probe_slot), never call().
    probe: bool = False
    # Raw endpoints return a non-JSON body (the config download). They are read-only by construction.
    raw: bool = False
    max_bytes: int = 0
    suffixes: frozenset[str] = frozenset()  # the only suffixes a raw endpoint accepts
    # A write endpoint carries the scope that OPNSENSE_WRITE_SCOPES must list; no other endpoint has one.
    scope: str = ""

    def __post_init__(self) -> None:
        if self.probe and (self.write or self.raw):
            raise ValueError("a probe endpoint is neither a write endpoint nor a raw endpoint")
        if self.write and (not self.scope or self.raw):
            raise ValueError("a write endpoint needs a scope and cannot be a raw endpoint")
        if self.scope and not self.write:
            raise ValueError("only a write endpoint has a scope")
        if self.raw and (self.method != "GET" or self.write or self.max_bytes <= 0 or not self.suffixes):
            raise ValueError("a raw endpoint must be a GET, not a write, with a size cap and fixed suffixes")


# Add entries one at a time as the matching tool is built and the privilege is granted.
# Paths marked "unverified" have not been smoke-tested against the lab VM yet.
ENDPOINTS: dict[str, Endpoint] = {
    "firmware_status": Endpoint("core/firmware/status"),
    "service_search": Endpoint("core/service/search"),
    "gateway_status": Endpoint("routes/gateway/status"),
    "arp_table": Endpoint("diagnostics/interface/get_arp"),
    "ndp_table": Endpoint("diagnostics/interface/get_ndp"),
    "interface_statistics": Endpoint("diagnostics/interface/get_interface_statistics"),
    "firewall_log": Endpoint("diagnostics/firewall/log"),
    "pf_states": Endpoint("diagnostics/firewall/query_states", method="POST"),  # POST search, not a write
    "interfaces_info": Endpoint("interfaces/overview/interfaces_info"),
    "log_filter": Endpoint("diagnostics/log/core/filter", method="POST"),  # POST search, not a write
    # Suricata reads. query_alerts is a POST search, not a write. (get_alert_info needs an id suffix: 404 without.)
    "ids_status": Endpoint("ids/service/status"),  # lab-verified 2026-12-13
    "ids_alerts": Endpoint("ids/service/query_alerts", method="POST"),  # lab-verified 2026-12-13
    # Rule sets, policies and installed rules (reads; the POSTs are searches). Unverified until probed on the lab.
    "ids_rulesets": Endpoint("ids/settings/list_rulesets"),  # unverified
    "ids_policies": Endpoint("ids/settings/search_policy", method="POST"),  # unverified
    "ids_installed_rules": Endpoint("ids/settings/search_installed_rules", method="POST"),  # unverified
    # Probe endpoints (approved exception to "no write tools"): run only through OPNsenseAPI.probe(), never call().
    # Shapes from the source at commit 09a98cd and the owner's devtools capture 2026-12-14; lab-verified: pending.
    "ping_set": Endpoint("diagnostics/ping/set", method="POST", probe=True),
    "ping_start": Endpoint("diagnostics/ping/start", method="POST", probe=True),
    "ping_remove": Endpoint("diagnostics/ping/remove", method="POST", probe=True),
    "ping_jobs": Endpoint("diagnostics/ping/search_jobs", method="POST", probe=True),
    "traceroute_run": Endpoint("diagnostics/traceroute/set", method="POST", probe=True),
    "backup_providers": Endpoint("core/backup/providers"),  # probe only: no tool uses it
    "backup_list": Endpoint("core/backup/backups"),  # config revisions; suffix is the host id, "this"
    # The newest saved config.xml (raw XML). Read only through call_raw and parsed in memory; never returned.
    "config_download": Endpoint("core/backup/download", raw=True, max_bytes=5_000_000, suffixes=frozenset({"this"})),
    # Writes (scope alias_entries): add or delete ONE address of a host or network alias, through OPNsenseAPI.write()
    # only. Privilege "Diagnostics: PF Table IP addresses" (page-diagnostics-tables). alias_util/flush is blocked.
    "alias_entry_add": Endpoint("firewall/alias_util/add", method="POST", write=True, scope="alias_entries"),
    "alias_entry_delete": Endpoint("firewall/alias_util/delete", method="POST", write=True, scope="alias_entries"),
    # Writes (scope rule_toggle): enable or disable ONE MVC rule, then make it live, through
    # OPNsenseAPI.write_rule_toggle() only. Privilege "Firewall: Rules" (page-filter-api), which is wide: the gate is
    # the protection. rule_apply never runs alone.
    "rule_toggle": Endpoint("firewall/filter/toggle_rule", method="POST", write=True, scope="rule_toggle"),
    "rule_apply": Endpoint("firewall/filter/apply", method="POST", write=True, scope="rule_toggle"),
}


def _normalize(path: str) -> str:
    return posixpath.normpath(path.strip("/"))


def check_path(path: str) -> str:
    norm = _normalize(path)
    if norm.startswith("..") or "//" in path:
        raise BlockedEndpoint("invalid path")
    for pattern in BLOCKED_PATTERNS:
        if pattern.match(norm):
            raise BlockedEndpoint(f"endpoint is blocked: {norm}")
    return norm


_RAW_CONTENT_TYPES = frozenset({"application/octet-stream", "application/xml", "text/xml"})
_FILENAME_RE = re.compile(r"filename=([^;]+)", re.IGNORECASE)
_SAFE_FILENAME_RE = re.compile(r"[A-Za-z0-9._@ -]{1,200}")


class RawBody:
    """A raw response body. Its text is reachable only through `.text`; printing, logging, repr or pickling it
    shows the size only, so it cannot leak through a tool result or an error message by accident."""

    __slots__ = ("_text", "content_type", "filename")

    def __init__(self, text: str, content_type: str, filename: str) -> None:
        self._text = text
        self.content_type = content_type
        self.filename = filename  # from Content-Disposition, validated; empty when missing or odd

    @property
    def text(self) -> str:
        return self._text

    def __len__(self) -> int:
        return len(self._text)

    def __repr__(self) -> str:
        return f"<RawBody {len(self._text)} characters, content hidden>"

    __str__ = __repr__

    def __reduce__(self) -> Any:
        raise TypeError("RawBody cannot be pickled")


def _header_filename(disposition: str) -> str:
    match = _FILENAME_RE.search(disposition)
    if not match:
        return ""
    name = unquote(match.group(1).strip().strip('"'))
    return name if _SAFE_FILENAME_RE.fullmatch(name) else ""


WRITE_BUDGET = 5  # applied writes per server process (refused ones do not count)
_ALIAS_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,31}")
RULE_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ADDRESS_TEXT_RE = re.compile(r"[0-9A-Fa-f:.]{2,45}(/[0-9]{1,3})?")
_WRITE_MIN_PREFIX = {4: 16, 6: 48}  # widest network an alias entry may be: a typo must not match everything
_write_audit = logging.getLogger("opnsense_mcp.write")


def check_alias_address(address: str) -> str:
    """The canonical text of one alias entry (an address or a network), or WriteRefused. Host bits must be zero in a
    network; loopback, multicast, unspecified, link-local and cloud metadata addresses are refused; a network must be
    /16 or narrower (IPv4) or /48 or narrower (IPv6)."""
    if not isinstance(address, str) or not _ADDRESS_TEXT_RE.fullmatch(address):
        raise WriteRefused("address must be an IP address or a network in CIDR form (no host names)")
    try:
        net = ipaddress.ip_network(address, strict=True)
    except ValueError:
        raise WriteRefused("address is not a valid address or network (host bits must be zero in a network)") from None
    if net.version == 6 and isinstance(net.network_address, ipaddress.IPv6Address) and net.network_address.ipv4_mapped:
        raise WriteRefused("IPv4-mapped IPv6 addresses are not accepted")
    first = net.network_address
    if first.is_loopback or first.is_multicast or first.is_unspecified or first.is_link_local:
        raise WriteRefused("address is loopback, multicast, unspecified or link-local")
    if any(net.version == bad.version and net.overlaps(bad) for bad in _PROBE_NEVER):
        raise WriteRefused("address is a cloud metadata address")
    if net.prefixlen < _WRITE_MIN_PREFIX[net.version]:
        raise WriteRefused(
            f"network is wider than /{_WRITE_MIN_PREFIX[net.version]} (IPv{net.version}): too broad for one entry")
    return str(net.network_address) if net.prefixlen == net.max_prefixlen and "/" not in address else str(net)


PROBE_KINDS = frozenset({"ping", "traceroute"})
PROBE_BUDGET = 20  # probes per server process (failed ones count)
PROBE_MIN_SPACING = 2.0  # seconds between the start of two probes
PING_MAX_COUNT = 3
TRACEROUTE_TIMEOUT = 35.0  # the firewall script stops at 20 s; allow for its overhead
PING_POLLS = 4
PING_DESCRIPTION = "opnsense-mcp probe"  # marks our jobs so a stale one can be swept
_JOB_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_audit = logging.getLogger("opnsense_mcp.probe")
_IP_TEXT_RE = re.compile(r"[0-9A-Fa-f:.]{2,45}")
# Refused even when an allowlisted network covers them: cloud metadata services.
_PROBE_NEVER = tuple(ipaddress.ip_network(n) for n in ("169.254.169.254/32", "fd00:ec2::254/128"))


def check_probe_target(target: str, allowed: tuple[str, ...]) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Return the target as an IP address, or raise ProbeRefused. IP literals only: a hostname would make the
    firewall resolve it, which is a data channel. The allowlist is empty by default, so nothing passes until the
    owner lists networks."""
    if not isinstance(target, str) or not _IP_TEXT_RE.fullmatch(target):
        raise ProbeRefused("target must be an IP address (no hostnames, no scope ids)")
    try:
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(target)
    except ValueError:
        raise ProbeRefused("target must be an IP address (no hostnames, no scope ids)") from None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip == ipaddress.IPv4Address("255.255.255.255"):
        raise ProbeRefused("target is a loopback, multicast, unspecified or broadcast address")
    networks = [ipaddress.ip_network(n) for n in allowed]
    if any(ip.version == net.version and ip in net for net in _PROBE_NEVER):
        raise ProbeRefused("target is a cloud metadata address")
    if not any(ip.version == net.version and ip in net for net in networks):
        raise ProbeRefused("target is not in OPNSENSE_PROBE_ALLOW (the list is empty by default)")
    return ip


class OPNsenseAPI:
    def __init__(self, config: Config, transport: httpx.BaseTransport | None = None) -> None:
        self._allow_writes = config.allow_writes
        self._allow_probes = config.allow_probes
        self._probe_allow = config.probe_allow
        self._write_scopes = config.write_scopes
        self._write_hosts = config.write_hosts
        self._write_key = (config.write_api_key, config.write_api_secret)
        self._host = (urlsplit(config.url).hostname or "").lower()
        self._verify = config.verify
        self._base_url = config.url + "/"
        self._transport = transport
        self._write_client: httpx.Client | None = None  # built on the first write, never for reads
        self._write_lock = threading.Lock()  # held for the whole write: one in flight
        self._writes_used = 0
        self._probe_lock = threading.Lock()  # held for the whole probe: one in flight
        self._probes_used = 0
        self._last_probe = float("-inf")
        self._slot_active = False
        self._client = httpx.Client(
            base_url=config.url + "/",
            auth=(config.api_key, config.api_secret),
            verify=config.verify,
            follow_redirects=False,
            timeout=httpx.Timeout(15.0),
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()
        if self._write_client is not None:
            self._write_client.close()

    def call(
        self,
        name: str,
        suffix: str | None = None,
        json: dict[str, Any] | None = None,
    ) -> Any:
        ep = ENDPOINTS.get(name)
        if ep is None:
            raise BlockedEndpoint(f"unknown endpoint name: {name}")
        if ep.probe:
            raise BlockedEndpoint(f"endpoint {name} is a probe endpoint: it runs only through probe_slot")
        if ep.raw:
            raise BlockedEndpoint(f"endpoint {name} returns a raw body: use call_raw")
        if ep.write:
            if not self._allow_writes:
                raise WritesDisabled("writes are disabled (OPNSENSE_ALLOW_WRITES is not true)")
            raise BlockedEndpoint(f"endpoint {name} is a write endpoint: it runs only through write()")
        path = ep.path
        if suffix is not None:
            if not _SUFFIX_RE.fullmatch(suffix) or suffix in {".", ".."}:
                raise BlockedEndpoint("invalid path suffix")
            path = f"{path}/{suffix}"
        return self._send(ep.method, check_path(path), json)

    def _send(
        self, method: str, path: str, json: dict[str, Any] | None, timeout: float | None = None,
        client: httpx.Client | None = None,
    ) -> Any:
        """One JSON request. `path` has already passed check_path. `timeout` overrides the default (probes only).
        `client` is the write client for write(); every other caller uses the read client."""
        use = client or self._client
        try:
            if timeout is None:
                resp = use.request(method, path, json=json)
            else:
                resp = use.request(method, path, json=json, timeout=timeout)
        except httpx.HTTPError as exc:
            raise ApiError(transport_error_message(exc)) from None
        if resp.status_code in (401, 403):
            raise ApiError(f"HTTP {resp.status_code}: check API user, privileges and Source Networks")
        if resp.status_code >= 400:
            raise ApiError(f"HTTP {resp.status_code} from {path}")
        try:
            return resp.json()
        except ValueError:
            raise ApiError("response was not JSON") from None

    @contextmanager
    def probe_slot(
        self, kind: str, target: str, count: int = 1
    ) -> Iterator[tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]]:
        """Authorize one active probe and hold the single in-flight slot until the block ends. Checks, in order: the
        probe gate, the kind and count, the target policy, one-in-flight, the spacing and the total budget. The probe
        runs inside the block; a failed probe still counts against the budget once authorized."""
        if not self._allow_probes:
            raise ProbesDisabled("probes are disabled (OPNSENSE_ALLOW_PROBES is not true)")
        if kind not in PROBE_KINDS:
            raise ProbeRefused("unknown probe kind")
        limit = PING_MAX_COUNT if kind == "ping" else 1
        if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= limit:
            raise ProbeRefused(f"count for {kind} must be 1 to {limit}")
        ip = check_probe_target(target, self._probe_allow)
        if not self._probe_lock.acquire(blocking=False):
            raise ProbeRefused("another probe is still running")
        try:
            now = time.monotonic()
            if now - self._last_probe < PROBE_MIN_SPACING:
                raise ProbeRefused("probes must be at least a few seconds apart: wait and retry")
            if self._probes_used >= PROBE_BUDGET:
                raise ProbeRefused(f"probe budget of {PROBE_BUDGET} for this server run is used up")
            self._probes_used += 1
            self._last_probe = now
            self._slot_active = True
            yield ip, count
        finally:
            self._slot_active = False
            self._probe_lock.release()

    def _probe_call(
        self, name: str, suffix: str | None = None, json: dict[str, Any] | None = None, timeout: float | None = None
    ) -> Any:
        """Send one request to a registered probe endpoint. Only valid inside probe_slot()."""
        ep = ENDPOINTS.get(name)
        if ep is None or not ep.probe or not self._slot_active:
            raise BlockedEndpoint(f"{name} is not a probe endpoint, or no probe slot is held")
        path = ep.path
        if suffix is not None:
            if not _JOB_ID_RE.fullmatch(suffix):
                raise BlockedEndpoint("invalid probe job id")
            path = f"{path}/{suffix}"
        return self._send(ep.method, check_path(path), json, timeout)

    def probe(self, kind: str, target: str, count: int = 1) -> dict[str, Any]:
        """Run one authorized probe and return the firewall's raw answer for the tool to validate:
        ping gives {"job": <job row>}, traceroute gives {"response": <response>}. Writes one audit line to stderr."""
        outcome = "error"
        try:
            with self.probe_slot(kind, target, count) as (ip, n):
                result = self._ping(ip, n) if kind == "ping" else self._traceroute(ip)
            outcome = "ok"
            return result
        except ProbeRefused:
            outcome = "refused"
            raise
        except ProbesDisabled:
            outcome = "disabled"
            raise
        finally:
            _audit.warning("probe kind=%s target=%s outcome=%s", clean_text(kind, 12), clean_text(target, 45), outcome)

    def write(self, name: str, alias: str, address: str) -> dict[str, str]:
        """Add or delete ONE address of a host or network alias (endpoints alias_entry_add / alias_entry_delete). The
        only way a registered write endpoint can run. Checks, in order: OPNSENSE_ALLOW_WRITES, the endpoint and its
        scope, the API host, the write API key, the alias name, the address policy, the budget and one-in-flight. The
        request body is built here from the checked address. Returns {"status": "done"} or raises. One audit line."""
        outcome = "refused"
        shown = clean_text(address, 50) if isinstance(address, str) else "?"
        try:
            ep = self.check_write_gates(name)
            if ep.scope != "alias_entries":
                raise BlockedEndpoint(f"{name} is not an alias entry endpoint")
            if not isinstance(alias, str) or not _ALIAS_NAME_RE.fullmatch(alias):
                raise WriteRefused("alias name is not valid")
            canonical = check_alias_address(address)
            with self._write_slot():
                outcome = "error"
                result = self._send(ep.method, check_path(f"{ep.path}/{alias}"), {"address": canonical},
                                    client=self._get_write_client())
            if not isinstance(result, dict) or result.get("status") != "done":
                status = clean_text(str(result.get("status", "")) if isinstance(result, dict) else "", 40)
                raise ApiError(f"the firewall did not apply the change (status: {status or 'none'})")
            outcome = "ok"
            return {"status": "done"}
        except WritesDisabled:
            outcome = "disabled"
            raise
        finally:
            _write_audit.warning("write endpoint=%s alias=%s address=%s outcome=%s", clean_text(str(name), 24),
                                 clean_text(str(alias), 32), shown, outcome)

    def write_rule_toggle(self, rule_uuid: str, enabled: bool) -> dict[str, str]:
        """Enable or disable ONE MVC firewall rule and make the change live (endpoints rule_toggle then rule_apply).
        Same gates, budget (the pair is one unit), lock and audit line as write(). The apply call runs only after the
        toggle reported exactly the requested state and a real change. If the toggle is saved but the apply fails, the
        error says so and nothing is retried. Returns {"result": "Enabled"|"Disabled", "apply": "ok"}."""
        outcome = "refused"
        shown = clean_text(str(rule_uuid), 36)
        try:
            toggle = self.check_write_gates("rule_toggle")
            apply_ep = self.check_write_gates("rule_apply")
            if not isinstance(rule_uuid, str) or not RULE_UUID_RE.fullmatch(rule_uuid):
                raise WriteRefused("rule id is not a valid uuid")
            if not isinstance(enabled, bool):
                raise WriteRefused("enabled must be true or false")
            want = "Enabled" if enabled else "Disabled"
            with self._write_slot():
                outcome = "error"
                client = self._get_write_client()
                result = self._send(toggle.method, check_path(f"{toggle.path}/{rule_uuid}/{'1' if enabled else '0'}"),
                                    None, client=client)
                if not isinstance(result, dict) or result.get("result") != want or result.get("changed") is not True:
                    raise ApiError("the firewall did not change the rule (it may already be in that state)")
                outcome = "saved_not_live"
                applied = self._send(apply_ep.method, check_path(apply_ep.path), None, client=client)
            status = clean_text(str(applied.get("status", "")), 40) if isinstance(applied, dict) else ""
            if not status.upper().startswith("OK"):
                raise ApiError(f"the rule change was saved but could not be applied (status: {status or 'none'}); "
                               "nothing was retried")
            outcome = "ok"
            return {"result": want, "apply": "ok"}
        except WritesDisabled:
            outcome = "disabled"
            raise
        finally:
            _write_audit.warning("write endpoint=rule_toggle rule=%s enabled=%s outcome=%s", shown, enabled, outcome)

    @contextmanager
    def _write_slot(self) -> Iterator[None]:
        """One write in flight and the per-process budget; held for the whole write."""
        if not self._write_lock.acquire(blocking=False):
            raise WriteRefused("another write is still running")
        try:
            if self._writes_used >= WRITE_BUDGET:
                raise WriteRefused(f"write budget of {WRITE_BUDGET} for this server run is used up")
            self._writes_used += 1
            yield
        finally:
            self._write_lock.release()

    def check_write_gates(self, name: str) -> Endpoint:
        """The gates every write passes before anything is sent: OPNSENSE_ALLOW_WRITES, the write endpoint and its
        scope, the API host, the write API key. Returns the endpoint, or raises. Sends nothing (the plan tool uses it
        to refuse early, before a human is asked)."""
        ep = ENDPOINTS.get(name)
        if ep is None or not ep.write:
            raise BlockedEndpoint(f"{name} is not a write endpoint")
        if not self._allow_writes:
            raise WritesDisabled("writes are disabled (OPNSENSE_ALLOW_WRITES is not true)")
        if ep.scope not in self._write_scopes:
            raise WriteRefused(f"scope {ep.scope} is not listed in OPNSENSE_WRITE_SCOPES")
        if self._host not in self._write_hosts:
            raise WriteRefused("this firewall's address is not listed in OPNSENSE_WRITE_HOSTS")
        if not all(self._write_key):
            raise WriteRefused("no write API key is configured (OPNSENSE_WRITE_API_KEY and _SECRET)")
        return ep

    def _get_write_client(self) -> httpx.Client:
        if self._write_client is None:
            self._write_client = httpx.Client(
                base_url=self._base_url,
                auth=self._write_key,
                verify=self._verify,
                follow_redirects=False,
                timeout=httpx.Timeout(15.0),
                transport=self._transport,
            )
        return self._write_client

    def _ping_remove(self, job: str) -> str:
        """Remove a ping job. Returns "" when it is gone, otherwise the reason of the last failure (cleaned)."""
        reason = ""
        for attempt in range(3):
            if attempt:
                time.sleep(1.0)
            try:
                res = self._probe_call("ping_remove", job)
                if isinstance(res, dict) and res.get("status") == "ok":
                    return ""
                reason = "answer: " + clean_text(res.get("status") if isinstance(res, dict) else type(res).__name__, 30)
            except ApiError as exc:
                reason = clean_text(str(exc), 80)
        _audit.warning("ping job %s could not be removed (%s): remove it in the GUI (Interfaces: Diagnostics: Ping)",
                       job, reason)
        return reason

    def _sweep_stale_pings(self) -> None:
        """Remove ping jobs this server left behind (a killed server never reached its `finally`, and the firewall
        would keep pinging for up to a day). Only jobs whose description is ours are touched. Best effort."""
        try:
            jobs = self._probe_call("ping_jobs", json={"current": 1, "rowCount": 100})
        except ApiError:
            return
        rows = jobs.get("rows") if isinstance(jobs, dict) else None
        for r in rows if isinstance(rows, list) else []:
            if isinstance(r, dict) and r.get("description") == PING_DESCRIPTION and _JOB_ID_RE.fullmatch(
                str(r.get("id", ""))
            ):
                self._ping_remove(str(r["id"]))

    def _ping(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address, seconds: int) -> dict[str, Any]:
        """Fixed template: no source address, packet size, fragment option or interval is ever sent. The firewall
        has no ping count: the job runs for up to a day, so it is always removed here, success or not."""
        settings = {
            "hostname": str(ip), "fam": "ip" if ip.version == 4 else "ip6", "source_address": "",
            "packetsize": "", "disable_frag": "0", "interval": "", "description": PING_DESCRIPTION,
        }
        self._sweep_stale_pings()
        created = self._probe_call("ping_set", json={"ping": {"settings": settings}})
        job = created.get("uuid") if isinstance(created, dict) else None
        if not isinstance(created, dict) or created.get("result") != "ok" or not isinstance(job, str):
            raise ApiError("the firewall did not create a ping job")
        if not _JOB_ID_RE.fullmatch(job):
            raise ApiError("the firewall returned an odd ping job id")
        row: dict[str, Any] = {}
        try:
            started = self._probe_call("ping_start", job)
            if not isinstance(started, dict) or started.get("status") != "ok":
                raise ApiError("the ping job did not start")
            time.sleep(seconds + 1.0)
            for attempt in range(PING_POLLS):
                jobs = self._probe_call("ping_jobs", json={"current": 1, "rowCount": 100})
                rows = jobs.get("rows") if isinstance(jobs, dict) else None
                row = next((r for r in rows or [] if isinstance(r, dict) and r.get("id") == job), {})
                if row.get("send") is not None:
                    break
                if attempt < PING_POLLS - 1:
                    time.sleep(0.5)
        finally:
            leftover = self._ping_remove(job)
        if leftover:
            raise ApiError(f"ping job {job} could not be removed ({leftover}); remove it in the GUI "
                           "(Interfaces: Diagnostics: Ping)")
        return {"job": row}

    def _traceroute(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> dict[str, Any]:
        settings = {
            "hostname": str(ip), "ipproto": "inet" if ip.version == 4 else "inet6", "protocol": "icmp",
            "source_address": "",
        }
        body = {"traceroute": {"settings": settings}}
        res = self._probe_call("traceroute_run", json=body, timeout=TRACEROUTE_TIMEOUT)
        if not isinstance(res, dict) or res.get("result") != "ok":
            raise ApiError("the firewall refused the traceroute request")
        return {"response": res.get("response")}

    def call_raw(self, name: str, suffix: str) -> RawBody:
        """Fetch a registered raw endpoint (GET only). Same registry, suffix and blocklist checks as call();
        the body is read in a stream and refused past the endpoint's size cap."""
        ep = ENDPOINTS.get(name)
        if ep is None:
            raise BlockedEndpoint(f"unknown endpoint name: {name}")
        if ep.probe:
            raise BlockedEndpoint(f"endpoint {name} is a probe endpoint: it runs only through probe_slot")
        if not ep.raw:
            raise BlockedEndpoint(f"endpoint {name} is not a raw endpoint: use call")
        if ep.write and not self._allow_writes:  # cannot happen for a raw endpoint; kept so every path has the gate
            raise WritesDisabled("writes are disabled (OPNSENSE_ALLOW_WRITES is not true)")
        if suffix not in ep.suffixes or not _SUFFIX_RE.fullmatch(suffix):
            raise BlockedEndpoint("invalid path suffix")
        path = check_path(f"{ep.path}/{suffix}")
        try:
            with self._client.stream("GET", path) as resp:
                if resp.status_code in (401, 403):
                    raise ApiError(f"HTTP {resp.status_code}: check API user, privileges and Source Networks")
                if resp.status_code != 200:
                    raise ApiError(f"HTTP {resp.status_code} from {path}")
                content_type = resp.headers.get("content-type", "").split(";")[0].strip().lower()
                if content_type not in _RAW_CONTENT_TYPES:
                    raise ApiError("unexpected content type")
                declared = resp.headers.get("content-length", "")
                if declared.isdigit() and int(declared) > ep.max_bytes:
                    raise ApiError("response too large")
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    total += len(chunk)
                    if total > ep.max_bytes:
                        raise ApiError("response too large")
                    chunks.append(chunk)
                filename = _header_filename(resp.headers.get("content-disposition", ""))
        except httpx.HTTPError as exc:
            raise ApiError(transport_error_message(exc)) from None
        try:
            text = b"".join(chunks).decode("utf-8")
        except UnicodeDecodeError:
            raise ApiError("response was not valid text") from None
        if not text.lstrip("\ufeff \t\r\n").startswith(("<?xml", "<opnsense")):
            raise ApiError("response was not an XML document")
        return RawBody(text, content_type, filename)
