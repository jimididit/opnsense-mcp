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

Target release: OPNsense 26.7.x (snake_case endpoints, no savepoint API).
"""

from __future__ import annotations

import ipaddress
import logging
import posixpath
import re
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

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

    def __post_init__(self) -> None:
        if self.probe and (self.write or self.raw):
            raise ValueError("a probe endpoint is neither a write endpoint nor a raw endpoint")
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
        if ep.write and not self._allow_writes:
            raise WritesDisabled("writes are disabled (OPNSENSE_ALLOW_WRITES is not true)")
        path = ep.path
        if suffix is not None:
            if not _SUFFIX_RE.fullmatch(suffix) or suffix in {".", ".."}:
                raise BlockedEndpoint("invalid path suffix")
            path = f"{path}/{suffix}"
        return self._send(ep.method, check_path(path), json)

    def _send(self, method: str, path: str, json: dict[str, Any] | None, timeout: float | None = None) -> Any:
        """One JSON request. `path` has already passed check_path. `timeout` overrides the default (probes only)."""
        try:
            if timeout is None:
                resp = self._client.request(method, path, json=json)
            else:
                resp = self._client.request(method, path, json=json, timeout=timeout)
        except httpx.HTTPError as exc:
            raise ApiError(f"request failed: {type(exc).__name__}") from None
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
            raise ApiError(f"request failed: {type(exc).__name__}") from None
        try:
            text = b"".join(chunks).decode("utf-8")
        except UnicodeDecodeError:
            raise ApiError("response was not valid text") from None
        if not text.lstrip("\ufeff \t\r\n").startswith(("<?xml", "<opnsense")):
            raise ApiError("response was not an XML document")
        return RawBody(text, content_type, filename)
