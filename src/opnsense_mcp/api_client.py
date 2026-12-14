"""OPNsense API client. ALL safety checks live here, not in individual tools.

Rules enforced on every request:
  1. Only endpoints in ENDPOINTS can be called (no free-form paths from tools).
  2. Endpoints flagged write=True are refused unless OPNSENSE_ALLOW_WRITES is on.
  3. A blocklist (halt, reboot, firmware update, config restore, ...) is always refused,
     checked after path normalization.
  4. Path suffixes (UUIDs etc.) must match a single-segment allowlist regex.
  5. Raw (non-JSON) responses exist only for endpoints registered raw=True, through call_raw(), with a
     size cap, a content-type check and a body that never appears in repr, str or error messages.

Target release: OPNsense 26.7.x (snake_case endpoints, no savepoint API).
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

import httpx

from .config import Config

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


@dataclass(frozen=True)
class Endpoint:
    path: str
    method: str = "GET"
    write: bool = False
    # Raw endpoints return a non-JSON body (the config download). They are read-only by construction.
    raw: bool = False
    max_bytes: int = 0
    suffixes: frozenset[str] = frozenset()  # the only suffixes a raw endpoint accepts

    def __post_init__(self) -> None:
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
    # Suricata reads, unverified until smoke-tested. query_alerts is a POST search, not a write.
    "ids_status": Endpoint("ids/service/status"),  # unverified
    "ids_settings": Endpoint("ids/settings/get"),  # unverified
    "ids_alerts": Endpoint("ids/service/query_alerts", method="POST"),  # unverified
    "ids_alert_info": Endpoint("ids/service/get_alert_info"),  # unverified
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


class OPNsenseAPI:
    def __init__(self, config: Config, transport: httpx.BaseTransport | None = None) -> None:
        self._allow_writes = config.allow_writes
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
        if ep.raw:
            raise BlockedEndpoint(f"endpoint {name} returns a raw body: use call_raw")
        if ep.write and not self._allow_writes:
            raise WritesDisabled("writes are disabled (OPNSENSE_ALLOW_WRITES is not true)")
        path = ep.path
        if suffix is not None:
            if not _SUFFIX_RE.fullmatch(suffix) or suffix in {".", ".."}:
                raise BlockedEndpoint("invalid path suffix")
            path = f"{path}/{suffix}"
        path = check_path(path)
        try:
            resp = self._client.request(ep.method, path, json=json)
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

    def call_raw(self, name: str, suffix: str) -> RawBody:
        """Fetch a registered raw endpoint (GET only). Same registry, suffix and blocklist checks as call();
        the body is read in a stream and refused past the endpoint's size cap."""
        ep = ENDPOINTS.get(name)
        if ep is None:
            raise BlockedEndpoint(f"unknown endpoint name: {name}")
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
