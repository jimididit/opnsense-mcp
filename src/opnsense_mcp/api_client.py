"""OPNsense API client. ALL safety checks live here, not in individual tools.

Rules enforced on every request:
  1. Only endpoints in ENDPOINTS can be called (no free-form paths from tools).
  2. Endpoints flagged write=True are refused unless OPNSENSE_ALLOW_WRITES is on.
  3. A blocklist (halt, reboot, firmware update, config restore, ...) is always refused,
     checked after path normalization.
  4. Path suffixes (UUIDs etc.) must match a single-segment allowlist regex.

Target release: OPNsense 26.7.x (snake_case endpoints, no savepoint API).
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from typing import Any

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
    "backup_providers": Endpoint("core/backup/providers"),  # probe only: no tool uses it
    "backup_list": Endpoint("core/backup/backups"),  # config revisions; suffix is the host id, "this"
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
