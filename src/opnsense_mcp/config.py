"""Configuration from environment variables, with an optional settings file.

The MCP client sets the variables (its `env` block). A settings file in .env format is read only when
OPNSENSE_ENV_FILE names it (an absolute path); the server never looks for one on its own, so a client entry
without settings fails on every tool call instead of picking up another firewall's keys. Real environment variables win
over the file. Credentials never appear in repr() or in error messages.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path


class ConfigError(ValueError):
    """Raised for missing or invalid configuration (never includes secret values)."""


def _truthy(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def parse_dotenv(path: Path) -> dict[str, str]:
    """Minimal .env parser: KEY=VALUE lines, # comments, optional surrounding quotes."""
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        out[key.strip()] = value
    return out


@dataclass(frozen=True)
class Config:
    url: str
    api_key: str = field(repr=False)
    api_secret: str = field(repr=False)
    verify: bool | str = True  # True, False, or path to a CA bundle
    allow_writes: bool = False
    allow_sensitive: bool = False
    # Active probes (ping, traceroute). Off by default; a separate gate from allow_writes.
    allow_probes: bool = False
    # CIDRs a probe may target. Empty means nothing may be probed.
    probe_allow: tuple[str, ...] = ()
    # Config writes (docs/HANDOFF.md, Phase 5), all closed by default: writes need OPNSENSE_ALLOW_WRITES, a listed
    # scope, a listed API host and their own API key (the read key never carries write rights).
    write_api_key: str = field(default="", repr=False)
    write_api_secret: str = field(default="", repr=False)
    write_scopes: tuple[str, ...] = ()
    write_hosts: tuple[str, ...] = ()


WRITE_SCOPES = frozenset({"alias_entries", "rule_toggle"})
_HOST_RE = re.compile(r"[A-Za-z0-9.-]{1,253}")


def parse_write_scopes(raw: str) -> tuple[str, ...]:
    out: list[str] = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        if item not in WRITE_SCOPES:
            raise ConfigError("OPNSENSE_WRITE_SCOPES holds an unknown scope")
        if item not in out:
            out.append(item)
    return tuple(out)


def parse_write_hosts(raw: str) -> tuple[str, ...]:
    out: list[str] = []
    for item in raw.split(","):
        item = item.strip().lower()
        if not item:
            continue
        if not _HOST_RE.fullmatch(item):
            raise ConfigError("OPNSENSE_WRITE_HOSTS holds an entry that is not a host name or address")
        if item not in out:
            out.append(item)
    return tuple(out)


# Widest network a probe allowlist may contain: a typo such as 0.0.0.0/0 must not open every target.
_PROBE_MIN_PREFIX = {4: 16, 6: 48}


def parse_probe_allow(raw: str) -> tuple[str, ...]:
    out: list[str] = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=True)
        except ValueError:
            raise ConfigError("OPNSENSE_PROBE_ALLOW holds an entry that is not a valid CIDR network") from None
        if net.prefixlen < _PROBE_MIN_PREFIX[net.version]:
            raise ConfigError(
                f"OPNSENSE_PROBE_ALLOW entries must be /{_PROBE_MIN_PREFIX[4]} or narrower (IPv4) "
                f"and /{_PROBE_MIN_PREFIX[6]} or narrower (IPv6)"
            )
        out.append(str(net))
    return tuple(out)


def load_config(
    environ: Mapping[str, str] | None = None, dotenv_path: Path | None = None
) -> Config:
    env: dict[str, str] = {}
    if dotenv_path is not None:
        env.update(parse_dotenv(dotenv_path))
    env.update(os.environ if environ is None else environ)

    url = env.get("OPNSENSE_URL", "").strip().rstrip("/")
    key = env.get("OPNSENSE_API_KEY", "").strip()
    secret = env.get("OPNSENSE_API_SECRET", "").strip()
    if not url or not key or not secret:
        raise ConfigError("OPNSENSE_URL, OPNSENSE_API_KEY and OPNSENSE_API_SECRET are required (set them in the"
                          " client's env, or name a settings file with OPNSENSE_ENV_FILE)")
    if not url.startswith("https://"):
        raise ConfigError("OPNSENSE_URL must start with https://")
    if not url.endswith("/api"):
        raise ConfigError("OPNSENSE_URL must end with /api")

    ca_bundle = env.get("OPNSENSE_CA_BUNDLE", "").strip()
    verify: bool | str
    if ca_bundle:
        if not Path(ca_bundle).is_file():
            raise ConfigError("OPNSENSE_CA_BUNDLE does not point to a file")
        verify = ca_bundle
    else:
        verify = _truthy(env.get("OPNSENSE_VERIFY_SSL"), True)

    write_key = env.get("OPNSENSE_WRITE_API_KEY", "").strip()
    write_secret = env.get("OPNSENSE_WRITE_API_SECRET", "").strip()
    if bool(write_key) != bool(write_secret):
        raise ConfigError("OPNSENSE_WRITE_API_KEY and OPNSENSE_WRITE_API_SECRET must be set together")

    return Config(
        url=url,
        api_key=key,
        api_secret=secret,
        verify=verify,
        allow_writes=_truthy(env.get("OPNSENSE_ALLOW_WRITES"), False),
        allow_sensitive=_truthy(env.get("OPNSENSE_ALLOW_SENSITIVE"), False),
        allow_probes=_truthy(env.get("OPNSENSE_ALLOW_PROBES"), False),
        probe_allow=parse_probe_allow(env.get("OPNSENSE_PROBE_ALLOW", "")),
        write_api_key=write_key,
        write_api_secret=write_secret,
        write_scopes=parse_write_scopes(env.get("OPNSENSE_WRITE_SCOPES", "")),
        write_hosts=parse_write_hosts(env.get("OPNSENSE_WRITE_HOSTS", "")),
    )


ENV_FILE_VAR = "OPNSENSE_ENV_FILE"


def load_server_config(environ: Mapping[str, str] | None = None) -> Config:
    """The running server's settings: the environment, plus the file OPNSENSE_ENV_FILE names, if any."""
    env = os.environ if environ is None else environ
    name = env.get(ENV_FILE_VAR, "").strip()
    if not name:
        return load_config(env)
    path = Path(name)
    if not path.is_absolute():
        raise ConfigError("OPNSENSE_ENV_FILE must be an absolute path")
    if not path.is_file():
        raise ConfigError("OPNSENSE_ENV_FILE does not point to a file")
    return load_config(env, dotenv_path=path)
