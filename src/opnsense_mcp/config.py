"""Configuration from environment variables, with an optional project .env file.

Real environment variables win over .env. Credentials never appear in repr()
or in error messages.
"""

from __future__ import annotations

import os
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
        raise ConfigError("OPNSENSE_URL, OPNSENSE_API_KEY and OPNSENSE_API_SECRET are required")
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

    return Config(
        url=url,
        api_key=key,
        api_secret=secret,
        verify=verify,
        allow_writes=_truthy(env.get("OPNSENSE_ALLOW_WRITES"), False),
        allow_sensitive=_truthy(env.get("OPNSENSE_ALLOW_SENSITIVE"), False),
    )
