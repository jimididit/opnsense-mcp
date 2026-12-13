"""FastMCP server (stdio only). Tools are added one at a time with their privilege."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastmcp import FastMCP

from .api_client import OPNsenseAPI
from .config import load_config

mcp = FastMCP("opnsense")
_api: OPNsenseAPI | None = None


def _get_api() -> OPNsenseAPI:
    global _api
    if _api is None:
        root = Path(__file__).resolve().parents[2]
        _api = OPNsenseAPI(load_config(dotenv_path=root / ".env"))
    return _api


@mcp.tool()
def opn_system_status() -> dict[str, Any]:
    """Firmware/version info for the firewall (read-only). Needs 'System: Firmware'."""
    data = _get_api().call("firmware_status")
    product = data.get("product", {}) if isinstance(data, dict) else {}
    return {
        "version": product.get("product_version") or data.get("product_version"),
        "status": data.get("status"),
        "status_msg": data.get("status_msg"),
    }


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
