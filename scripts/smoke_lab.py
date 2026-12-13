"""Lab smoke test: call one MCP tool through the real server, print only its result.

Usage (from the repo root, lab only):
    uv run python scripts/smoke_lab.py opn_system_status
    uv run python scripts/smoke_lab.py <tool_name> '{"arg": "value"}' --env E:/path/to/.env

Loads config through load_config (process env wins over the .env file). Prints the tool
result as JSON, or the error class and message. Never prints the API key or secret.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from fastmcp import Client

from opnsense_mcp import server
from opnsense_mcp.api_client import OPNsenseAPI
from opnsense_mcp.config import load_config

REPO_ROOT = Path(__file__).resolve().parents[1]


async def _run(tool: str, args: dict[str, Any]) -> Any:
    async with Client(server.mcp) as client:
        result = await client.call_tool(tool, args)
        return result.structured_content if result.structured_content is not None else result.data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("tool")
    parser.add_argument("args", nargs="?", default="{}", help="tool arguments as a JSON object")
    parser.add_argument("--env", type=Path, default=REPO_ROOT / ".env", help="path to the .env file")
    ns = parser.parse_args()

    config = load_config(dotenv_path=ns.env)
    if "192.168.71." not in config.url:
        print("refusing: OPNSENSE_URL is not the lab VM (192.168.71.x)", file=sys.stderr)
        return 2
    print(f"target: {config.url}  verify_tls: {config.verify is not False}  writes: {config.allow_writes}")

    server._api = OPNsenseAPI(config)
    try:
        out = asyncio.run(_run(ns.tool, json.loads(ns.args)))
    except Exception as exc:
        print(f"ERROR {type(exc).__name__}: {exc}")
        return 1
    finally:
        server._api.close()
    print(json.dumps(out, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
