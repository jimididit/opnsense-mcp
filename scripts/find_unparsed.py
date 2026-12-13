"""Lab diagnostic: print the raw firewall log lines that logparse cannot parse. Lab VM only.

Usage: uv run python scripts/find_unparsed.py [--since-hours 24] [--env PATH]
Prints raw log text for developer inspection (not an MCP tool path). Never prints credentials.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from opnsense_mcp.api_client import OPNsenseAPI
from opnsense_mcp.config import ConfigError, load_config
from opnsense_mcp.logparse import parse_filterlog

REPO_ROOT = Path(__file__).resolve().parents[1]
LAB_HOST = "192.168.71.2"
PAGE = 5000


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--since-hours", type=int, default=24)
    parser.add_argument("--env", type=Path, default=REPO_ROOT / ".env")
    ns = parser.parse_args()
    try:
        config = load_config(dotenv_path=ns.env)
    except ConfigError as exc:
        print(f"ERROR ConfigError: {exc}", file=sys.stderr)
        return 2
    if urlsplit(config.url).hostname != LAB_HOST:
        print(f"refusing: OPNSENSE_URL host is not the lab VM ({LAB_HOST})", file=sys.stderr)
        return 2
    api = OPNsenseAPI(config)
    valid_from = int(time.time()) - ns.since_hours * 3600
    seen: set[tuple[str, str]] = set()
    total = bad = 0
    try:
        for page in range(1, 10):
            data = api.call("log_filter", json={"rowCount": PAGE, "current": page, "validFrom": valid_from})
            rows = data.get("rows", []) if isinstance(data, dict) else []
            for row in rows:
                key = (str(row.get("timestamp")), str(row.get("line")))
                if key in seen:
                    continue
                seen.add(key)
                total += 1
                if parse_filterlog(str(row.get("line"))) is None:
                    bad += 1
                    print(key[0], repr(key[1]))
            if len(rows) < PAGE:
                break
    finally:
        api.close()
    print(f"checked {total} unique lines, unparsed {bad}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
