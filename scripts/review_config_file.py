"""Offline config review: run the findings logic on a config.xml file that is already on this machine.

Usage: uv run python scripts/review_config_file.py PATH_TO_CONFIG_XML [--max-findings 200]

No network access and no firewall connection. The file is read here, parsed in memory, and only the findings
(the same output as the opn_config_review tool, without the live-download part) are printed. The file itself is
never printed. Keep backups that hold keys and hashes outside the repository.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from opnsense_mcp import configscan

MAX_BYTES = 5_000_000


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("path", type=Path)
    parser.add_argument("--max-findings", type=int, default=200)
    ns = parser.parse_args()
    if not ns.path.is_file() or ns.path.stat().st_size > MAX_BYTES:
        print("ERROR: not a file, or larger than 5 MB", file=sys.stderr)
        return 2
    text = ns.path.read_text(encoding="utf-8", errors="strict")
    try:
        result = configscan.review(text, max_findings=ns.max_findings)
    except configscan.ConfigScanError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
