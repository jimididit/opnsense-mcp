"""Offline config review: run the findings logic on a config.xml file that is already on this machine.

Usage: uv run python scripts/review_config_file.py PATH_TO_CONFIG_XML [--max-findings 200]
       uv run python scripts/review_config_file.py PATH_TO_CONFIG_XML --shape
       uv run python scripts/review_config_file.py PATH_TO_CONFIG_XML --access [--privilege ID] [--name NAME]

--access prints the groups, users and privileges (the opn_access_review output, no passwords, keys or seeds);
--privilege keeps only the groups and users that hold that privilege.

--shape prints only the NAMES of elements (a tree with repeat counts), never any text, attribute or value. It is
used to see which settings exist in a config before a check is written.

No network access and no firewall connection. The file is read here, parsed in memory, and only the findings
(the same output as the opn_config_review tool, without the live-download part) are printed. The file itself is
never printed. Keep backups that hold keys and hashes outside the repository.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from opnsense_mcp import access, configscan

MAX_BYTES = 5_000_000
# Top-level elements shown by --shape, with how many levels of element names to show below them.
_SHAPE_DEPTH = {
    "system": 2, "syslog": 2, "unbound": 2, "dnsmasq": 2, "ntpd": 2, "dhcpd": 2, "dhcpdv6": 2, "sysctl": 1,
    "OPNsense": 3, "filter": 1, "nat": 1, "interfaces": 1,
}


def _tree(element: Any, depth: int) -> dict[str, Any]:
    """Element names below element, to the given depth, with how many times each name repeats."""
    out: dict[str, Any] = {}
    for child in element:
        entry = out.setdefault(child.tag, {"count": 0, "children": {}})
        entry["count"] += 1
        if depth > 1:
            for name, sub in _tree(child, depth - 1).items():
                merged = entry["children"].setdefault(name, {"count": 0, "children": {}})
                merged["count"] += sub["count"]
                merged["children"].update(sub["children"])
    return out


def _shape(text: str) -> dict[str, Any]:
    root = configscan.parse_config(text)
    shape: dict[str, Any] = {"root": [child.tag for child in root]}
    for name, depth in _SHAPE_DEPTH.items():
        found = root.find(name)
        if found is not None:
            shape[name] = _tree(found, depth)
    return shape


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("path", type=Path)
    parser.add_argument("--max-findings", type=int, default=200)
    parser.add_argument("--shape", action="store_true", help="print element names only, no values")
    parser.add_argument("--access", action="store_true", help="print groups, users and privileges")
    parser.add_argument("--privilege", default="", help="with --access: only holders of this privilege")
    parser.add_argument("--name", default="", help="with --access: only this user or group, plus related ones")
    ns = parser.parse_args()
    if not ns.path.is_file() or ns.path.stat().st_size > MAX_BYTES:
        print("ERROR: not a file, or larger than 5 MB", file=sys.stderr)
        return 2
    text = ns.path.read_text(encoding="utf-8", errors="strict")
    try:
        if ns.shape:
            result = _shape(text)
        elif ns.access:
            result = access.access_review(text, ns.privilege, name=ns.name)
        else:
            result = configscan.review(text, max_findings=ns.max_findings)
    except (configscan.ConfigScanError, ValueError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
