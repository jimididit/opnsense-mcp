"""Stage the read-only Claude Desktop bundle (.mcpb) for packing.

    uv run python packaging/build_mcpb.py            # writes build/mcpb/ (staging folder)
    npx @anthropic-ai/mcpb validate build/mcpb/manifest.json
    npx @anthropic-ai/mcpb pack build/mcpb dist/opnsense-mcp-readonly-<version>.mcpb

The bundle is the `uv` server type: it ships the source, pyproject.toml and uv.lock, and Claude Desktop installs
Python and the locked dependencies itself. The manifest's version is taken from pyproject.toml. Only files listed
here are staged, so tests, docs, scripts, settings files and keys can never end up in the bundle.
"""

from __future__ import annotations

import json
import shutil
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
STAGE = REPO / "build" / "mcpb"
FILES = ("pyproject.toml", "uv.lock", "README.md", "LICENSE")
PACKAGE = Path("src") / "opnsense_mcp"


def main() -> None:
    version = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    if STAGE.exists():
        shutil.rmtree(STAGE)
    (STAGE / PACKAGE).mkdir(parents=True)
    for name in FILES:
        shutil.copy2(REPO / name, STAGE / name)
    for source in sorted((REPO / PACKAGE).glob("*.py")):
        shutil.copy2(source, STAGE / PACKAGE / source.name)
    manifest = json.loads((REPO / "packaging" / "mcpb" / "manifest.json").read_text(encoding="utf-8"))
    manifest["version"] = version
    (STAGE / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (STAGE / ".mcpbignore").write_text(".venv/\n__pycache__/\n*.pyc\n", encoding="utf-8")
    staged = sorted(str(p.relative_to(STAGE)) for p in STAGE.rglob("*") if p.is_file())
    print(f"staged {len(staged)} files for version {version} in {STAGE}")
    for name in staged:
        print("  " + name)


if __name__ == "__main__":
    main()
