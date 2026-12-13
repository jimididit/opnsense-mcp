# opnsense-mcp

API-only, stdio, read-only-by-default MCP server for OPNsense 26.7.x.
Full context and handoff: the "OPNsense MCP Server: Project Handoff" doc.

## Setup
    uv venv --python 3.12 && uv pip install -e ".[dev]"
    cp .env.example .env   # then fill in key/secret locally; .env is gitignored
    uv run pytest

Safety rules live in `api_client.py`: endpoint registry, write gate, blocklist,
suffix allowlist. Never commit credentials. Lab only: OPNSENSE_VERIFY_SSL=false.
