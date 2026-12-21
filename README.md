# opnsense-mcp

API-only, stdio, read-only-by-default MCP server for OPNsense 26.7.x.
Full context and handoff: the "OPNsense MCP Server: Project Handoff" doc.

## Setup
    uv venv --python 3.12 && uv pip install -e ".[dev]"
    cp .env.example .env   # then fill in key/secret locally; .env is gitignored
    uv run pytest

## Using it from an MCP client
The server reads its settings from environment variables, or from the file that
`OPNSENSE_ENV_FILE` names (absolute path, `.env` format, see `.env.example`). It never
looks for a file on its own. One client entry per firewall, for example read-only:

    claude mcp add opnsense-<name> --scope user -e OPNSENSE_ENV_FILE=C:\path\to\<name>.env -- <repo>\.venv\Scripts\opnsense-mcp.exe

Safety rules live in `api_client.py`: endpoint registry, write gate, blocklist,
suffix allowlist. Never commit credentials. Lab only: OPNSENSE_VERIFY_SSL=false.
