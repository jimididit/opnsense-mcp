# opnsense-mcp

An MCP server that lets Claude (or any MCP client) read and analyse an OPNsense 26.7.x firewall through its
REST API: status, interfaces, logs, states, IDS alerts, configuration history, a configuration review and an
access review. It is **read-only by default**. Two narrow write actions exist behind several gates and a human
approval step. Two active probes (ping, traceroute) have their own gate.

- stdio transport only: no network listener.
- API only: no SSH, no shell, no file writes on the firewall.
- Every call goes through a fixed endpoint registry with an allowlist, a blocklist and a write gate
  (`src/opnsense_mcp/api_client.py`). There is no free-form API path.
- Tool output is treated as untrusted data (log lines, host names and rule descriptions can carry text aimed at
  the model). Configuration output never includes passwords, keys or other secrets.

## Requirements

- OPNsense 26.7.x with an API key for a dedicated user (see [Firewall user and privileges](#firewall-user-and-privileges)).
- [uv](https://docs.astral.sh/uv/). It installs Python 3.11 or newer itself if none is present.
- An MCP client that runs stdio servers (Claude Code, Claude Desktop, or another).
- For the write actions only: a client that supports MCP elicitation (the approval dialog). Claude Code does,
  in the CLI and in the desktop app.

## Install

Install the `opnsense-mcp` command from a release tag (replace `v0.1.2` with the release you want):

```
uv tool install git+https://github.com/jimididit/opnsense-mcp@v0.1.2
```

uv puts the command in its tool folder (`uv tool dir --bin` prints it; `uv tool update-shell` adds that folder to
`PATH`). Upgrade by installing a newer tag with `--force`; remove with `uv tool uninstall opnsense-mcp`.

From a local clone instead (for development):

```
git clone https://github.com/jimididit/opnsense-mcp
cd opnsense-mcp
uv venv --python 3.12
uv pip install -e .
```

The command is then `.venv/bin/opnsense-mcp` (Windows: `.venv\Scripts\opnsense-mcp.exe`).

### Claude Desktop bundle (read-only)

Each release can carry `opnsense-mcp-readonly-<version>.mcpb`, a Claude Desktop extension. Open it with Claude
Desktop to install; it asks for the firewall API URL, the API key and secret (stored in the system's credential
store) and the firewall's CA certificate file, which is required unless the firewall's certificate comes from a
public CA such as Let's Encrypt (a CA imported into the operating system is not used). Claude Desktop installs
Python and the dependencies itself. This bundle cannot change the firewall: writes and probes are switched off and it offers no setting to
switch them on, and it never turns certificate checks off (use the CA certificate for a self-signed firewall).

Build it from a clone (needs Node.js for `npx`):

```
uv run python packaging/build_mcpb.py
npx @anthropic-ai/mcpb validate build/mcpb/manifest.json
npx @anthropic-ai/mcpb pack build/mcpb dist/opnsense-mcp-readonly-<version>.mcpb
```

## Configuration

The server reads its settings from environment variables. The MCP client sets them, either directly (its `env`
block) or by naming a settings file with `OPNSENSE_ENV_FILE` (absolute path, `.env` format). The server never
looks for a settings file on its own: with no settings every tool call fails with a message saying so. Variables set in the environment win
over the file.

Use one settings file per firewall. Copy `.env.example`, fill it in, and keep it outside the repository and
readable only by you. Never commit a filled-in copy.

| Variable | Default | Meaning |
| --- | --- | --- |
| `OPNSENSE_URL` | (required) | API base URL, `https://<firewall>/api` |
| `OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET` | (required) | API key of the read user |
| `OPNSENSE_CA_BUNDLE` | (none) | Path to the firewall's CA certificate (PEM). Use this for a self-signed web GUI certificate |
| `OPNSENSE_VERIFY_SSL` | `true` | `false` turns certificate checks off. Test labs only |
| `OPNSENSE_ALLOW_PROBES` | `false` | Allows ping and traceroute |
| `OPNSENSE_PROBE_ALLOW` | (empty) | Comma-separated networks that probes may target (/16 or narrower) |
| `OPNSENSE_ALLOW_WRITES` | `false` | Master switch for the write actions |
| `OPNSENSE_WRITE_SCOPES` | (empty) | Write actions allowed: `alias_entries`, `rule_toggle` |
| `OPNSENSE_WRITE_HOSTS` | (empty) | Firewall host names or addresses that may be written to |
| `OPNSENSE_WRITE_API_KEY`, `OPNSENSE_WRITE_API_SECRET` | (none) | Separate API key for writes (both or neither) |
| `OPNSENSE_ALLOW_SENSITIVE` | `false` | Reserved; no tool uses it yet |

For a **read-only** firewall, leave every `OPNSENSE_WRITE_*` variable out and keep `OPNSENSE_ALLOW_WRITES=false`.
The write tools are then not listed at all.

## Using it from an MCP client

Add one client entry per firewall, each with its own settings file. To have writes only when you want them, use
two entries for the same firewall: a read-only one for daily use, and one with the write settings that you enable
only for maintenance. Claude Code, available in every folder:

```
claude mcp add opnsense-<name> --scope user -e OPNSENSE_ENV_FILE=/absolute/path/to/<name>.env -- opnsense-mcp
```

Claude Desktop or another client: add the command and `env` to its MCP configuration. Desktop apps may not see
your shell's `PATH`, so give the full path of the command (`uv tool dir --bin` shows the folder), for example:

```json
{
  "mcpServers": {
    "opnsense-<name>": {
      "command": "/full/path/to/opnsense-mcp",
      "env": { "OPNSENSE_ENV_FILE": "/absolute/path/to/<name>.env" }
    }
  }
}
```

A project-level `.mcp.json` in this repository is gitignored, so a local test entry stays local.

## Firewall user and privileges

Create a group and a user for the MCP in System > Access, give the group only the privileges below, set the
group's Source Networks to the address of the machine that runs the MCP client, and create an API key for the
user. Never give the group "All pages", or the Halt, Reboot, Factory defaults or Authentication privileges.

OPNsense privileges are per page, not read-only: most of them also allow changes on that page. The server's
registry and write gate are what keep it read-only.

| Privilege (name in the OPNsense GUI) | Tools |
| --- | --- |
| System: Firmware | `opn_system_status` |
| Status: Services | `opn_services` |
| System: Gateways | `opn_gateways` |
| Status: Interfaces | `opn_interfaces`, `opn_log_pass_review` |
| Diagnostics: ARP Table | `opn_arp` |
| Diagnostics: NDP Table | `opn_ndp` |
| Diagnostics: Netstat | `opn_interface_stats` |
| Diagnostics: Show States | `opn_pf_states` |
| Diagnostics: Logs: Firewall: Live View | `opn_firewall_log`, `opn_log_pass_review` |
| Diagnostics: Logs: Firewall: Plain View | `opn_firewall_log_search`, `opn_log_summary`, `opn_log_pass_review` |
| Diagnostics: Configuration History | `opn_config_history`, `opn_config_review`, `opn_access_review`, `opn_firewall_rules`, the two plan tools |
| Services: Intrusion Detection | `opn_ids_status`, `opn_ids_alerts`, `opn_ids_alert_summary`, `opn_ids_rulesets`, `opn_ids_policies`, `opn_ids_rules`, `opn_ids_rules_summary` |
| Diagnostics: Ping | `opn_ping` (only with probes enabled) |
| Diagnostics: Traceroute | `opn_traceroute` (only with probes enabled) |

"Diagnostics: Configuration History" lets the key download the full configuration, which holds secrets. The
server parses it in memory and returns findings only, never the XML. The same privilege can also restore a
configuration, which the server blocks. Leave out the privileges of the tools you do not need.

## Tools

28 tools. The write and probe tools are listed only when their gate is open in the settings (a write tool
only for its own scope), so a read-only setup shows 23.

- **Status and network:** `opn_system_status`, `opn_services`, `opn_gateways`, `opn_interfaces`,
  `opn_interface_stats`, `opn_arp`, `opn_ndp`, `opn_pf_states`.
- **Firewall logs:** `opn_firewall_log` (live view), `opn_firewall_log_search`, `opn_log_summary` (counts and
  top lists), `opn_log_pass_review` (allowed traffic worth a look).
- **Configuration:** `opn_config_history` (revisions, with time filters), `opn_config_review` (findings: rules,
  rule order and shadowing, NAT, WAN blocking, VLAN and IPv6 isolation, SSH, web GUI and accounts, logging;
  it lists what it does not analyse), `opn_access_review` (groups, users, privileges), `opn_firewall_rules`.
- **Intrusion detection (Suricata):** `opn_ids_status`, `opn_ids_alerts`, `opn_ids_alert_summary`,
  `opn_ids_rulesets`, `opn_ids_policies`, `opn_ids_rules`, `opn_ids_rules_summary`.
- **Active probes** (off by default): `opn_ping`, `opn_traceroute`.
- **Writes** (off by default): `opn_plan_alias_entry`, `opn_plan_rule_toggle`, `opn_apply_plan`.

## Write actions

Only two changes are possible: add or delete ONE address in an existing host or network alias
(`alias_entries`), and enable or disable ONE new-style firewall rule (`rule_toggle`). Each is a two-step flow:

1. A plan tool reads the saved configuration and makes no change. It refuses when a lockout guard finds that the
   change could touch the web GUI or SSH path (for example a rule on a management interface, or an alias used by
   one).
2. `opn_apply_plan(plan_id)` asks the person at the client to approve the exact change in an approval dialog.
   The model cannot answer that dialog. If the client cannot show it, or the person declines, nothing changes.
   The change is then made with the separate write key, the configuration is read again to verify it, and the
   result names the configuration revision to restore by hand.

All of these must be true for a write: `OPNSENSE_ALLOW_WRITES=true`, the scope in `OPNSENSE_WRITE_SCOPES`, the
firewall in `OPNSENSE_WRITE_HOSTS`, and the write key set. Give the write key its own user and group holding only
"Diagnostics: PF Table IP addresses" (`alias_entries`) and/or "Firewall: Rules" (`rule_toggle`). At most 5
applied writes per server process. OPNsense 26.7
has no automatic rollback: before writing, check that the firewall keeps enough configuration history (System >
Configuration > Backups).

## Development

```
uv pip install -e ".[dev]"
uv run pytest
uv run ruff check .
uv run mypy src
uv run pip-audit
```

Tests mock the HTTP layer and need no firewall.

`scripts/review_config_file.py <config.xml>` runs the configuration review on a downloaded configuration backup,
offline (`--access` for the access review, `--shape` for element names only). It needs no API key and prints
findings, never configuration values.

## Security

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Credits

The design is adapted from [lucamarien/opnsense-mcp-server](https://github.com/lucamarien/opnsense-mcp-server)
(MIT).

## License

MIT, see [LICENSE](LICENSE).
