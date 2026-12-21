"""Gated tools (writes, probes) are listed only when their gate is open in the settings."""

import asyncio

import pytest
from fastmcp import Client

from opnsense_mcp import server
from opnsense_mcp.config import Config, ConfigError

GATED = {"opn_plan_alias_entry", "opn_plan_rule_toggle", "opn_apply_plan", "opn_ping", "opn_traceroute"}


def cfg(**kw):
    return Config(url="https://x/api", api_key="K", api_secret="S", **kw)


def test_gated_tool_names_exist():
    async def names():
        async with Client(server.mcp) as client:
            return {t.name for t in await client.list_tools()}

    listed = asyncio.run(names())
    assert GATED <= listed and len(listed) == 28


@pytest.mark.parametrize(
    ("config", "hidden"),
    [
        (None, GATED),
        (cfg(), GATED),
        (cfg(allow_writes=True), GATED),  # no scope: nothing can be written
        (cfg(write_scopes=frozenset({"alias_entries"})), GATED),  # scope without the master switch
        (cfg(allow_writes=True, write_scopes=frozenset({"alias_entries"})),
         {"opn_plan_rule_toggle", "opn_ping", "opn_traceroute"}),
        (cfg(allow_writes=True, write_scopes=frozenset({"rule_toggle"}), allow_probes=True),
         {"opn_plan_alias_entry"}),
        (cfg(allow_writes=True, write_scopes=frozenset({"alias_entries", "rule_toggle"}), allow_probes=True), set()),
        (cfg(allow_probes=True), GATED - {"opn_ping", "opn_traceroute"}),
    ],
)
def test_closed_gate_tools(config, hidden):
    assert set(server._closed_gate_tools(config)) == hidden


@pytest.mark.parametrize("broken", [True, False])
def test_main_removes_closed_gate_tools(monkeypatch, broken):
    removed: list[str] = []

    def load():
        if broken:
            raise ConfigError("missing")
        return cfg(allow_probes=True)

    monkeypatch.setattr(server, "load_server_config", load)
    monkeypatch.setattr(server.mcp.local_provider, "remove_tool", lambda name, *a, **k: removed.append(name))
    monkeypatch.setattr(server.mcp, "run", lambda **kw: None)
    server.main()
    assert set(removed) == (GATED if broken else GATED - {"opn_ping", "opn_traceroute"})
