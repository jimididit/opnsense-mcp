"""The config-write gate (Phase 5): every gate closed by default, one typed entry point, fixed body, one in flight."""

import threading

import httpx
import pytest

from opnsense_mcp import api_client as ac
from opnsense_mcp.config import Config, ConfigError, load_config, parse_write_hosts, parse_write_scopes

LAB = "192.168.71.2"


def cfg(**kw):
    base = {"url": f"https://{LAB}/api", "api_key": "READKEY", "api_secret": "READSECRET", "allow_writes": True,
            "write_api_key": "WRITEKEY", "write_api_secret": "WRITESECRET", "write_scopes": ("alias_entries",),
            "write_hosts": (LAB,)}
    base.update(kw)
    return Config(**base)


class Spy:
    def __init__(self, reply=None):
        self.requests = []
        self.reply = {"status": "done"} if reply is None else reply

    def __call__(self, request):
        self.requests.append(request)
        return httpx.Response(200, json=self.reply)


def api(spy=None, **kw):
    spy = spy or Spy()
    return ac.OPNsenseAPI(cfg(**kw), transport=httpx.MockTransport(spy)), spy


def test_a_write_goes_to_the_endpoint_with_the_write_key_and_a_fixed_body():
    a, spy = api()
    assert a.write("alias_entry_add", "MCP_TEST_HOSTS", "192.0.2.20") == {"status": "done"}
    (req,) = spy.requests
    assert req.method == "POST" and req.url.path == "/api/firewall/alias_util/add/MCP_TEST_HOSTS"
    assert req.content == b'{"address":"192.0.2.20"}'
    import base64
    assert base64.b64decode(req.headers["authorization"].split()[1]) == b"WRITEKEY:WRITESECRET"
    a.write("alias_entry_delete", "MCP_TEST_HOSTS", "192.0.2.0/24")
    assert spy.requests[1].url.path == "/api/firewall/alias_util/delete/MCP_TEST_HOSTS"
    assert spy.requests[1].content == b'{"address":"192.0.2.0/24"}'


def test_the_read_client_never_carries_the_write_key():
    a, spy = api()
    a.call("firmware_status")
    import base64
    assert base64.b64decode(spy.requests[0].headers["authorization"].split()[1]) == b"READKEY:READSECRET"
    assert a._write_client is None  # not even built until a write happens


def test_writes_are_off_by_default():
    a, spy = api(allow_writes=False)
    with pytest.raises(ac.WritesDisabled):
        a.write("alias_entry_add", "MCP_TEST_HOSTS", "192.0.2.20")
    assert spy.requests == []


@pytest.mark.parametrize("kw, message", [
    ({"write_scopes": ()}, "OPNSENSE_WRITE_SCOPES"),
    ({"write_hosts": ()}, "OPNSENSE_WRITE_HOSTS"),
    ({"write_hosts": ("192.168.71.99",)}, "OPNSENSE_WRITE_HOSTS"),
    ({"write_api_key": ""}, "write API key"),
    ({"write_api_secret": ""}, "write API key"),
])
def test_each_gate_refuses_on_its_own(kw, message):
    a, spy = api(**kw)
    with pytest.raises(ac.WriteRefused, match=message):
        a.write("alias_entry_add", "MCP_TEST_HOSTS", "192.0.2.20")
    assert spy.requests == []


def test_call_and_call_raw_refuse_write_endpoints_even_when_everything_is_open():
    a, spy = api()
    with pytest.raises(ac.BlockedEndpoint, match="write"):
        a.call("alias_entry_add", suffix="MCP_TEST_HOSTS", json={"address": "192.0.2.20"})
    with pytest.raises(ac.BlockedEndpoint):
        a.call_raw("alias_entry_add", "this")
    off, _ = api(allow_writes=False)
    with pytest.raises(ac.WritesDisabled):
        off.call("alias_entry_add", suffix="X")
    assert spy.requests == []


def test_write_refuses_names_that_are_not_write_endpoints():
    a, _ = api()
    for name in ("firmware_status", "config_download", "ping_start", "nope"):
        with pytest.raises(ac.BlockedEndpoint):
            a.write(name, "MCP_TEST_HOSTS", "192.0.2.20")


@pytest.mark.parametrize("alias", ["", "1ALIAS", "a b", "a/b", "a..b", "../x", "A" * 33, "alias;x", "ali-as"])
def test_bad_alias_names_are_refused(alias):
    a, spy = api()
    with pytest.raises(ac.WriteRefused, match="alias name"):
        a.write("alias_entry_add", alias, "192.0.2.20")
    assert spy.requests == []


@pytest.mark.parametrize("address", [
    "", "example.com", "192.0.2.20; rm", "0.0.0.0/0", "10.0.0.0/8", "192.168.0.0/15", "::/0", "fd00::/47",
    "127.0.0.1", "224.0.0.1", "0.0.0.0", "169.254.1.1", "169.254.169.254", "fe80::1", "::ffff:192.0.2.1",  # noqa: S104
    "192.0.2.5/24", "192.0.2.300", "192.0.2.1/33", "-1", " 192.0.2.1", "192.0.2.1\n", "1" * 60,
])
def test_bad_addresses_are_refused_before_anything_is_sent(address):
    a, spy = api()
    with pytest.raises(ac.WriteRefused):
        a.write("alias_entry_add", "MCP_TEST_HOSTS", address)
    assert spy.requests == []


@pytest.mark.parametrize("address, sent", [
    ("192.0.2.20", "192.0.2.20"), ("192.0.2.0/24", "192.0.2.0/24"), ("10.1.0.0/16", "10.1.0.0/16"),
    ("2001:db8::1", "2001:db8::1"), ("2001:db8:1::/48", "2001:db8:1::/48"), ("192.0.2.20/32", "192.0.2.20/32"),
])
def test_good_addresses_are_sent_in_canonical_form(address, sent):
    a, spy = api()
    a.write("alias_entry_add", "MCP_TEST_HOSTS", address)
    assert spy.requests[0].content == b'{"address":"' + sent.encode() + b'"}'


def test_the_firewall_must_answer_done():
    for reply in ({"status": "failed", "status_msg": "nonexistent alias X"}, {"status": "not_an_address"}, {}, []):
        a, _ = api(Spy(reply))
        with pytest.raises(ac.ApiError, match="did not apply"):
            a.write("alias_entry_add", "MCP_TEST_HOSTS", "192.0.2.20")


def test_http_errors_are_clean_and_hide_every_key():
    for code in (401, 403, 500):
        a = ac.OPNsenseAPI(cfg(), transport=httpx.MockTransport(lambda r, c=code: httpx.Response(c, text="WRITESECRET")))
        with pytest.raises(ac.ApiError) as exc:
            a.write("alias_entry_add", "MCP_TEST_HOSTS", "192.0.2.20")
        assert "WRITE" not in str(exc.value) and "READ" not in str(exc.value)


def test_budget_counts_applied_attempts_and_stops_at_five():
    a, spy = api()
    for n in range(ac.WRITE_BUDGET):
        a.write("alias_entry_add", "MCP_TEST_HOSTS", f"192.0.2.{n + 10}")
    with pytest.raises(ac.WriteRefused, match="budget"):
        a.write("alias_entry_add", "MCP_TEST_HOSTS", "192.0.2.99")
    assert len(spy.requests) == ac.WRITE_BUDGET


def test_refused_writes_do_not_use_the_budget():
    a, _ = api()
    for _ in range(ac.WRITE_BUDGET + 2):
        with pytest.raises(ac.WriteRefused):
            a.write("alias_entry_add", "MCP_TEST_HOSTS", "0.0.0.0/0")
    a.write("alias_entry_add", "MCP_TEST_HOSTS", "192.0.2.20")


def test_only_one_write_in_flight():
    entered, release = threading.Event(), threading.Event()
    outcome = {}

    def slow(request):
        entered.set()
        release.wait(5)
        return httpx.Response(200, json={"status": "done"})

    a = ac.OPNsenseAPI(cfg(), transport=httpx.MockTransport(slow))
    worker = threading.Thread(target=lambda: outcome.update(first=a.write("alias_entry_add", "MCP_TEST_HOSTS", "192.0.2.20")))
    worker.start()
    assert entered.wait(5)
    with pytest.raises(ac.WriteRefused, match="another write"):
        a.write("alias_entry_add", "MCP_TEST_HOSTS", "192.0.2.21")
    release.set()
    worker.join(5)
    assert outcome["first"] == {"status": "done"}


def test_alias_flush_is_blocked_and_not_registered():
    with pytest.raises(ac.BlockedEndpoint):
        ac.check_path("firewall/alias_util/flush/MCP_TEST_HOSTS")
    with pytest.raises(ac.BlockedEndpoint):
        ac.check_path("firewall/alias_util/FLUSH/x")
    assert not any("flush" in ep.path for ep in ac.ENDPOINTS.values())


def test_every_write_endpoint_is_scoped_and_only_write_endpoints_have_a_scope():
    writes = {n: ep for n, ep in ac.ENDPOINTS.items() if ep.write}
    assert set(writes) == {"alias_entry_add", "alias_entry_delete", "rule_toggle", "rule_apply"}
    assert all(ep.method == "POST" for ep in writes.values())
    assert {n for n, ep in writes.items() if ep.scope == "alias_entries"} == {"alias_entry_add", "alias_entry_delete"}
    assert {n for n, ep in writes.items() if ep.scope == "rule_toggle"} == {"rule_toggle", "rule_apply"}
    assert all(not ep.scope for ep in ac.ENDPOINTS.values() if not ep.write)


def test_endpoint_rules():
    with pytest.raises(ValueError):
        ac.Endpoint("x/y", "POST", write=True)  # no scope
    with pytest.raises(ValueError):
        ac.Endpoint("x/y", "GET", scope="alias_entries")  # scope without write
    with pytest.raises(ValueError):
        ac.Endpoint("x/y", "POST", write=True, probe=True, scope="alias_entries")


def test_the_old_blocklist_still_holds_with_writes_fully_open():
    a, spy = api()
    for path in ("core/backup/revert_backup/x", "core/system/reboot", "core/firmware/update", "ids/settings/setRule"):
        with pytest.raises(ac.BlockedEndpoint):
            ac.check_path(path)
    assert spy.requests == []


def test_audit_line_has_no_credentials(caplog):
    a, _ = api()
    with caplog.at_level("WARNING", logger="opnsense_mcp.write"):
        a.write("alias_entry_add", "MCP_TEST_HOSTS", "192.0.2.20")
        with pytest.raises(ac.WriteRefused):
            a.write("alias_entry_add", "MCP_TEST_HOSTS", "0.0.0.0/0")
    text = " ".join(r.getMessage() for r in caplog.records)
    assert "outcome=ok" in text and "outcome=refused" in text and "192.0.2.20" in text
    assert "KEY" not in text and "SECRET" not in text


def test_config_defaults_and_repr_hide_the_write_key():
    c = Config(url="https://x/api", api_key="K", api_secret="S")
    assert c.write_scopes == () and c.write_hosts == () and c.write_api_key == ""
    shown = repr(cfg())
    assert "WRITEKEY" not in shown and "WRITESECRET" not in shown


def test_env_parsing():
    base = {"OPNSENSE_URL": "https://x/api", "OPNSENSE_API_KEY": "K", "OPNSENSE_API_SECRET": "S"}
    c = load_config({**base, "OPNSENSE_WRITE_SCOPES": " alias_entries ,alias_entries",
                     "OPNSENSE_WRITE_HOSTS": "192.168.71.2, FW.example", "OPNSENSE_WRITE_API_KEY": "a",
                     "OPNSENSE_WRITE_API_SECRET": "b"})
    assert c.write_scopes == ("alias_entries",) and c.write_hosts == ("192.168.71.2", "fw.example")
    assert (c.write_api_key, c.write_api_secret) == ("a", "b")
    with pytest.raises(ConfigError, match="together"):
        load_config({**base, "OPNSENSE_WRITE_API_KEY": "a"})
    with pytest.raises(ConfigError, match="unknown scope"):
        parse_write_scopes("alias_entries,firewall_rules")
    with pytest.raises(ConfigError, match="host name"):
        parse_write_hosts("192.168.71.2/24")
    assert load_config(base).write_scopes == ()
