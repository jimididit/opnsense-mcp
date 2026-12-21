import httpx
import pytest

from opnsense_mcp import api_client as ac
from opnsense_mcp.config import Config, ConfigError, load_config, load_server_config
from opnsense_mcp.redaction import RedactionError, redact_config_xml

CFG = Config(url="https://x/api", api_key="K", api_secret="S")


def api(handler, cfg=CFG):
    return ac.OPNsenseAPI(cfg, transport=httpx.MockTransport(handler))


def test_config_requires_https_and_api_suffix():
    base = {"OPNSENSE_API_KEY": "k", "OPNSENSE_API_SECRET": "s"}
    with pytest.raises(ConfigError):
        load_config({**base, "OPNSENSE_URL": "http://h/api"})
    with pytest.raises(ConfigError):
        load_config({**base, "OPNSENSE_URL": "https://h"})
    assert load_config({**base, "OPNSENSE_URL": "https://h/api/"}).verify is True


def test_server_config_reads_no_file_unless_named(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("OPNSENSE_URL=https://lab/api\nOPNSENSE_API_KEY=k\nOPNSENSE_API_SECRET=s\n")
    with pytest.raises(ConfigError, match="OPNSENSE_ENV_FILE"):
        load_server_config({})  # a .env in the working directory is not picked up
    env = {"OPNSENSE_URL": "https://fw/api", "OPNSENSE_API_KEY": "k", "OPNSENSE_API_SECRET": "s"}
    c = load_server_config(env)
    assert c.url == "https://fw/api" and c.allow_writes is False and c.write_api_key == ""


def test_server_config_named_file_and_env_wins(tmp_path):
    f = tmp_path / "fw.env"
    f.write_text("OPNSENSE_URL=https://fw/api\nOPNSENSE_API_KEY=k\nOPNSENSE_API_SECRET=s\n"
                 "OPNSENSE_ALLOW_WRITES=true\n")
    c = load_server_config({"OPNSENSE_ENV_FILE": str(f)})
    assert c.url == "https://fw/api" and c.allow_writes is True
    c = load_server_config({"OPNSENSE_ENV_FILE": str(f), "OPNSENSE_ALLOW_WRITES": "false"})
    assert c.allow_writes is False


def test_server_config_rejects_bad_file_names(tmp_path):
    with pytest.raises(ConfigError, match="absolute"):
        load_server_config({"OPNSENSE_ENV_FILE": "fw.env"})
    with pytest.raises(ConfigError, match="does not point to a file"):
        load_server_config({"OPNSENSE_ENV_FILE": str(tmp_path / "missing.env")})
    with pytest.raises(ConfigError, match="does not point to a file"):
        load_server_config({"OPNSENSE_ENV_FILE": str(tmp_path)})


def test_secrets_not_in_repr():
    c = Config(url="https://x/api", api_key="KEYVAL123", api_secret="SECRETVAL456")
    assert "KEYVAL123" not in repr(c) and "SECRETVAL456" not in repr(c)


def test_writes_off_by_default(monkeypatch):
    monkeypatch.setitem(ac.ENDPOINTS, "w", ac.Endpoint("firewall/filter/add_rule", "POST", True, scope="alias_entries"))
    a = api(lambda r: httpx.Response(200, json={}))
    with pytest.raises(ac.WritesDisabled):
        a.call("w")


def test_blocklist_always():
    for p in ["core/firmware/upgrade", "core/system/reboot", "core/backup/revert_backup/x",
              "core/firmware/../firmware/update"]:
        with pytest.raises(ac.BlockedEndpoint):
            ac.check_path(p)


@pytest.mark.parametrize("path", [
    "core/backup/revertBackup/config-1.xml", "core/backup/deleteBackup/config-1.xml",
    "core/backup/RevertBackup/x", "core/backup/delete_backup/x", "core/backup/restore/x",
])
def test_backup_revert_and_delete_blocked_in_both_spellings(path):
    with pytest.raises(ac.BlockedEndpoint):
        ac.check_path(path)


@pytest.mark.parametrize("path", [
    "firewall/migration/flush", "firewall/migration/flushOutbound", "firewall/migration/Flush", "firewall/migration/flush/x",
])
def test_migration_flush_is_blocked(path):
    with pytest.raises(ac.BlockedEndpoint):
        ac.check_path(path)


@pytest.mark.parametrize("path", [
    "ids/service/start", "ids/service/stop", "ids/service/restart", "ids/service/reconfigure",
    "ids/service/reload_rules", "ids/service/update_rules", "ids/service/dropAlertLog", "ids/service/drop_alert_log",
    "ids/service/Stop", "ids/settings/set", "ids/settings/setRule", "ids/settings/set_rule", "ids/settings/toggle_rule",
    "ids/settings/addUserRule", "ids/settings/delPolicy", "ids/settings/toggleRuleset", "ids/settings/set_ruleset",
])
def test_ids_write_actions_are_blocked(path):
    with pytest.raises(ac.BlockedEndpoint):
        ac.check_path(path)


@pytest.mark.parametrize("path", [
    "ids/service/status", "ids/service/query_alerts", "ids/service/get_alert_info", "ids/settings/get",
    "ids/settings/list_rulesets", "ids/settings/search_installed_rules", "ids/settings/get_rule_info",
    "ids/settings/search_policy",
])
def test_ids_read_actions_pass_the_blocklist(path):
    assert ac.check_path(path) == path


def test_ids_endpoints_are_registered_read_only():
    for name in ("ids_status", "ids_alerts", "ids_rulesets", "ids_policies", "ids_installed_rules"):
        ep = ac.ENDPOINTS[name]
        assert ep.write is False and not ep.probe and ep.path.startswith("ids/")
        assert ac.check_path(ep.path) == ep.path  # the blocklist lets every registered IDS read through


def test_backup_read_endpoints_pass_the_blocklist():
    assert ac.check_path("core/backup/backups/this") == "core/backup/backups/this"
    assert ac.check_path("core/backup/providers") == "core/backup/providers"


def test_unknown_name_and_bad_suffix():
    a = api(lambda r: httpx.Response(200, json={}))
    with pytest.raises(ac.BlockedEndpoint):
        a.call("nope")
    with pytest.raises(ac.BlockedEndpoint):
        a.call("firmware_status", suffix="../x")
    with pytest.raises(ac.BlockedEndpoint):
        a.call("firmware_status", suffix="a/b")


def test_call_ok_and_403_message_has_no_creds():
    ok = api(lambda r: httpx.Response(200, json={"status": "none"}))
    assert ok.call("firmware_status") == {"status": "none"}
    bad = api(lambda r: httpx.Response(403))
    with pytest.raises(ac.ApiError) as e:
        bad.call("firmware_status")
    assert "403" in str(e.value) and "Source Networks" in str(e.value)


def test_redaction():
    xml = "<opnsense><user><name>a</name><password>hunter2</password></user><x><my_secret_v>z</my_secret_v></x></opnsense>"
    out = redact_config_xml(xml)
    assert "hunter2" not in out and "z</" not in out and "<name>a</name>" in out
    with pytest.raises(RedactionError):
        redact_config_xml("<a><b></a>")
    with pytest.raises(RedactionError):
        redact_config_xml('<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><a>&e;</a>')


# ---- raw endpoints (config download) ----

XML = '<?xml version="1.0"?><opnsense><system><password>TOPSECRET</password></system></opnsense>'
HEADERS = {"content-type": "application/octet-stream",
           "content-disposition": "attachment; filename=config-fw.lan-config-1797144522.1697.xml"}


def raw_ok(request):
    return httpx.Response(200, content=XML.encode(), headers=HEADERS)


def test_call_raw_returns_a_body_that_hides_its_content():
    seen = []

    def handler(r):
        seen.append((r.method, r.url.path))
        return raw_ok(r)

    body = api(handler).call_raw("config_download", "this")
    assert seen == [("GET", "/api/core/backup/download/this")]
    assert body.text == XML and body.filename == "config-fw.lan-config-1797144522.1697.xml"
    assert "TOPSECRET" not in repr(body) and "TOPSECRET" not in str(body) and "TOPSECRET" not in f"{body}"
    assert str(len(XML)) in repr(body)
    import pickle

    with pytest.raises(TypeError):
        pickle.dumps(body)


def test_call_and_call_raw_refuse_each_others_endpoints():
    a = api(raw_ok)
    with pytest.raises(ac.BlockedEndpoint, match="call_raw"):
        a.call("config_download", suffix="this")
    with pytest.raises(ac.BlockedEndpoint, match="not a raw"):
        a.call_raw("firmware_status", "this")
    with pytest.raises(ac.BlockedEndpoint):
        a.call_raw("nope", "this")


@pytest.mark.parametrize("suffix", ["config-1797144522.1697.xml", "that", "..", "a/b", "", "THIS"])
def test_call_raw_only_accepts_the_registered_suffix(suffix):
    calls = []
    a = api(lambda r: calls.append(1) or raw_ok(r))
    with pytest.raises(ac.BlockedEndpoint):
        a.call_raw("config_download", suffix)
    assert calls == []


def test_call_raw_blocklist_still_applies(monkeypatch):
    monkeypatch.setitem(ac.ENDPOINTS, "bad", ac.Endpoint(
        "core/backup/restore", raw=True, max_bytes=10, suffixes=frozenset({"this"})))
    with pytest.raises(ac.BlockedEndpoint, match="blocked"):
        api(raw_ok).call_raw("bad", "this")


def test_call_raw_size_cap_by_stream_and_by_header(monkeypatch):
    monkeypatch.setitem(ac.ENDPOINTS, "config_download", ac.Endpoint(
        "core/backup/download", raw=True, max_bytes=50, suffixes=frozenset({"this"})))
    with pytest.raises(ac.ApiError, match="too large") as exc:
        api(raw_ok).call_raw("config_download", "this")
    assert "TOPSECRET" not in str(exc.value)
    # no Content-Length: a streamed body past the cap is still refused (the mock adds the header, so drop it)
    def chunked(request):
        def gen():
            yield b"<?xml " + b"x" * 40
            yield b"y" * 40
        return httpx.Response(200, content=gen(), headers={"content-type": "application/xml"})

    with pytest.raises(ac.ApiError, match="too large"):
        api(chunked).call_raw("config_download", "this")


@pytest.mark.parametrize("headers,body,message", [
    ({"content-type": "text/html"}, XML.encode(), "content type"),
    ({}, XML.encode(), "content type"),
    ({"content-type": "application/octet-stream"}, b"<html>login</html>", "not an XML"),
    ({"content-type": "application/octet-stream"}, b"\xff\xfe\x00bad", "valid text"),
])
def test_call_raw_refuses_wrong_responses(headers, body, message):
    with pytest.raises(ac.ApiError, match=message):
        api(lambda r: httpx.Response(200, content=body, headers=headers)).call_raw("config_download", "this")


def test_call_raw_errors_have_no_body_or_credentials():
    with pytest.raises(ac.ApiError, match="403") as exc:
        api(lambda r: httpx.Response(403, content=b"TOPSECRET")).call_raw("config_download", "this")
    assert "TOPSECRET" not in str(exc.value)
    with pytest.raises(ac.ApiError, match="HTTP 500"):
        api(lambda r: httpx.Response(500, content=b"TOPSECRET")).call_raw("config_download", "this")

    def boom(request):
        raise httpx.ConnectError("TOPSECRET failure")

    with pytest.raises(ac.ApiError, match="ConnectError") as exc2:
        api(boom).call_raw("config_download", "this")
    assert "TOPSECRET" not in str(exc2.value)


def test_call_raw_does_not_follow_redirects():
    with pytest.raises(ac.ApiError, match="HTTP 302"):
        api(lambda r: httpx.Response(302, content=XML.encode(), headers={**HEADERS, "location": "https://e.example/x"})
            ).call_raw("config_download", "this")


def test_odd_content_disposition_gives_empty_filename():
    odd = {**HEADERS, "content-disposition": "attachment; filename=..%2F..%2Fetc%2Fpasswd"}
    body = api(lambda r: httpx.Response(200, content=XML.encode(), headers=odd)).call_raw("config_download", "this")
    assert body.filename == ""


@pytest.mark.parametrize("kwargs", [
    {"method": "POST"}, {"write": True}, {"max_bytes": 0}, {"suffixes": frozenset()},
])
def test_raw_endpoint_invariants(kwargs):
    base = {"raw": True, "max_bytes": 10, "suffixes": frozenset({"this"})}
    with pytest.raises(ValueError):
        ac.Endpoint("core/backup/download", **{**base, **kwargs})


def test_only_one_raw_endpoint_is_registered():
    assert [n for n, e in ac.ENDPOINTS.items() if e.raw] == ["config_download"]


def test_redaction_refuses_a_dtd():
    with pytest.raises(RedactionError):
        redact_config_xml('<!DOCTYPE opnsense [<!ENTITY x "y">]><opnsense><a>&x;</a></opnsense>')
    with pytest.raises(RedactionError):
        redact_config_xml("<!DOCTYPE opnsense><opnsense><a/></opnsense>")
