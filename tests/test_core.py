import httpx
import pytest

from opnsense_mcp import api_client as ac
from opnsense_mcp.config import Config, ConfigError, load_config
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


def test_secrets_not_in_repr():
    c = Config(url="https://x/api", api_key="KEYVAL123", api_secret="SECRETVAL456")
    assert "KEYVAL123" not in repr(c) and "SECRETVAL456" not in repr(c)


def test_writes_off_by_default(monkeypatch):
    monkeypatch.setitem(ac.ENDPOINTS, "w", ac.Endpoint("firewall/filter/add_rule", "POST", True))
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
