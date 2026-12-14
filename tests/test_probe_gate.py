"""The active-probe gate (ping, traceroute): off by default, IP literals only, empty allowlist, budget, one in flight."""

import httpx
import pytest

from opnsense_mcp import api_client as ac
from opnsense_mcp.config import Config, ConfigError, load_config, parse_probe_allow

ALLOW = ("192.168.71.0/24", "1.1.1.1/32", "fd00:1::/64")


def probe_cfg(**kw):
    base = {"url": "https://x/api", "api_key": "K", "api_secret": "S", "allow_probes": True, "probe_allow": ALLOW}
    base.update(kw)
    return Config(**base)


def api(cfg=None):
    return ac.OPNsenseAPI(cfg or probe_cfg(), transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})))


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(ac.time, "monotonic", lambda: now[0])
    return now


def run(a, kind="ping", target="192.168.71.1", count=1):
    with a.probe_slot(kind, target, count) as slot:
        return slot


def test_probes_off_by_default():
    a = api(Config(url="https://x/api", api_key="K", api_secret="S", probe_allow=ALLOW))
    with pytest.raises(ac.ProbesDisabled):
        run(a)


def test_allow_writes_does_not_enable_probes():
    a = api(Config(url="https://x/api", api_key="K", api_secret="S", allow_writes=True, probe_allow=ALLOW))
    with pytest.raises(ac.ProbesDisabled):
        run(a)


def test_probes_on_does_not_enable_writes(monkeypatch):
    monkeypatch.setitem(ac.ENDPOINTS, "w", ac.Endpoint("firewall/filter/add_rule", "POST", True))
    with pytest.raises(ac.WritesDisabled):
        api().call("w")


def test_empty_allowlist_refuses_everything():
    a = api(probe_cfg(probe_allow=()))
    for target in ("192.168.71.1", "1.1.1.1", "8.8.8.8", "10.0.0.1"):
        with pytest.raises(ac.ProbeRefused):
            run(a, target=target)


def test_allowed_targets_pass(clock):
    a = api()
    ip, count = run(a, target="192.168.71.1", count=3)
    assert str(ip) == "192.168.71.1" and count == 3
    clock[0] += 10
    assert str(run(a, "traceroute", "1.1.1.1")[0]) == "1.1.1.1"
    clock[0] += 10
    assert str(run(a, target="fd00:1::5")[0]) == "fd00:1::5"


@pytest.mark.parametrize("target", [
    "example.com", "localhost", "1.1.1.1.example.com", "", " 1.1.1.1", "1.1.1.1\n", "1.1.1.1/32", "fe80::1%em0",
    "1.1.1", "0x01010101", "999.1.1.1", "192.168.71.1 -c 100", "192.168.71.1;id", "-1", "::ffff:", "8.8.8.8",
    "192.168.72.1",
])
def test_bad_or_unlisted_targets_refused(target):
    with pytest.raises(ac.ProbeRefused):
        run(api(), target=target)


@pytest.mark.parametrize("target", [
    "127.0.0.1", "::1", "224.0.0.1", "ff02::1", "0.0.0.0", "::", "255.255.255.255", "::ffff:127.0.0.1",  # noqa: S104
])
def test_never_targets_refused_even_when_covered(target):
    wide = probe_cfg(probe_allow=("127.0.0.0/16", "224.0.0.0/16", "0.0.0.0/16", "255.255.0.0/16", "::1/128",
                                  "ff02::/48", "::/48", "::ffff:0:0/96"))
    with pytest.raises(ac.ProbeRefused):
        run(api(wide), target=target)


def test_cloud_metadata_refused_even_when_listed():
    for listed in ("169.254.169.254/32", "169.254.0.0/16"):
        with pytest.raises(ac.ProbeRefused, match="metadata"):
            run(api(probe_cfg(probe_allow=(listed,))), target="169.254.169.254")
    with pytest.raises(ac.ProbeRefused, match="metadata"):
        run(api(probe_cfg(probe_allow=("fd00:ec2::/48",))), target="fd00:ec2::254")


def test_ipv4_mapped_ipv6_is_checked_as_ipv4():
    with pytest.raises(ac.ProbeRefused):
        run(api(), target="::ffff:8.8.8.8")
    assert str(run(api(), target="::ffff:192.168.71.1")[0]) == "192.168.71.1"


@pytest.mark.parametrize("kind,count", [
    ("ping", 0), ("ping", 4), ("ping", -1), ("ping", True), ("ping", "2"), ("ping", 1.0),
    ("traceroute", 2), ("traceroute", 0), ("dns", 1), ("PING", 1), ("", 1),
])
def test_bad_kind_or_count_refused(kind, count):
    with pytest.raises(ac.ProbeRefused):
        run(api(), kind=kind, count=count)


def test_spacing_enforced(clock):
    a = api()
    run(a)
    clock[0] += ac.PROBE_MIN_SPACING - 0.1
    with pytest.raises(ac.ProbeRefused, match="apart"):
        run(a)
    clock[0] += 0.2
    run(a)


def test_budget_enforced_and_failed_probes_count(clock):
    a = api()
    for _ in range(ac.PROBE_BUDGET):
        clock[0] += 10
        with pytest.raises(RuntimeError), a.probe_slot("ping", "192.168.71.1"):
            raise RuntimeError("probe failed")
    clock[0] += 10
    with pytest.raises(ac.ProbeRefused, match="budget"):
        run(a)


def test_refused_probe_does_not_use_budget(clock):
    a = api()
    for _ in range(50):
        clock[0] += 10
        with pytest.raises(ac.ProbeRefused):
            run(a, target="8.8.8.8")
    clock[0] += 10
    run(a)  # still has the full budget


def test_one_probe_in_flight(clock):
    a = api()
    with a.probe_slot("ping", "192.168.71.1"):
        clock[0] += 10
        with pytest.raises(ac.ProbeRefused, match="still running"):
            run(a)
    clock[0] += 10
    run(a)  # slot released after the block


def test_slot_released_when_the_probe_raises(clock):
    a = api()
    with pytest.raises(RuntimeError), a.probe_slot("ping", "192.168.71.1"):
        raise RuntimeError("boom")
    clock[0] += 10
    run(a)


def test_probe_endpoint_refused_by_call_and_call_raw(monkeypatch):
    monkeypatch.setitem(ac.ENDPOINTS, "p", ac.Endpoint("diagnostics/ping/set", "POST", probe=True))
    a = api()
    with pytest.raises(ac.BlockedEndpoint, match="probe"):
        a.call("p")
    with pytest.raises(ac.BlockedEndpoint, match="probe"):
        a.call_raw("p", "x")


def test_endpoint_cannot_be_probe_and_write_or_raw():
    with pytest.raises(ValueError):
        ac.Endpoint("diagnostics/ping/set", "POST", write=True, probe=True)
    with pytest.raises(ValueError):
        ac.Endpoint("x", raw=True, max_bytes=1, suffixes=frozenset({"a"}), probe=True)


def test_no_probe_endpoint_is_registered_yet():
    assert not [n for n, e in ac.ENDPOINTS.items() if e.probe]


def test_config_defaults_and_env():
    base = {"OPNSENSE_URL": "https://h/api", "OPNSENSE_API_KEY": "k", "OPNSENSE_API_SECRET": "s"}
    c = load_config(base)
    assert c.allow_probes is False and c.probe_allow == ()
    c = load_config({**base, "OPNSENSE_ALLOW_PROBES": "true", "OPNSENSE_PROBE_ALLOW": "192.168.71.0/24, 1.1.1.1/32,"})
    assert c.allow_probes is True and c.probe_allow == ("192.168.71.0/24", "1.1.1.1/32")


@pytest.mark.parametrize("raw", [
    "0.0.0.0/0", "10.0.0.0/8", "::/0", "fd00::/16", "not-a-network", "192.168.71.5/24", "example.com",
])
def test_probe_allow_rejects_wide_or_invalid_entries(raw):
    with pytest.raises(ConfigError):
        parse_probe_allow(raw)


def test_probe_allow_accepts_narrow_entries():
    assert parse_probe_allow("10.1.0.0/16,192.168.71.1/32,fd00:1::/48") == (
        "10.1.0.0/16", "192.168.71.1/32", "fd00:1::/48")
