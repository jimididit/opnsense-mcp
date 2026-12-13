import json

import httpx
import pytest

from opnsense_mcp import api_client as ac
from opnsense_mcp import server
from opnsense_mcp.config import Config

CFG = Config(url="https://x/api", api_key="K", api_secret="S")


@pytest.fixture
def use_api(monkeypatch):
    def install(handler):
        monkeypatch.setattr(server, "_api", ac.OPNsenseAPI(CFG, transport=httpx.MockTransport(handler)))

    return install


def test_system_status_reads_product_version(use_api):
    use_api(lambda r: httpx.Response(200, json={
        "product": {"product_version": "26.7.11p1"}, "status": "none", "status_msg": "m"}))
    assert server.opn_system_status() == {"version": "26.7.11p1", "status": "none", "status_msg": "m"}


def test_system_status_rejects_non_object(use_api):
    use_api(lambda r: httpx.Response(200, json=["x"]))
    with pytest.raises(ac.ApiError):
        server.opn_system_status()


def test_services_ok(use_api):
    seen = []

    def handler(r):
        seen.append((r.method, r.url.path))
        return httpx.Response(200, json={"total": 2, "rowCount": 2, "current": 1, "rows": [
            {"id": "unbound", "name": "unbound", "description": "Unbound DNS", "running": 1, "locked": 0},
            {"id": "ntpd", "name": "ntpd", "description": "Network Time Daemon", "running": "0", "locked": "1"},
        ]})

    use_api(handler)
    out = server.opn_services()
    assert seen == [("GET", "/api/core/service/search")]
    assert out["total"] == 2
    assert out["services"][0] == {"name": "unbound", "description": "Unbound DNS", "id": "unbound",
                                  "running": True, "locked": False}
    assert out["services"][1]["running"] is False and out["services"][1]["locked"] is True


def test_services_403(use_api):
    use_api(lambda r: httpx.Response(403))
    with pytest.raises(ac.ApiError, match="403"):
        server.opn_services()


def test_services_bad_shape(use_api):
    use_api(lambda r: httpx.Response(200, json={"rows": "nope"}))
    with pytest.raises(ac.ApiError):
        server.opn_services()


def test_service_control_endpoints_blocked():
    for p in ["core/service/start/unbound", "core/service/stop/unbound", "core/service/restart/unbound"]:
        with pytest.raises(ac.BlockedEndpoint):
            ac.check_path(p)


def test_gateways_ok(use_api):
    seen = []

    def handler(r):
        seen.append((r.method, r.url.path))
        return httpx.Response(200, json={"status": "ok", "items": [
            {"name": "WAN_DHCP", "address": "192.168.91.2", "monitor": "192.168.91.2", "status": "none",
             "status_translated": "Online", "delay": "0.5 ms", "loss": "0.0 %", "stddev": 0.2},
            "junk",
        ]})

    use_api(handler)
    out = server.opn_gateways()
    assert seen == [("GET", "/api/routes/gateway/status")]
    assert out["status"] == "ok"
    assert out["gateways"] == [{"name": "WAN_DHCP", "address": "192.168.91.2", "monitor": "192.168.91.2",
                                "status": "none", "status_translated": "Online", "delay": "0.5 ms",
                                "loss": "0.0 %", "stddev": "0.2"}]


def test_gateways_403(use_api):
    use_api(lambda r: httpx.Response(403))
    with pytest.raises(ac.ApiError, match="403"):
        server.opn_gateways()


def test_gateways_bad_shape(use_api):
    use_api(lambda r: httpx.Response(200, json={"items": "nope"}))
    with pytest.raises(ac.ApiError):
        server.opn_gateways()


def test_arp_ok(use_api):
    seen = []

    def handler(r):
        seen.append((r.method, r.url.path))
        return httpx.Response(200, json=[
            {"ip": "192.168.71.1", "mac": "00:11:22:33:44:55", "intf": "em1", "intf_description": "LAN",
             "hostname": "pc", "manufacturer": "VMware", "type": "ethernet", "expires": 1200,
             "expired": False, "permanent": False},
            "junk",
        ])

    use_api(handler)
    out = server.opn_arp()
    assert seen == [("GET", "/api/diagnostics/interface/get_arp")]
    assert out["total"] == 1
    assert out["entries"][0] == {"ip": "192.168.71.1", "mac": "00:11:22:33:44:55", "intf": "em1",
                                 "intf_description": "LAN", "hostname": "pc", "manufacturer": "VMware",
                                 "type": "ethernet", "expires": "1200", "expired": "False",
                                 "permanent": "False"}


def test_arp_403(use_api):
    use_api(lambda r: httpx.Response(403))
    with pytest.raises(ac.ApiError, match="403"):
        server.opn_arp()


def test_arp_bad_shape(use_api):
    use_api(lambda r: httpx.Response(200, json={"rows": []}))
    with pytest.raises(ac.ApiError):
        server.opn_arp()


def test_ndp_ok(use_api):
    seen = []

    def handler(r):
        seen.append((r.method, r.url.path))
        return httpx.Response(200, json=[
            {"ip": "fe80::1", "mac": "00:50:56:c0:00:01", "intf": "em1", "intf_description": "LAN",
             "manufacturer": "VMware, Inc."},
            "junk",
        ])

    use_api(handler)
    out = server.opn_ndp()
    assert seen == [("GET", "/api/diagnostics/interface/get_ndp")]
    assert out == {"total": 1, "entries": [{"ip": "fe80::1", "mac": "00:50:56:c0:00:01", "intf": "em1",
                                            "intf_description": "LAN", "manufacturer": "VMware, Inc."}]}


def test_ndp_403(use_api):
    use_api(lambda r: httpx.Response(403))
    with pytest.raises(ac.ApiError, match="403"):
        server.opn_ndp()


def test_ndp_bad_shape(use_api):
    use_api(lambda r: httpx.Response(200, json={"rows": []}))
    with pytest.raises(ac.ApiError):
        server.opn_ndp()


def test_interface_stats_ok(use_api):
    seen = []

    def handler(r):
        seen.append((r.method, r.url.path))
        return httpx.Response(200, json={"statistics": {
            "[LAN] (em1) / 192.168.71.2": {
                "name": "em1", "address": "192.168.71.2", "network": "192.168.71.0/24", "flags": "0x8843",
                "mtu": "1500", "received-packets": 10, "received-errors": 0, "received-bytes": 1000,
                "sent-packets": 8, "send-errors": 0, "sent-bytes": 900, "dropped-packets": 0, "collisions": 0},
            "bad": "junk",
        }})

    use_api(handler)
    out = server.opn_interface_stats()
    assert seen == [("GET", "/api/diagnostics/interface/get_interface_statistics")]
    assert out["total"] == 1
    e = out["entries"][0]
    assert e["label"] == "[LAN] (em1) / 192.168.71.2" and e["name"] == "em1"
    assert e["received-packets"] == "10" and e["sent-bytes"] == "900" and e["collisions"] == "0"


def test_interface_stats_403(use_api):
    use_api(lambda r: httpx.Response(403))
    with pytest.raises(ac.ApiError, match="403"):
        server.opn_interface_stats()


def test_interface_stats_bad_shape(use_api):
    use_api(lambda r: httpx.Response(200, json={"statistics": []}))
    with pytest.raises(ac.ApiError):
        server.opn_interface_stats()


def _log_row(n, **extra):
    row = {"__timestamp__": f"2026-12-12T00:00:0{n}", "action": "block", "dir": "in", "interface": "em0",
           "ipversion": "4", "protoname": "tcp", "src": "1.2.3.4", "srcport": "1234", "dst": "5.6.7.8",
           "dstport": "22", "reason": "match", "rulenr": "100", "label": "Default deny",
           "__digest__": "d", "ttl": "64", "id": "9"}
    row.update(extra)
    return row


def test_firewall_log_limit_and_fields(use_api):
    seen = []

    def handler(r):
        seen.append((r.method, r.url.path))
        return httpx.Response(200, json=[_log_row(1), _log_row(2), _log_row(3), "junk"])

    use_api(handler)
    out = server.opn_firewall_log(limit=2)
    assert seen == [("GET", "/api/diagnostics/firewall/log")]
    assert (out["returned"], out["available"]) == (2, 3)
    assert out["entries"][0]["src"] == "1.2.3.4" and out["entries"][0]["label"] == "Default deny"
    assert "__digest__" not in out["entries"][0] and "ttl" not in out["entries"][0]


def test_firewall_log_missing_fields_and_truncation(use_api):
    use_api(lambda r: httpx.Response(200, json=[{"action": "pass", "label": "x" * 500}]))
    e = server.opn_firewall_log()["entries"][0]
    assert e["srcport"] == "" and len(e["label"]) == 200


@pytest.mark.parametrize("bad", [0, 501, -1, True, "5"])
def test_firewall_log_bad_limit(use_api, bad):
    use_api(lambda r: httpx.Response(200, json=[]))
    with pytest.raises(ValueError):
        server.opn_firewall_log(limit=bad)


def test_firewall_log_403(use_api):
    use_api(lambda r: httpx.Response(403))
    with pytest.raises(ac.ApiError, match="403"):
        server.opn_firewall_log()


def test_firewall_log_bad_shape(use_api):
    use_api(lambda r: httpx.Response(200, json={"rows": []}))
    with pytest.raises(ac.ApiError):
        server.opn_firewall_log()


def _state(n, **extra):
    row = {"src_addr": "192.168.71.1", "src_port": str(5000 + n), "dst_addr": "192.168.71.2", "dst_port": "443",
           "nat_addr": "", "nat_port": "", "proto": "tcp", "ipproto": "inet", "direction": "in",
           "interface": "lan", "state": "ESTABLISHED:ESTABLISHED", "age": "00:00:10", "expires": "23:59:50",
           "pkts": "5", "bytes": "900", "gateway": "", "label": "anti-lockout rule", "descr": "d",
           "id": "abc", "flags": "x"}
    row.update(extra)
    return row


def test_pf_states_ok(use_api):
    seen = []

    def handler(r):
        seen.append((r.method, r.url.path, r.content))
        return httpx.Response(200, json={"total": 7, "rowCount": 3, "current": 1,
                                         "rows": [_state(1), _state(2), _state(3), "junk"]})

    use_api(handler)
    out = server.opn_pf_states(limit=2)
    assert seen == [("POST", "/api/diagnostics/firewall/query_states", b'{"current":1,"rowCount":2}')]
    assert (out["total"], out["returned"]) == (7, 2)
    assert out["entries"][0]["src_port"] == "5001" and out["entries"][0]["label"] == "anti-lockout rule"
    assert "id" not in out["entries"][0] and "flags" not in out["entries"][0]


def test_pf_states_none_and_pairs(use_api):
    use_api(lambda r: httpx.Response(200, json={"rows": [_state(1, nat_addr=None, pkts=[8, 9], bytes=[1, 2])]}))
    e = server.opn_pf_states()["entries"][0]
    assert e["nat_addr"] == "" and e["pkts"] == ["8", "9"] and e["bytes"] == ["1", "2"]


def test_pf_states_truncation(use_api):
    use_api(lambda r: httpx.Response(200, json={"rows": [_state(1, descr="y" * 500)]}))
    assert len(server.opn_pf_states()["entries"][0]["descr"]) == 200


@pytest.mark.parametrize("bad", [0, 501, -1, True, "5"])
def test_pf_states_bad_limit(use_api, bad):
    use_api(lambda r: httpx.Response(200, json={"rows": []}))
    with pytest.raises(ValueError):
        server.opn_pf_states(limit=bad)


def test_pf_states_403(use_api):
    use_api(lambda r: httpx.Response(403))
    with pytest.raises(ac.ApiError, match="403"):
        server.opn_pf_states()


def test_pf_states_bad_shape(use_api):
    use_api(lambda r: httpx.Response(200, json={"rows": "nope"}))
    with pytest.raises(ac.ApiError):
        server.opn_pf_states()


def test_state_control_endpoints_not_registered():
    paths = {ep.path for ep in ac.ENDPOINTS.values()}
    for p in ["del_state", "kill_states", "flush_sources", "flush_states", "flush_pf_top_cache"]:
        assert f"diagnostics/firewall/{p}" not in paths


def test_log_clear_endpoints_blocked():
    for p in ["diagnostics/log/core/filter/clear", "diagnostics/log/core/dnsmasq/clear",
              "/diagnostics/log/core/filter/clear/"]:
        with pytest.raises(ac.BlockedEndpoint):
            ac.check_path(p)
    assert ac.check_path("diagnostics/log/core/filter") == "diagnostics/log/core/filter"


def test_interface_and_log_control_endpoints_not_registered():
    paths = {ep.path for ep in ac.ENDPOINTS.values()}
    for p in ["interfaces/overview/reload_interface", "interfaces/overview/export",
              "diagnostics/log/core/filter/clear"]:
        assert p not in paths


def _iface(**extra):
    row = {"identifier": "wan", "description": "WAN", "device": "em0", "status": "up", "macaddr": "00:0c:29:ff:cb:ea",
           "addr4": "192.168.91.128/24", "addr6": "", "mtu": "1500", "media": "1000baseT", "link_type": "dhcp",
           "link_typev6": "none", "enabled": True, "is_physical": True, "vlan_tag": None,
           "config": {"wireless": {"passphrase": "SECRET"}}, "routes": ["x"]}
    row.update(extra)
    return row


def test_interfaces_ok_and_config_left_out(use_api):
    seen = []

    def handler(r):
        seen.append((r.method, r.url.path))
        return httpx.Response(200, json={"total": 2, "rows": [_iface(), _iface(vlan_tag=10, enabled=False), "x"]})

    use_api(handler)
    out = server.opn_interfaces()
    assert seen == [("GET", "/api/interfaces/overview/interfaces_info")]
    assert out["total"] == 2
    first, second = out["entries"]
    assert first["device"] == "em0" and first["enabled"] is True and first["vlan_tag"] == ""
    assert second["vlan_tag"] == "10" and second["enabled"] is False
    assert "config" not in first and "routes" not in first and "SECRET" not in str(out)


def test_interfaces_403(use_api):
    use_api(lambda r: httpx.Response(403))
    with pytest.raises(ac.ApiError, match="403"):
        server.opn_interfaces()


def test_interfaces_bad_shape(use_api):
    use_api(lambda r: httpx.Response(200, json={"rows": "nope"}))
    with pytest.raises(ac.ApiError):
        server.opn_interfaces()


def test_log_search_body_and_output(use_api, monkeypatch):
    seen = []
    monkeypatch.setattr(server.time, "time", lambda: 1_000_000.0)

    def handler(r):
        seen.append((r.method, r.url.path, r.content))
        return httpx.Response(200, json={"total": 9, "total_rows": 100, "current": 2, "rows": [
            {"rnum": 1, "timestamp": "t", "severity": "info", "process_name": "filterlog", "line": "x" * 900,
             "pid": "1", "facility": 1, "parser": "p"}, "junk"]})

    use_api(handler)
    out = server.opn_firewall_log_search(search="block 1.2.3.4", since_hours=2, limit=10, page=3)
    method, path, body = seen[0]
    assert (method, path) == ("POST", "/api/diagnostics/log/core/filter")
    assert json.loads(body) == {"rowCount": 10, "current": 3, "searchPhrase": "block 1.2.3.4",
                                "validFrom": 1_000_000 - 7200}
    assert (out["page"], out["returned"]) == (3, 1)
    assert "total" not in out and "total_rows" not in out
    assert out["has_more"] is True  # 100 counted > offset 20 + limit 10
    entry = out["entries"][0]
    assert len(entry["line"]) == 500 and "pid" not in entry and entry["rnum"] == 1


def test_log_search_defaults_send_no_filters(use_api):
    seen = []
    use_api(lambda r: seen.append(r.content) or httpx.Response(200, json={"rows": []}))
    server.opn_firewall_log_search()
    assert json.loads(seen[0]) == {"rowCount": 50, "current": 1}


@pytest.mark.parametrize("kwargs", [
    {"search": "a;b"}, {"search": "$(x)"}, {"search": "x" * 201}, {"search": "a\nb"}, {"search": 5},
    {"since_hours": 0}, {"since_hours": 8761}, {"since_hours": True}, {"since_hours": "2"},
    {"limit": 0}, {"limit": 501}, {"page": 0}, {"page": True},
])
def test_log_search_rejects_bad_input(use_api, kwargs):
    use_api(lambda r: httpx.Response(200, json={"rows": []}))
    with pytest.raises(ValueError):
        server.opn_firewall_log_search(**kwargs)


def test_log_search_403_and_bad_shape(use_api):
    use_api(lambda r: httpx.Response(403))
    with pytest.raises(ac.ApiError, match="403"):
        server.opn_firewall_log_search()
    use_api(lambda r: httpx.Response(200, json={"rows": "nope"}))
    with pytest.raises(ac.ApiError):
        server.opn_firewall_log_search()


@pytest.mark.parametrize(("counted", "expected"), [(21, True), (20, False), (6, False), (None, False)])
def test_log_search_has_more(use_api, counted, expected):
    use_api(lambda r: httpx.Response(200, json={"total_rows": counted, "rows": []}))
    assert server.opn_firewall_log_search(limit=20)["has_more"] is expected


def test_log_search_page_two_drops_repeated_first_entry(use_api):
    rows = [{"rnum": n, "line": str(n)} for n in (5, 6, 7)]
    use_api(lambda r: httpx.Response(200, json={"total_rows": 11, "rows": rows}))
    two = server.opn_firewall_log_search(limit=3, page=2)
    assert [e["line"] for e in two["entries"]] == ["6", "7"]
    use_api(lambda r: httpx.Response(200, json={"total_rows": 11, "rows": rows}))
    three = server.opn_firewall_log_search(limit=3, page=3)
    assert [e["line"] for e in three["entries"]] == ["5", "6", "7"]
    use_api(lambda r: httpx.Response(200, json={"total_rows": 4, "rows": rows}))
    one = server.opn_firewall_log_search(limit=3, page=1)
    assert [e["line"] for e in one["entries"]] == ["5", "6", "7"]
