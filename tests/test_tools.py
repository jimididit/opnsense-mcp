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
