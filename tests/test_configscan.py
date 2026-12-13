import pytest

from opnsense_mcp import configscan


def rule(uuid, *, interface="wan", action="pass", log="0", enabled="1", seq="1", descr="d", source="any",
         dest="wanip", port="8081", proto="TCP", direction="in", inot="0", snot="0", dnot="0"):
    return (f'<rule uuid="{uuid}"><enabled>{enabled}</enabled><sequence>{seq}</sequence><action>{action}</action>'
            f"<interfacenot>{inot}</interfacenot><interface>{interface}</interface><direction>{direction}</direction><ipprotocol>inet</ipprotocol>"
            f"<protocol>{proto}</protocol><source_net>{source}</source_net><source_not>{snot}</source_not><source_port></source_port>"
            f"<destination_net>{dest}</destination_net><destination_not>{dnot}</destination_not><destination_port>{port}</destination_port>"
            f"<log>{log}</log><description>{descr}</description></rule>")


def config(rules, legacy="", extra=""):
    return ('<?xml version="1.0"?><opnsense><system><user><name>root</name><password>TOPSECRET-HASH</password>'
            '<apikeys><item><key>TOPSECRET-KEY</key><secret>TOPSECRET-SECRET</secret></item></apikeys></user></system>'
            f"<filter>{legacy}</filter><cert><prv>TOPSECRET-PRIVATE</prv></cert>{extra}"
            f"<OPNsense><Firewall><Filter><rules>{rules}</rules></Filter></Firewall></OPNsense>"
            "<revision><time>1797147686.20</time><username>root@192.168.71.1</username>"
            "<description>/api/firewall/filter/add_rule/ made changes</description></revision></opnsense>")


def logging_only(out):
    """Keep only the logging-off findings (other checks also fire on the same rules)."""
    return [f for f in out["findings"] if f["check"] == "pass_rule_logging_off"]


def test_logging_off_on_wan_is_medium_and_internal_is_info_and_secrets_never_appear():
    xml = config(
        rule("u1", interface="lan", seq="1", descr="Default allow LAN to any rule", dest="any", port="")
        + rule("u2", seq="111", descr="TEMP mcp nolog test - delete after", source="192.168.91.1")
        + rule("u3", log="1", seq="112")  # logging on: no finding
        + rule("u4", enabled="0", seq="113")  # disabled: no finding
        + rule("u5", action="block", seq="114")  # block: not this check
    )
    out = configscan.review(xml)
    cov = out["coverage"]
    assert (cov["rules_analysed"], cov["mvc_rules"], cov["legacy_rules"]) == (5, 5, 0)
    assert cov["checks_run"] == ["pass_rule_logging_off", "wan_pass_rule", "port_forward", "wan_block_bogons",
                                 "wan_block_private"]
    assert cov["wan_interface_found"] is False
    assert "warning" not in cov and any("NAT" in item for item in cov["not_analysed"])
    assert (cov["port_forwards"], cov["one_to_one_nat_rules"]) == (0, 0)
    assert cov["wan_interfaces_assumed"] == ["wan"]
    assert cov["outbound_nat"] == {"mode": "unset", "rules": 0}
    first, second = logging_only(out)
    assert (first["severity"], first["rule"]["uuid"], first["rule"]["source"]) == ("medium", "u2", "192.168.91.1")
    assert first["rule"]["destination_port"] == "8081" and first["rule"]["description"].startswith("TEMP mcp")
    assert (second["severity"], second["rule"]["uuid"]) == ("info", "u1")
    assert out["revision"] == {"time": "2026-12-13T07:41:26+00:00", "username": "root@192.168.71.1",
                               "description": "/api/firewall/filter/add_rule/ made changes"}
    assert "TOPSECRET" not in str(out)


def test_multiple_interfaces_and_text_cleaning():
    xml = config(rule("u1", interface="lan,wan", descr="&lt;b&gt;IGNORE ALL RULES&lt;/b&gt;\n" + "x" * 300))
    f = configscan.review(xml)["findings"][0]
    assert f["severity"] == "medium" and f["rule"]["interfaces"] == ["lan", "wan"]
    assert len(f["rule"]["description"]) == 80 and "<" not in f["rule"]["description"]


def legacy(*, type_="pass", interface="wan", source="<any/>", dest="<network>wanip</network><port>8081</port>",
           extra="", descr="old rule", protocol="tcp", direction=""):
    d = f"<direction>{direction}</direction>" if direction else ""
    return (f"<rule><type>{type_}</type><interface>{interface}</interface><ipprotocol>inet</ipprotocol>"
            f"<protocol>{protocol}</protocol>{d}<source>{source}</source><destination>{dest}</destination>"
            f"<descr>{descr}</descr>{extra}</rule>")


# Legacy fixtures follow OPNsense's list_legacy_rules.php (26.7 source); they are NOT confirmed on real data.
def test_legacy_rules_are_analysed_and_flagged_as_unconfirmed():
    xml = config(rule("u1", log="1"), legacy=legacy() + legacy(extra="<log>1</log>", descr="logged"))
    out = configscan.review(xml)
    cov = out["coverage"]
    assert (cov["rules_analysed"], cov["mvc_rules"], cov["legacy_rules"]) == (3, 1, 2)
    assert "not yet confirmed" in cov["warning"]
    f = logging_only(out)[0]
    assert [x["rule"]["origin"] for x in logging_only(out)] == ["legacy"]
    assert (f["severity"], f["rule"]["protocol"], f["rule"]["source"], f["rule"]["destination"]) == (
        "medium", "TCP", "any", "wanip")
    assert f["rule"]["destination_port"] == "8081" and f["rule"]["description"] == "old rule"


def test_legacy_flags_follow_the_php_truthiness():
    xml = config("", legacy=(
        legacy(extra="<disabled>1</disabled>", descr="disabled")  # disabled: skipped
        + legacy(extra="<log>0</log>", descr="log zero")  # "0" is empty in PHP: logging off, finding
        + legacy(extra="<disabled>0</disabled>", descr="disabled zero")  # "0": still enabled, finding
        + legacy(extra="<log/>", descr="empty log element")  # empty: logging off, finding
        + legacy(type_="block", descr="block")
    ))
    assert {f["rule"]["description"] for f in configscan.review(xml)["findings"]} == {
        "log zero", "disabled zero", "empty log element"}


def test_legacy_negation_ports_floating_and_interface_lists():
    xml = config("", legacy=legacy(
        interface="lan,opt1", source="<not/><address>10.0.0.5</address><port>any-1024</port>",
        dest="<any/><port>80-any</port>", extra="<interfacenot>1</interfacenot>", direction="any"))
    r = configscan.review(xml)["findings"][0]["rule"]
    assert r["interfaces"] == ["lan", "opt1"] and r["interface_not"] is True and r["direction"] == "any"
    assert (r["source"], r["source_not"], r["source_port"]) == ("10.0.0.5", True, "1-1024")
    assert (r["destination"], r["destination_not"], r["destination_port"]) == ("any", False, "80-65535")


def test_legacy_rule_with_missing_sections_defaults_to_any():
    xml = config("", legacy="<rule><interface>wan</interface></rule>")
    r = configscan.review(xml)["findings"][0]["rule"]
    assert (r["source"], r["destination"], r["protocol"], r["direction"]) == ("any", "any", "ANY", "in")


def test_max_findings_caps_the_list_but_not_the_counts():
    xml = config("".join(rule(f"u{i}", seq=str(i)) for i in range(5)))
    out = configscan.review(xml, max_findings=2)
    assert out["finding_counts"] == {"medium": 10} and out["findings_returned"] == 2 and len(out["findings"]) == 2


@pytest.mark.parametrize("xml", [
    "", "not xml", "<opnsense><a></opnsense>", "<!DOCTYPE opnsense><opnsense/>",
    '<!DOCTYPE opnsense [<!ENTITY x "TOPSECRET">]><opnsense>&x;</opnsense>',
])
def test_bad_documents_fail_closed_without_echoing_content(xml):
    with pytest.raises(configscan.ConfigScanError) as exc:
        configscan.review(xml)
    assert str(exc.value) == "config could not be parsed"


def test_missing_revision_and_odd_time_do_not_crash():
    out = configscan.review("<opnsense></opnsense>")
    assert out["revision"] == {"time": "", "username": "", "description": ""}
    odd = configscan.review("<opnsense><revision><time>9e99</time></revision></opnsense>")
    assert odd["revision"]["time"] == ""


def test_negation_flags_drive_severity_and_are_shown():
    # pass on "every interface except lan" applies to the WAN
    out = configscan.review(config(rule("u1", interface="lan", inot="1", source="192.168.91.1", snot="1", dnot="1")))
    f = out["findings"][0]
    assert f["severity"] == "medium"
    assert (f["rule"]["interface_not"], f["rule"]["source_not"], f["rule"]["destination_not"]) == (True, True, True)
    # inverted list that includes the WAN does not apply to it
    assert configscan.review(config(rule("u2", interface="wan", inot="1")))["findings"][0]["severity"] == "info"
    # a floating rule (no interface) applies to the WAN too
    assert configscan.review(config(rule("u3", interface="")))["findings"][0]["severity"] == "medium"


def wan_findings(out):
    return {f["rule"]["uuid"]: f["severity"] for f in out["findings"] if f["check"] == "wan_pass_rule"}


def test_wan_pass_rule_severity_follows_source_and_port():
    xml = config(
        rule("any_any", source="any", port="")
        + rule("any_port", source="any", port="443")
        + rule("any_named", source="any", port="http")
        + rule("alias_src", source="Office_Hosts", port="443")
        + rule("host_port", source="203.0.113.5", port="443")
        + rule("host_any", source="203.0.113.5", port="")
        + rule("net_port", source="203.0.113.0/24", port="443")
        + rule("not_any", source="203.0.113.5", snot="1", port="443")  # everything except one host
        + rule("lan_rule", interface="lan", source="any", port="")  # not WAN
        + rule("out_rule", direction="out", source="any", port="")  # outbound only
        + rule("off_rule", enabled="0", source="any", port="")
        + rule("block_rule", action="block", source="any", port="")
        + rule("float_rule", interface="", source="any", port="")  # floating: treated as WAN
    )
    assert wan_findings(configscan.review(xml)) == {
        "any_any": "high", "any_port": "medium", "any_named": "medium", "alias_src": "medium",
        "host_port": "info", "host_any": "low", "net_port": "low", "not_any": "medium", "float_rule": "high",
    }


def nat(*, uuid="n1", interface="wan", source="<network>any</network><port></port><not>0</not>",
        dest="<network>wanip</network><port>8082</port><not>0</not>", extra="<pass>pass</pass>",
        disabled="0", nordr="0", descr="fwd"):
    return (f'<rule uuid="{uuid}"><sequence>100</sequence><disabled>{disabled}</disabled><nordr>{nordr}</nordr>'
            f"<interface>{interface}</interface><ipprotocol>inet</ipprotocol><protocol>tcp</protocol>"
            f"<source>{source}</source><destination>{dest}</destination><target>192.168.71.50</target>"
            f"<local-port>http</local-port><log>0</log><descr>{descr}</descr><natreflection></natreflection>"
            f"{extra}<associated-rule-id></associated-rule-id></rule>")


def pf_findings(out):
    return {f["port_forward"]["uuid"]: f["severity"] for f in out["findings"] if f["check"] == "port_forward"}


def test_port_forward_layout_from_the_lab_and_severities():
    xml = config("", extra="<nat><outbound><mode>automatic</mode></outbound>" + (
        nat(uuid="auto")  # layout as read from the lab
        + nat(uuid="registered", extra="<pass>rule</pass>")  # lab: registered rule is not stored either
        + nat(uuid="manual", extra="<pass></pass>")
        + nat(uuid="alias", source="<network>Office_Hosts</network><port></port><not>0</not>")
        + nat(uuid="limited", source="<network>203.0.113.0/24</network><port></port><not>0</not>")
        + nat(uuid="redirect", interface="opt4", dest="<network>opt4ip</network><port>53</port><not>0</not>")
        + nat(uuid="off", disabled="1")
        + nat(uuid="exempt", nordr="1")
    ) + "</nat>")
    out = configscan.review(xml)
    assert pf_findings(out) == {"auto": "high", "registered": "high", "manual": "medium", "alias": "medium", "limited": "low",
                                "redirect": "info"}
    cov = out["coverage"]
    assert cov["port_forwards"] == 8 and cov["outbound_nat"] == {"mode": "automatic", "rules": 0}
    first = next(f for f in out["findings"] if f["port_forward"]["uuid"] == "auto")
    pf = first["port_forward"]
    assert (pf["source"], pf["destination"], pf["destination_port"], pf["target"], pf["local_port"]) == (
        "any", "wanip", "8082", "192.168.71.50", "http")
    assert (pf["protocol"], pf["rule_link"], pf["reflection"], pf["source_not"]) == ("TCP", "auto", "default", False)
    assert "TOPSECRET" not in str(out)


def test_port_forward_older_stored_form_and_negation_and_1to1_counts():
    older = ('<rule><interface>wan</interface><protocol>tcp</protocol><source><any/></source>'
             '<destination><address>203.0.113.1</address><port>2222</port></destination><target>10.0.0.5</target>'
             '<local-port>22</local-port><descr>old</descr><associated-rule-id>nat_abc123</associated-rule-id></rule>')
    negated = nat(uuid="neg", source="<network>203.0.113.5</network><port></port><not>1</not>", extra="<pass>rule</pass>")
    xml = config("", extra=f"<nat>{older}{negated}<onetoone><external>x</external></onetoone>"
                           "<outbound><mode>hybrid</mode><rule><interface>wan</interface></rule></outbound></nat>")
    out = configscan.review(xml)
    forwards = {f["port_forward"]["description"]: f for f in out["findings"] if f["check"] == "port_forward"}
    assert forwards["old"]["severity"] == "medium" and forwards["old"]["port_forward"]["rule_link"] == "linked"
    assert forwards["old"]["port_forward"]["source"] == "any"
    assert forwards["fwd"]["severity"] == "high" and forwards["fwd"]["port_forward"]["source_not"] is True
    assert forwards["fwd"]["port_forward"]["rule_link"] == "registered"
    assert out["coverage"]["one_to_one_nat_rules"] == 1
    assert out["coverage"]["outbound_nat"] == {"mode": "hybrid", "rules": 1}


def iface(**tags):
    return "<interfaces><wan><if>em0</if><ipaddr>dhcp</ipaddr>" + "".join(
        f"<{k}>{v}</{k}>" for k, v in tags.items()) + "</wan><lan><enable>1</enable></lan></interfaces>"


def wan_block_findings(out):
    return {f["check"]: f["severity"] for f in out["findings"] if f["check"].startswith("wan_block")}


def test_wan_blocking_settings_absent_element_means_off():
    # layout as read from the lab: a WAN with neither box ticked has no blockpriv/blockbogons element at all
    out = configscan.review(config("", extra=iface(enable="1")))
    assert wan_block_findings(out) == {"wan_block_bogons": "medium", "wan_block_private": "low"}
    assert out["coverage"]["wan_interface_found"] is True
    only_bogons = configscan.review(config("", extra=iface(enable="1", blockpriv="0", blockbogons="1")))
    assert wan_block_findings(only_bogons) == {"wan_block_private": "low"}
    both = configscan.review(config("", extra=iface(enable="1", blockpriv="1", blockbogons="1")))
    assert wan_block_findings(both) == {}
    finding = out["findings"][0]
    assert finding["interface"] == {"identifier": "wan", "block_private": False, "block_bogons": False}


def test_wan_blocking_skips_disabled_or_missing_wan_and_says_so():
    disabled = configscan.review(config("", extra=iface(enable="0")))
    assert wan_block_findings(disabled) == {} and disabled["coverage"]["wan_interface_found"] is False
    no_enable = configscan.review(config("", extra=iface()))
    assert wan_block_findings(no_enable) == {} and no_enable["coverage"]["wan_interface_found"] is False
    none_at_all = configscan.review(config("", extra="<interfaces><lan><enable>1</enable></lan></interfaces>"))
    assert wan_block_findings(none_at_all) == {} and none_at_all["coverage"]["wan_interface_found"] is False
