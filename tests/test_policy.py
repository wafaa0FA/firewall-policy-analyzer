import json
from pathlib import Path

import pytest

from fwpolicy.analysis import analyse
from fwpolicy.rules import Packet, PolicyError, evaluate, parse

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "policy_example.json"


def rule(rid, action, **kw):
    return {"id": rid, "action": action, **kw}


def policy(*rules):
    return parse({"rules": list(rules)})


def kinds(findings, kind):
    return [f for f in findings if f["kind"] == kind]


def test_sample_parses_and_has_expected_planted_findings():
    rules = parse(json.loads(SAMPLE.read_text(encoding="utf-8")))
    a = analyse(rules)
    found = {(f["kind"], tuple(f["rules"])) for f in a["findings"]}
    assert ("any_any_allow", ("R09",)) in found
    assert ("admin_exposed", ("R05",)) in found
    assert ("shadowed_conflict", ("R09", "R10")) in found      # ICMP deny is dead behind legacy allow-all
    assert ("redundant", ("R01", "R02")) in found              # duplicate copied during migration
    assert ("overlap_conflict", ("R01", "R03")) in found       # allow then deny for the same web server
    assert ("disabled_rule", ("R11",)) in found
    assert a["counts"]["critical"] == 1


def test_first_match_wins_and_implicit_default_deny():
    rules = policy(rule("A", "allow", proto="tcp", src="10.0.0.0/8", dport="443"),
                   rule("B", "deny", proto="tcp", dport="443"))
    assert evaluate(rules, Packet("tcp", "10.1.2.3", "192.0.2.1", 443)) == {"decision": "allow", "rule": "A", "implicit": False}
    assert evaluate(rules, Packet("tcp", "203.0.113.9", "192.0.2.1", 443))["rule"] == "B"
    assert evaluate(rules, Packet("udp", "10.1.2.3", "192.0.2.1", 53)) == {"decision": "deny", "rule": None, "implicit": True}


def test_disabled_rule_never_matches():
    rules = policy(rule("A", "allow", enabled=False), rule("B", "deny"))
    assert evaluate(rules, Packet("icmp", "10.0.0.1", "10.0.0.2"))["rule"] == "B"


def test_port_range_and_icmp_rules():
    rules = policy(rule("A", "allow", proto="tcp", dport="1000-2000"), rule("B", "allow", proto="icmp"))
    assert evaluate(rules, Packet("tcp", "10.0.0.1", "10.0.0.2", 1500))["rule"] == "A"
    assert evaluate(rules, Packet("tcp", "10.0.0.1", "10.0.0.2", 2001))["implicit"] is True
    assert evaluate(rules, Packet("icmp", "10.0.0.1", "10.0.0.2"))["rule"] == "B"


def test_shadowed_by_broader_earlier_rule_with_different_action_is_high():
    rules = policy(rule("A", "deny", proto="any", src="10.0.0.0/8"),
                   rule("B", "allow", proto="tcp", src="10.1.0.0/16", dport="22"))
    a = analyse(rules)
    hits = kinds(a["findings"], "shadowed_conflict")
    assert len(hits) == 1 and hits[0]["severity"] == "high" and hits[0]["rules"] == ["A", "B"]


def test_same_action_shadow_is_redundant_low():
    rules = policy(rule("A", "allow", proto="tcp", dport="443"), rule("B", "allow", proto="tcp", src="10.0.0.0/8", dport="443"))
    f = kinds(analyse(rules)["findings"], "redundant")
    assert f and f[0]["severity"] == "low"


def test_catch_all_final_deny_is_not_reported_as_overlap():
    rules = policy(rule("A", "allow", proto="tcp", dport="443"), rule("Z", "deny"))
    assert kinds(analyse(rules)["findings"], "overlap_conflict") == []
    assert kinds(analyse(rules)["findings"], "no_explicit_default_deny") == []


def test_missing_default_deny_reported():
    f = kinds(analyse(policy(rule("A", "allow", proto="tcp", dport="443")))["findings"], "no_explicit_default_deny")
    assert len(f) == 1 and f[0]["severity"] == "low"


def test_admin_port_from_any_source_flagged_only_for_tcp_or_any():
    rules = policy(rule("A", "allow", proto="tcp", dport="3389"), rule("B", "allow", proto="udp", dport="3389"))
    f = kinds(analyse(rules)["findings"], "admin_exposed")
    assert [x["rules"] for x in f] == [["A"]]


def test_admin_port_from_restricted_source_not_flagged():
    rules = policy(rule("A", "allow", proto="tcp", src="10.9.9.0/24", dport="22"))
    assert kinds(analyse(rules)["findings"], "admin_exposed") == []


def test_finding_ids_are_stable_and_sorted_by_severity():
    a = analyse(parse(json.loads(SAMPLE.read_text(encoding="utf-8"))))
    order = [f["severity"] for f in a["findings"]]
    ranks = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    assert order == sorted(order, key=lambda s: ranks[s])
    assert a["findings"][0]["id"] == "FP-001"


@pytest.mark.parametrize("bad", [
    {"rules": [{"id": "A", "action": "permit"}]},
    {"rules": [{"id": "A", "action": "allow", "proto": "gre"}]},
    {"rules": [{"id": "A", "action": "allow", "src": "10.0.0.1/33"}]},
    {"rules": [{"id": "A", "action": "allow", "src": "2001:db8::/32"}]},
    {"rules": [{"id": "A", "action": "allow", "proto": "tcp", "dport": "70000"}]},
    {"rules": [{"id": "A", "action": "allow", "proto": "tcp", "dport": "200-100"}]},
    {"rules": [{"id": "A", "action": "allow", "proto": "icmp", "dport": "80"}]},
    {"rules": [{"id": "A", "action": "allow"}, {"id": "A", "action": "deny"}]},
    {"rules": [{"action": "allow"}]},
    {"rules": "nope"},
    {"nothing": []},
])
def test_invalid_policies_rejected(bad):
    with pytest.raises(PolicyError):
        parse(bad)


def test_rule_limit(monkeypatch):
    import fwpolicy.rules as r
    monkeypatch.setattr(r, "MAX_RULES", 2)
    with pytest.raises(PolicyError):
        parse({"rules": [{"id": str(i), "action": "allow"} for i in range(3)]})


def test_check_packet_validation():
    rules = policy(rule("A", "allow"))
    with pytest.raises(PolicyError):
        evaluate(rules, Packet("tcp", "10.0.0.1", "10.0.0.2", None))
    with pytest.raises(PolicyError):
        evaluate(rules, Packet("gre", "10.0.0.1", "10.0.0.2"))
    with pytest.raises(PolicyError):
        evaluate(rules, Packet("icmp", "::1", "10.0.0.2"))
