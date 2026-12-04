import json
from pathlib import Path

from fastapi.testclient import TestClient

from fwpolicy.app import create_app

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "policy_example.json"


def client():
    return TestClient(create_app())


def test_headers_and_index():
    c = client()
    r = c.get("/")
    assert r.status_code == 200 and "Firewall Policy Analyser" in r.text
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in r.headers["content-security-policy"]


def test_import_sample_then_findings_and_policy():
    c = client()
    r = c.post("/api/policy/import", content=SAMPLE.read_bytes())
    assert r.status_code == 200 and r.json()["imported_rules"] == 12
    a = c.get("/api/analysis").json()
    assert a["counts"]["critical"] == 1
    assert len(c.get("/api/policy").json()["rules"]) == 12


def test_import_rejects_bad_and_oversize():
    c = client()
    assert c.post("/api/policy/import", content=b"{bad").status_code == 400
    assert c.post("/api/policy/import", content=json.dumps({"rules": [{"id": "x", "action": "maybe"}]}).encode()).status_code == 400
    assert c.post("/api/policy/import", content=b"{" + b" " * (512 * 1024) + b"}").status_code == 413


def test_check_whatif_on_sample():
    c = client()
    c.post("/api/policy/import", content=SAMPLE.read_bytes())
    r = c.post("/api/check", json={"proto": "tcp", "src": "10.10.5.5", "dst": "10.20.0.10", "dport": 443}).json()
    assert r == {"decision": "allow", "rule": "R01", "implicit": False}
    r = c.post("/api/check", json={"proto": "tcp", "src": "198.51.100.7", "dst": "10.20.0.10", "dport": 443}).json()
    assert r["rule"] == "R03" and r["decision"] == "deny"


def test_check_validation():
    c = client()
    assert c.post("/api/check", json={"proto": "gre", "src": "10.0.0.1", "dst": "10.0.0.2"}).status_code == 400
    assert c.post("/api/check", json={"proto": "tcp", "src": "10.0.0.1", "dst": "10.0.0.2"}).status_code == 400
    assert c.post("/api/check", json={"proto": "tcp", "src": "10.0.0.1", "dst": "10.0.0.2", "dport": 70000}).status_code == 422
    assert c.post("/api/check", json={"proto": "tcp", "src": "x" * 50, "dst": "10.0.0.2", "dport": 1}).status_code == 422


def test_export_and_sample_endpoints():
    c = client()
    assert c.get("/api/sample").json()["rules"][0]["id"] == "R01"
    c.post("/api/policy/import", content=SAMPLE.read_bytes())
    r = c.get("/api/export")
    assert 'attachment; filename="policy.json"' in r.headers["content-disposition"]
    assert len(r.json()["rules"]) == 12
