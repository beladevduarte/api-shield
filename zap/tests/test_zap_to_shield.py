import json
from pathlib import Path

from zap_to_shield import clean, convert, endpoint, main

FIXTURE = Path(__file__).parent / "fixtures" / "zap-report.json"


def load():
    return convert(json.loads(FIXTURE.read_text(encoding="utf-8")))


def test_endpoint_normalizes_ids_and_query():
    assert endpoint("get", "http://bank:8080/api/accounts/101?sort=x") == "GET /api/accounts/{id}"
    assert endpoint("GET", "http://h/u/0c9a7f42-1b6c-4d39-9a3e-4b8f1d2c7e10/token") == "GET /u/{id}/token"
    assert endpoint("POST", "http://h") == "POST /"


def test_clean_strips_html():
    assert clean("<p>Header &quot;X&quot; missing.</p>") == 'Header "X" missing.'


def test_drops_false_positives_and_dedupes_by_route():
    findings = load()
    ids = [(f["ruleId"], f["endpoint"]) for f in findings]
    assert ("ZAP-10096", "GET /api/products") not in ids  # confiança 0
    assert ids.count(("ZAP-40018", "GET /api/accounts/{id}")) == 1  # 101 e 102 viram a mesma rota
    assert len(findings) == 3


def test_maps_severity_category_and_cwe():
    by_rule = {f["ruleId"]: f for f in load()}
    sqli = by_rule["ZAP-40018"]
    assert sqli["severity"] == "High"
    assert sqli["cwe"] == 89
    assert sqli["category"].startswith("API8")
    assert "parâmetro: sort" in sqli["evidence"]
    assert sqli["remediation"] == "Use prepared statements."
    assert by_rule["ZAP-10024"]["category"].startswith("API3")
    assert all(f["source"] == "zap" for f in by_rule.values())


def test_high_first():
    assert load()[0]["severity"] == "High"


def test_cli_writes_output(tmp_path):
    out = tmp_path / "zap-findings.json"
    assert main([str(FIXTURE), "-o", str(out)]) == 0
    assert len(json.loads(out.read_text(encoding="utf-8"))) == 3
