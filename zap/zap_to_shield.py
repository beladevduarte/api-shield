#!/usr/bin/env python3
"""Converte o relatório JSON do OWASP ZAP para o formato de achados do API Shield.

O ZAP cobre o que o API Shield não faz (injeção, XSS refletido, centenas de
regras passivas); o API Shield cobre o que o ZAP não entende sem contexto
(BOLA com dois usuários, BFLA, mass assignment, JWT). Este script é a ponte:

    python zap_to_shield.py zap-report.json > zap-findings.json
    api-shield merge --report reports/report.json --findings zap-findings.json

Achados com confiança "falso positivo" (0) são descartados e cada regra do ZAP
vira um achado por rota, sem repetir a mesma rota com ids diferentes.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from typing import Any
from urllib.parse import urlsplit

SEVERITY = {0: "Info", 1: "Low", 2: "Medium", 3: "High"}

API2 = "API2:2023 Broken Authentication"
API3 = "API3:2023 Broken Object Property Level Authorization"
API8 = "API8:2023 Security Misconfiguration"
API9 = "API9:2023 Improper Inventory Management"

# Regras do ZAP agrupadas pela categoria do OWASP API Top 10 2023.
# O que não está aqui (injeções, XSS) cai em API8: na edição 2023 a injeção
# deixou de ser categoria própria e entra como falha de configuração/validação.
CATEGORY_BY_PLUGIN: dict[int, str] = {
    10010: API2, 10011: API2, 10054: API2, 10105: API2, 10112: API2, 3: API2,
    10024: API3, 10062: API3, 10023: API3, 10027: API3,
    10045: API9, 40035: API9, 10095: API9, 40034: API9,
}

TAG = re.compile(r"<[^>]+>")
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
NUMERIC_SEGMENT = re.compile(rf"/(\d+|{UUID})(?=/|$)", re.IGNORECASE)


def clean(text: str) -> str:
    """Tira as tags HTML que o ZAP coloca nas descrições."""
    return re.sub(r"\s+", " ", html.unescape(TAG.sub(" ", text or ""))).strip()


def endpoint(method: str, uri: str) -> str:
    """GET https://api/x/42?a=1 -> GET /x/{id}"""
    path = urlsplit(uri).path or "/"
    return f"{method.upper()} {NUMERIC_SEGMENT.sub('/{id}', path)}"


def convert(report: dict[str, Any]) -> list[dict[str, Any]]:
    findings: dict[tuple[str, str], dict[str, Any]] = {}
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            if str(alert.get("confidence", "1")) == "0":
                continue
            plugin = int(alert.get("pluginid", 0))
            rule_id = f"ZAP-{alert.get('alertRef') or plugin}"
            cwe = int(alert.get("cweid") or 0) or None
            for inst in alert.get("instances", []) or [{"uri": site.get("@name", ""), "method": "GET"}]:
                key = (rule_id, endpoint(inst.get("method", "GET"), inst.get("uri", "")))
                if key in findings:
                    continue
                evidence = "\n".join(filter(None, [
                    f"{inst.get('method', 'GET')} {inst.get('uri', '')}",
                    f"parâmetro: {inst['param']}" if inst.get("param") else "",
                    f"evidência: {inst['evidence']}" if inst.get("evidence") else "",
                ]))
                findings[key] = {
                    "ruleId": rule_id,
                    "title": alert.get("name") or alert.get("alert", "Alerta do ZAP"),
                    "severity": SEVERITY.get(int(alert.get("riskcode", 0)), "Info"),
                    "category": CATEGORY_BY_PLUGIN.get(plugin, API8),
                    "cwe": cwe,
                    "endpoint": key[1],
                    "description": clean(alert.get("desc", "")),
                    "evidence": evidence,
                    "remediation": clean(alert.get("solution", "")),
                    "source": "zap",
                }
    order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    return sorted(findings.values(), key=lambda f: (order[f["severity"]], f["ruleId"], f["endpoint"]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("report", help="relatório JSON do ZAP (-J no zap-api-scan.py)")
    parser.add_argument("-o", "--output", help="arquivo de saída (padrão: stdout)")
    args = parser.parse_args(argv)
    with open(args.report, encoding="utf-8") as fh:
        findings = convert(json.load(fh))
    out = json.dumps(findings, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
    else:
        sys.stdout.write(out + "\n")
    print(f"{len(findings)} achados convertidos", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
