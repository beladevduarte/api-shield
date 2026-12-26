using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ApiShield.Model;

namespace ApiShield.Reporting;

public static class Reports
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    public static string ToJson(ScanReport report) => JsonSerializer.Serialize(report, Json);

    public static ScanReport FromJson(string json) =>
        JsonSerializer.Deserialize<ScanReport>(json, Json) ?? throw new InvalidDataException("relatório vazio");

    /// <summary>Junta achados de outras fontes (OWASP ZAP) no relatório do scan.</summary>
    public static ScanReport Merge(ScanReport report, IEnumerable<Finding> extra) => report with
    {
        Findings = report.Findings.Concat(extra)
            .GroupBy(f => (f.RuleId, f.Endpoint)).Select(g => g.First())
            .OrderByDescending(f => f.Severity).ThenBy(f => f.RuleId, StringComparer.Ordinal).ToList(),
    };

    /// <summary>SARIF 2.1.0, o formato que o GitHub Code Scanning importa.</summary>
    public static string ToSarif(ScanReport report, string specPath = "openapi.json")
    {
        var rules = report.Findings.GroupBy(f => f.RuleId).Select(g =>
        {
            var f = g.First();
            var rule = new JsonObject
            {
                ["id"] = f.RuleId,
                ["name"] = f.RuleId.Replace("-", ""),
                ["shortDescription"] = new JsonObject { ["text"] = f.Title },
                ["fullDescription"] = new JsonObject { ["text"] = f.Description },
                ["helpUri"] = Owasp.Link(f.Category),
                ["help"] = new JsonObject { ["text"] = f.Remediation, ["markdown"] = f.Remediation },
                ["properties"] = new JsonObject
                {
                    ["tags"] = new JsonArray("security", f.Category[..4], f.Cwe is int c ? $"external/cwe/cwe-{c}" : "api"),
                    ["security-severity"] = SecuritySeverity(f.Severity),
                },
            };
            return rule;
        }).ToArray<JsonNode?>();

        var results = report.Findings.Select(f => (JsonNode?)new JsonObject
        {
            ["ruleId"] = f.RuleId,
            ["level"] = f.Severity switch { Severity.Critical or Severity.High => "error", Severity.Medium => "warning", _ => "note" },
            ["message"] = new JsonObject { ["text"] = $"{f.Title} em {f.Endpoint}. {f.Description}" },
            ["locations"] = new JsonArray(new JsonObject
            {
                ["physicalLocation"] = new JsonObject
                {
                    ["artifactLocation"] = new JsonObject { ["uri"] = specPath },
                    ["region"] = new JsonObject { ["startLine"] = 1 },
                },
                ["logicalLocations"] = new JsonArray(new JsonObject { ["name"] = f.Endpoint, ["kind"] = "function" }),
            }),
            ["partialFingerprints"] = new JsonObject { ["apiShield/v1"] = $"{f.RuleId}|{f.Endpoint}" },
        }).ToArray();

        var sarif = new JsonObject
        {
            ["$schema"] = "https://json.schemastore.org/sarif-2.1.0.json",
            ["version"] = "2.1.0",
            ["runs"] = new JsonArray(new JsonObject
            {
                ["tool"] = new JsonObject
                {
                    ["driver"] = new JsonObject
                    {
                        ["name"] = "API Shield",
                        ["informationUri"] = "https://github.com/beladevduarte/api-shield",
                        ["semanticVersion"] = "1.0.0",
                        ["rules"] = new JsonArray(rules),
                    },
                },
                ["results"] = new JsonArray(results),
            }),
        };
        return sarif.ToJsonString(Json);
    }

    private static string SecuritySeverity(Severity s) => s switch
    {
        Severity.Critical => "9.5",
        Severity.High => "8.0",
        Severity.Medium => "5.5",
        Severity.Low => "3.0",
        _ => "0.0",
    };

    public static string ToMarkdown(ScanReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Relatório API Shield · nota {r.Grade}");
        sb.AppendLine();
        sb.AppendLine($"Alvo: `{r.Target}` · {r.Endpoints} rotas · {r.Requests} requisições · {r.StartedAt:yyyy-MM-dd HH:mm} UTC");
        sb.AppendLine();
        sb.AppendLine("| Crítica | Alta | Média | Baixa | Info |");
        sb.AppendLine("|---|---|---|---|---|");
        sb.AppendLine($"| {r.Count(Severity.Critical)} | {r.Count(Severity.High)} | {r.Count(Severity.Medium)} | {r.Count(Severity.Low)} | {r.Count(Severity.Info)} |");
        sb.AppendLine();
        foreach (var f in r.Findings)
        {
            sb.AppendLine($"## [{Label(f.Severity)}] {f.Title}");
            sb.AppendLine();
            sb.AppendLine($"- **Rota:** `{f.Endpoint}`");
            sb.AppendLine($"- **Categoria:** [{f.Category}]({Owasp.Link(f.Category)})" + (f.Cwe is int c ? $" · CWE-{c}" : ""));
            sb.AppendLine($"- **Regra:** `{f.RuleId}` ({f.Source})");
            sb.AppendLine();
            sb.AppendLine(f.Description);
            if (f.Evidence.Length > 0)
            {
                sb.AppendLine();
                sb.AppendLine("```");
                sb.AppendLine(f.Evidence);
                sb.AppendLine("```");
            }
            if (f.Remediation.Length > 0)
            {
                sb.AppendLine();
                sb.AppendLine($"**Como corrigir:** {f.Remediation}");
            }
            sb.AppendLine();
        }
        if (r.Inconclusive.Count > 0)
        {
            sb.AppendLine("## Não foi possível concluir");
            sb.AppendLine();
            foreach (var n in r.Inconclusive) sb.AppendLine($"- {n}");
            sb.AppendLine();
        }
        if (r.Notes.Count > 0)
        {
            sb.AppendLine("## Observações do scan");
            sb.AppendLine();
            foreach (var n in r.Notes) sb.AppendLine($"- {n}");
        }
        return sb.ToString();
    }

    public static string ToHtml(ScanReport r)
    {
        static string E(string s) => WebUtility.HtmlEncode(s);
        var sb = new StringBuilder();
        sb.Append($$"""
            <!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>API Shield · {{E(r.Target)}}</title>
            <style>
            body{font:15px/1.55 system-ui,sans-serif;margin:0;background:#f6f5f1;color:#1d1d1b}
            main{max-width:980px;margin:0 auto;padding:40px 24px}
            header{display:flex;gap:28px;align-items:center;border-bottom:2px solid #1d1d1b;padding-bottom:20px}
            .grade{font:700 64px/1 Georgia,serif;width:96px;height:96px;display:grid;place-items:center;border:3px solid currentColor}
            .g-A,.g-B{color:#2f6b3a}.g-C{color:#9a6a00}.g-D,.g-F{color:#a3261b}
            h1{font:600 26px Georgia,serif;margin:0 0 4px}
            .meta{color:#5d5b55;font-size:13px}
            .counts{display:flex;gap:18px;margin:22px 0 30px;font-variant-numeric:tabular-nums}
            .counts div{border-left:4px solid var(--c);padding-left:10px}.counts b{display:block;font-size:24px}
            article{background:#fff;border:1px solid #dedcd5;border-left:5px solid var(--c);padding:18px 22px;margin-bottom:14px}
            article h2{font-size:17px;margin:0 0 6px}
            .tag{font:12px ui-monospace,monospace;background:#efede6;padding:2px 6px;margin-right:6px}
            pre{background:#1d1d1b;color:#eae7dd;padding:12px;overflow:auto;font-size:12.5px;white-space:pre-wrap}
            .fix{background:#eef4ec;padding:10px 12px;border-left:3px solid #2f6b3a}
            .critical{--c:#7d1d14}.high{--c:#c2402f}.medium{--c:#c98a00}.low{--c:#4f7cac}.info{--c:#8a8780}
            </style></head><body><main>
            <header><div class="grade g-{{r.Grade}}">{{r.Grade}}</div><div>
            <h1>Relatório de segurança da API</h1>
            <div class="meta">{{E(r.Target)}} · {{r.Endpoints}} rotas · {{r.Requests}} requisições · {{r.StartedAt:dd/MM/yyyy HH:mm}} UTC</div>
            <div class="meta">Referência: OWASP API Security Top 10 (2023)</div></div></header>
            <section class="counts">
            """);
        foreach (var s in new[] { Severity.Critical, Severity.High, Severity.Medium, Severity.Low, Severity.Info })
            sb.Append($"<div class=\"{s.ToString().ToLowerInvariant()}\"><b>{r.Count(s)}</b>{Label(s)}</div>");
        sb.Append("</section>");
        foreach (var f in r.Findings)
        {
            sb.Append($"<article class=\"{f.Severity.ToString().ToLowerInvariant()}\"><h2>{E(f.Title)}</h2><p>");
            sb.Append($"<span class=\"tag\">{Label(f.Severity)}</span><span class=\"tag\">{E(f.Endpoint)}</span>");
            sb.Append($"<a class=\"tag\" href=\"{Owasp.Link(f.Category)}\">{E(f.Category[..4])}</a>");
            if (f.Cwe is int c) sb.Append($"<a class=\"tag\" href=\"https://cwe.mitre.org/data/definitions/{c}.html\">CWE-{c}</a>");
            sb.Append($"<span class=\"tag\">{E(f.RuleId)}</span></p><p>{E(f.Description)}</p>");
            if (f.Evidence.Length > 0) sb.Append($"<pre>{E(f.Evidence)}</pre>");
            if (f.Remediation.Length > 0) sb.Append($"<p class=\"fix\"><b>Como corrigir.</b> {E(f.Remediation)}</p>");
            sb.Append("</article>");
        }
        if (r.Inconclusive.Count > 0)
            sb.Append("<h2>Não foi possível concluir</h2><ul>").Append(string.Concat(r.Inconclusive.Select(n => $"<li>{E(n)}</li>"))).Append("</ul>");
        if (r.Notes.Count > 0)
            sb.Append("<h2>Observações</h2><ul>").Append(string.Concat(r.Notes.Select(n => $"<li>{E(n)}</li>"))).Append("</ul>");
        sb.Append("</main></body></html>");
        return sb.ToString();
    }

    public static string Label(Severity s) => s switch
    {
        Severity.Critical => "Crítica",
        Severity.High => "Alta",
        Severity.Medium => "Média",
        Severity.Low => "Baixa",
        _ => "Info",
    };
}
