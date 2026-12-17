using System.Text.Json;
using System.Text.RegularExpressions;
using ApiShield.Http;
using ApiShield.Model;
using ApiShield.Remediation;

namespace ApiShield.Checks;

/// <summary>
/// API3: respostas com campos sensíveis (hash de senha, segredo, token, cartão).
/// Faz uma leitura autenticada de cada rota e também olha tudo o que as outras
/// verificações já receberam.
/// </summary>
public sealed partial class SensitiveDataCheck : IScanCheck
{
    public string Name => "Exposição de dados sensíveis";

    [GeneratedRegex(@"^(password|passwd|pwd|password_?hash|hash|salt|secret|client_?secret|api_?key|private_?key|" +
                    @"access_?token|refresh_?token|ssn|cpf|card_?number|credit_?card|cvv|pin)$", RegexOptions.IgnoreCase)]
    private static partial Regex SensitiveKey();

    public async Task<IReadOnlyList<Finding>> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        foreach (var e in ctx.Readable)
        {
            var path = ctx.BuildPath(e);
            if (path is not null)
                await ctx.Http.SendAsync(e.Method, path, e.RequiresAuth ? ctx.Options.TokenA : null, ct: ct);
        }

        var findings = new List<Finding>();
        var seen = new HashSet<string>();
        foreach (var ex in ctx.Http.History.Where(h => h.Ok && h.Method == "GET"))
        {
            var keys = SensitiveKeys(ex.Body).ToList();
            if (keys.Count == 0) continue;
            var endpoint = MatchEndpoint(ctx.Spec, ex);
            if (!seen.Add(endpoint)) continue;
            findings.Add(new Finding
            {
                RuleId = "API3-EXCESSIVE-DATA",
                Title = "Resposta expõe campos sensíveis",
                Severity = Severity.High,
                Category = Owasp.Api3,
                Cwe = 213,
                Endpoint = endpoint,
                Description = $"A resposta traz {string.Join(", ", keys.Distinct())}. O cliente não precisa desses dados, " +
                              "e eles ficam visíveis para qualquer um que inspecione o tráfego.",
                Evidence = ex.Summary(200),
                Remediation = Fixes.ExcessiveData,
            });
        }
        return findings;
    }

    internal static IEnumerable<string> SensitiveKeys(string body)
    {
        JsonDocument doc;
        try { doc = JsonDocument.Parse(body); }
        catch (JsonException) { yield break; }
        using (doc)
        {
            var stack = new Stack<JsonElement>([doc.RootElement]);
            var visited = 0;
            while (stack.Count > 0 && visited++ < 5000)
            {
                var el = stack.Pop();
                if (el.ValueKind == JsonValueKind.Object)
                {
                    foreach (var p in el.EnumerateObject())
                    {
                        if (SensitiveKey().IsMatch(p.Name) && p.Value.ValueKind != JsonValueKind.Null) yield return p.Name;
                        stack.Push(p.Value);
                    }
                }
                else if (el.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in el.EnumerateArray().Take(50)) stack.Push(item);
                }
            }
        }
    }

    internal static string MatchEndpoint(ApiSpec spec, Exchange ex)
    {
        var path = ex.Url.Split('?')[0];
        foreach (var e in spec.Endpoints.Where(e => e.Method == ex.Method))
        {
            var pattern = "^" + Regex.Replace(Regex.Escape(e.Path), @"\\\{[^}]+}", "[^/]+") + "$";
            if (Regex.IsMatch(path, pattern)) return e.Key;
        }
        return $"{ex.Method} {path}";
    }
}

/// <summary>API4: limite de taxa e teto de paginação.</summary>
public sealed class ResourceConsumptionCheck : IScanCheck
{
    public string Name => "Consumo de recursos";

    private static readonly string[] PageParams = ["limit", "size", "pageSize", "page_size", "per_page", "perPage", "top", "count"];

    public async Task<IReadOnlyList<Finding>> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var n = ctx.Options.RateLimitProbe;
        var target = ctx.Readable.FirstOrDefault(e => !e.RequiresAuth && !e.PathParameters.Any())
                     ?? ctx.Readable.FirstOrDefault(e => !e.PathParameters.Any());
        if (n > 0 && target is not null)
        {
            var token = target.RequiresAuth ? ctx.Options.TokenA : null;
            Exchange? last = null;
            var limited = false;
            for (var i = 0; i < n && !limited; i++)
            {
                last = await ctx.Http.SendAsync(target.Method, target.Path, token, ct: ct);
                limited = last.Status == 429 || HasRateLimitHeaders(last);
            }
            if (!limited && last is not null)
            {
                findings.Add(new Finding
                {
                    RuleId = "API4-NO-RATE-LIMIT",
                    Title = "Sem limite de taxa",
                    Severity = Severity.Medium,
                    Category = Owasp.Api4,
                    Cwe = 770,
                    Endpoint = target.Key,
                    Description = $"{n} requisições seguidas foram atendidas sem 429 e sem cabeçalhos RateLimit. " +
                                  "A API fica exposta a abuso, raspagem de dados e força bruta.",
                    Evidence = last.Summary(80),
                    Remediation = Fixes.RateLimit,
                });
            }
        }
        else if (n > 0)
        {
            ctx.Notes.Add("Limite de taxa não testado: nenhuma rota GET sem parâmetro de caminho.");
        }

        foreach (var e in ctx.Readable)
        {
            var page = e.QueryParameters.FirstOrDefault(p => PageParams.Contains(p.Name, StringComparer.OrdinalIgnoreCase));
            var path = ctx.BuildPath(e);
            if (page is null || path is null) continue;
            var r = await ctx.Http.SendAsync(e.Method, $"{path}?{page.Name}=100000", e.RequiresAuth ? ctx.Options.TokenA : null, ct: ct);
            var items = CountItems(r.Body);
            if (r.Ok && items > 1000)
            {
                findings.Add(new Finding
                {
                    RuleId = "API4-UNBOUNDED-PAGE",
                    Title = "Paginação sem teto",
                    Severity = Severity.Medium,
                    Category = Owasp.Api4,
                    Cwe = 770,
                    Endpoint = e.Key,
                    Description = $"Pedindo {page.Name}=100000 a API devolveu {items} itens de uma vez. Uma única chamada pode " +
                                  "esgotar memória e banco.",
                    Evidence = $"{r.Method} {r.Url} -> {r.Status}, {items} itens, {r.Body.Length} bytes",
                    Remediation = Fixes.Pagination,
                });
            }
        }
        return findings;
    }

    private static bool HasRateLimitHeaders(Exchange e) =>
        e.Headers.Keys.Any(k => k.StartsWith("ratelimit", StringComparison.Ordinal) || k.StartsWith("x-ratelimit", StringComparison.Ordinal)
                                || k == "retry-after");

    internal static int CountItems(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Array) return root.GetArrayLength();
            if (root.ValueKind == JsonValueKind.Object)
            {
                foreach (var p in root.EnumerateObject())
                    if (p.Value.ValueKind == JsonValueKind.Array) return p.Value.GetArrayLength();
            }
        }
        catch (JsonException) { }
        return 0;
    }
}

/// <summary>API7: superfície de SSRF, só pelo contrato (não envia URL nenhuma).</summary>
public sealed class SsrfSurfaceCheck : IScanCheck
{
    public string Name => "Superfície de SSRF";

    private static readonly Regex UrlLike = new(@"^(url|uri|link|callback(_?url)?|webhook(_?url)?|redirect(_?uri|_?url)?|target|dest(ination)?|image_?url|feed)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public Task<IReadOnlyList<Finding>> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var findings = ctx.Spec.Endpoints
            .Select(e => (e, fields: e.BodyProperties.Concat(e.QueryParameters.Select(p => p.Name)).Where(f => UrlLike.IsMatch(f)).ToList()))
            .Where(x => x.fields.Count > 0)
            .Select(x => new Finding
            {
                RuleId = "API7-SSRF-SURFACE",
                Title = "Entrada de URL que o servidor pode acessar",
                Severity = Severity.Info,
                Category = Owasp.Api7,
                Cwe = 918,
                Endpoint = x.e.Key,
                Description = $"O campo {string.Join(", ", x.fields)} recebe uma URL. Se o servidor buscar esse endereço, " +
                              "ele precisa de lista de destinos permitidos. Revisão manual recomendada; o scanner não faz requisições de SSRF.",
                Remediation = Fixes.Ssrf,
            })
            .ToList();
        return Task.FromResult<IReadOnlyList<Finding>>(findings);
    }
}
