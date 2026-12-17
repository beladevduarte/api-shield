using System.Text.RegularExpressions;
using ApiShield.Http;
using ApiShield.Model;
using ApiShield.Remediation;

namespace ApiShield.Checks;

/// <summary>API8: CORS permissivo.</summary>
public sealed class CorsCheck : IScanCheck
{
    public string Name => "CORS";
    internal const string ProbeOrigin = "https://api-shield-probe.example";

    public async Task<IReadOnlyList<Finding>> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var e = ctx.Readable.FirstOrDefault(x => x.RequiresAuth && ctx.BuildPath(x) is not null)
                ?? ctx.Readable.FirstOrDefault(x => ctx.BuildPath(x) is not null);
        if (e is null) return [];
        var r = await ctx.Http.SendAsync(e.Method, ctx.BuildPath(e)!, e.RequiresAuth ? ctx.Options.TokenA : null,
            headers: new Dictionary<string, string> { ["Origin"] = ProbeOrigin }, ct: ct);
        var allow = r.Header("access-control-allow-origin");
        var creds = r.Header("access-control-allow-credentials").Equals("true", StringComparison.OrdinalIgnoreCase);
        if (allow == ProbeOrigin || allow == "null")
        {
            return [new Finding
            {
                RuleId = "API8-CORS-REFLECT",
                Title = creds ? "CORS reflete qualquer origem com credenciais" : "CORS reflete qualquer origem",
                Severity = creds ? Severity.High : Severity.Medium,
                Category = Owasp.Api8,
                Cwe = 942,
                Endpoint = "*",
                Description = "A API devolveu a origem do atacante em Access-Control-Allow-Origin" +
                              (creds ? " e permite credenciais: um site malicioso lê dados do usuário logado." : "."),
                Evidence = $"Origin: {ProbeOrigin}\nAccess-Control-Allow-Origin: {allow}\nAccess-Control-Allow-Credentials: {r.Header("access-control-allow-credentials")}",
                Remediation = Fixes.Cors,
            }];
        }
        if (allow == "*" && e.RequiresAuth)
        {
            return [new Finding
            {
                RuleId = "API8-CORS-WILDCARD", Title = "CORS com origem coringa em rota autenticada", Severity = Severity.Low,
                Category = Owasp.Api8, Cwe = 942, Endpoint = e.Key,
                Description = "Rota autenticada liberada para qualquer origem. Sem credenciais o risco é menor, mas a política deveria ser explícita.",
                Evidence = $"Access-Control-Allow-Origin: {allow}", Remediation = Fixes.Cors,
            }];
        }
        return [];
    }
}

/// <summary>API8: erros com stack trace, versão de framework ou SQL.</summary>
public sealed partial class VerboseErrorCheck : IScanCheck
{
    public string Name => "Mensagens de erro detalhadas";

    [GeneratedRegex(@"(\s+at [A-Za-z_][\w.<>`]+\(.*\) in .+:line \d+|\s+at [A-Za-z_][\w.<>`]+\.[\w<>]+\(|Traceback \(most recent call last\)|" +
                    @"System\.[A-Za-z.]+Exception|java\.lang\.\w+Exception|SQLSTATE\[|ORA-\d{5}|PG::\w+Error|" +
                    @"Microsoft\.AspNetCore\.Diagnostics|DeveloperExceptionPage)")]
    private static partial Regex StackTrace();

    public async Task<IReadOnlyList<Finding>> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        // Força erros de conversão trocando os ids por um valor que não é número.
        foreach (var e in ctx.Readable.Where(e => e.PathParameters.Any()).Take(10))
        {
            var path = ctx.BuildPath(e, _ => "api-shield'\"");
            if (path is not null)
                await ctx.Http.SendAsync(e.Method, path, e.RequiresAuth ? ctx.Options.TokenA : null, ct: ct);
        }

        var hit = ctx.Http.History.FirstOrDefault(h => h.Status >= 400 && StackTrace().IsMatch(h.Body));
        if (hit is null) return [];
        return [new Finding
        {
            RuleId = "API8-VERBOSE-ERROR",
            Title = "Erro expõe stack trace e detalhes internos",
            Severity = Severity.Medium,
            Category = Owasp.Api8,
            Cwe = 209,
            Endpoint = SensitiveDataCheck.MatchEndpoint(ctx.Spec, hit),
            Description = "A resposta de erro traz pilha de chamadas, nomes de classes ou SQL. Isso entrega ao atacante a " +
                          "tecnologia, a estrutura do código e às vezes caminhos e consultas.",
            Evidence = $"{hit.Method} {hit.Url} -> {hit.Status}\n{StackTrace().Match(hit.Body).Value.Trim()}",
            Remediation = Fixes.VerboseErrors,
        }];
    }
}

/// <summary>API8: cabeçalhos de segurança e de identificação do servidor.</summary>
public sealed partial class SecurityHeadersCheck : IScanCheck
{
    public string Name => "Cabeçalhos de segurança";

    [GeneratedRegex(@"\d+\.\d+")]
    private static partial Regex Version();

    public Task<IReadOnlyList<Finding>> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var ok = ctx.Http.History.Where(h => h.Ok).ToList();
        if (ok.Count == 0) return Task.FromResult<IReadOnlyList<Finding>>(findings);
        var sample = ok[0];

        if (ok.Any(h => !h.Header("x-content-type-options").Equals("nosniff", StringComparison.OrdinalIgnoreCase)))
            findings.Add(Make("API8-NOSNIFF", "Falta X-Content-Type-Options: nosniff", Severity.Low, 693, sample,
                "Sem nosniff o navegador pode interpretar uma resposta JSON como HTML ou script."));

        var https = ctx.Http.BaseUri.Scheme == "https";
        if (https && ok.Any(h => h.Header("strict-transport-security").Length == 0))
            findings.Add(Make("API8-HSTS", "Falta Strict-Transport-Security", Severity.Medium, 319, sample,
                "Sem HSTS o primeiro acesso pode ser rebaixado para HTTP por quem está no meio da rede."));

        var authed = ok.FirstOrDefault(h => h.Body.Length > 0 && !h.Header("cache-control").Contains("no-store", StringComparison.OrdinalIgnoreCase)
                                            && ctx.Spec.Endpoints.Any(e => e.RequiresAuth && SensitiveDataCheck.MatchEndpoint(ctx.Spec, h) == e.Key));
        if (authed is not null)
            findings.Add(Make("API8-CACHE", "Resposta autenticada pode ficar em cache", Severity.Low, 525, authed,
                "Respostas com dados do usuário sem Cache-Control: no-store podem ficar gravadas em proxies e no navegador."));

        var banner = new[] { "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version" }
            .Select(h => (h, v: sample.Header(h))).Where(x => x.v.Length > 0).ToList();
        if (banner.Count > 0)
        {
            var versioned = banner.Any(b => Version().IsMatch(b.v));
            findings.Add(Make("API8-BANNER", "Cabeçalho revela a tecnologia do servidor", versioned ? Severity.Low : Severity.Info, 200, sample,
                "Cabeçalhos como Server e X-Powered-By ajudam o atacante a escolher exploits para a versão em uso.")
                with { Evidence = string.Join("\n", banner.Select(b => $"{b.h}: {b.v}")) });
        }
        return Task.FromResult<IReadOnlyList<Finding>>(findings);
    }

    private static Finding Make(string id, string title, Severity sev, int cwe, Exchange ex, string desc) => new()
    {
        RuleId = id, Title = title, Severity = sev, Category = Owasp.Api8, Cwe = cwe, Endpoint = "*",
        Description = desc, Evidence = $"{ex.Method} {ex.Url} -> {ex.Status}", Remediation = Fixes.Headers,
    };
}

/// <summary>API9: rotas obsoletas ainda no ar, servidores HTTP e rotas fora do contrato.</summary>
public sealed class InventoryCheck : IScanCheck
{
    public string Name => "Inventário da API";

    /// <summary>Caminhos que costumam ficar expostos por engano. Só GET, sem parâmetro.</summary>
    internal static readonly (string Path, Severity Severity, string What)[] Exposed =
    [
        ("/.env", Severity.Critical, "arquivo .env com variáveis de ambiente"),
        ("/.git/config", Severity.High, "repositório Git"),
        ("/actuator/env", Severity.High, "Spring Actuator com variáveis de ambiente"),
        ("/actuator/heapdump", Severity.Critical, "heap dump do Spring Actuator"),
        ("/api/debug/config", Severity.High, "configuração de depuração"),
        ("/debug/vars", Severity.Medium, "variáveis de depuração"),
        ("/server-status", Severity.Medium, "status do Apache"),
        ("/phpinfo.php", Severity.Medium, "phpinfo"),
        ("/swagger-ui/index.html", Severity.Info, "Swagger UI"),
    ];

    public async Task<IReadOnlyList<Finding>> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();
        foreach (var server in ctx.Spec.Servers.Where(s => s.StartsWith("http://", StringComparison.OrdinalIgnoreCase)))
        {
            if (Uri.TryCreate(server, UriKind.Absolute, out var u) && Scope.ScopeGuard.IsLocal(u.Host)) continue;
            findings.Add(new Finding
            {
                RuleId = "API9-HTTP-SERVER", Title = "Servidor documentado sem TLS", Severity = Severity.Medium,
                Category = Owasp.Api9, Cwe = 319, Endpoint = "*",
                Description = $"O contrato aponta para {server}. Tokens e dados trafegam sem criptografia.",
                Remediation = "Publique só endereços https:// e redirecione HTTP para HTTPS.",
            });
        }

        foreach (var e in ctx.Readable.Where(e => e.Deprecated))
        {
            var path = ctx.BuildPath(e) ?? ctx.BuildPath(e, _ => "1");
            if (path is null) continue;
            var r = await ctx.Http.SendAsync(e.Method, path, e.RequiresAuth ? ctx.Options.TokenA : null, ct: ct);
            if (r.Status is 404 or 410 or 0) continue;
            findings.Add(new Finding
            {
                RuleId = "API9-DEPRECATED-LIVE", Title = "Rota obsoleta ainda responde", Severity = Severity.Low,
                Category = Owasp.Api9, Cwe = 1059, Endpoint = e.Key,
                Description = "O contrato marca a rota como deprecated, mas ela continua ativa. Versões antigas costumam " +
                              "ficar sem os controles novos.",
                Evidence = r.Summary(80), Remediation = Fixes.Inventory,
            });
        }

        var documented = ctx.Spec.Endpoints.Select(e => e.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var (path, sev, what) in Exposed.Where(x => !documented.Contains(x.Path)))
        {
            var r = await ctx.Http.SendAsync("GET", path, ct: ct);
            if (!r.Ok || r.Body.Length == 0 || LooksLikeSpaFallback(r)) continue;
            findings.Add(new Finding
            {
                RuleId = "API9-EXPOSED-PATH", Title = $"Rota fora do contrato exposta: {path}", Severity = sev,
                Category = Owasp.Api9, Cwe = 538, Endpoint = $"GET {path}",
                Description = $"Responde com {what}, sem estar no OpenAPI e sem autenticação.",
                Evidence = r.Summary(160), Remediation = Fixes.Inventory,
            });
        }
        return findings;
    }

    /// <summary>Aplicações de página única devolvem o index.html para qualquer caminho.</summary>
    private static bool LooksLikeSpaFallback(Exchange r) =>
        r.Header("content-type").StartsWith("text/html", StringComparison.OrdinalIgnoreCase)
        && (r.Body.Contains("<app-root", StringComparison.OrdinalIgnoreCase)
            || r.Body.Contains("<div id=\"root\"", StringComparison.OrdinalIgnoreCase));
}
