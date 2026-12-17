using System.Text.Json;
using ApiShield.Http;
using ApiShield.Model;
using ApiShield.Remediation;

namespace ApiShield.Checks;

/// <summary>
/// API2: rotas que o contrato diz serem protegidas aceitam requisição sem token,
/// com token inválido ou com token sem assinatura (alg=none)?
/// </summary>
public sealed class AuthenticationCheck : IScanCheck
{
    public string Name => "Autenticação das rotas protegidas";

    public async Task<IReadOnlyList<Finding>> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var protectedReads = ctx.Readable.Where(e => e.RequiresAuth).ToList();
        var algNone = ctx.Options.TokenA is { } t && Jwt.TryParse(t, out _, out _) ? Jwt.WithAlgNone(t) : null;
        var algNoneReported = false;

        foreach (var e in protectedReads)
        {
            var path = ctx.BuildPath(e) ?? ctx.BuildPath(e, _ => "1");
            if (path is null) continue;

            var anon = await ctx.Http.SendAsync(e.Method, path, ct: ct);
            if (anon.Ok)
            {
                findings.Add(Make("API2-NO-AUTH", "Rota protegida responde sem autenticação", Severity.Critical, 306, e,
                    "O contrato declara segurança para esta operação, mas ela respondeu com sucesso sem nenhum token.",
                    anon, Fixes.NoAuth));
                continue;
            }

            var bogus = await ctx.Http.SendAsync(e.Method, path, "api-shield.invalid.token", ct: ct);
            if (bogus.Ok)
            {
                findings.Add(Make("API2-INVALID-TOKEN", "Token inválido é aceito", Severity.Critical, 287, e,
                    "A rota aceitou um token que não é um JWT válido. A validação provavelmente só confere se o cabeçalho existe.",
                    bogus, Fixes.NoAuth));
                continue;
            }

            if (algNone is not null && !algNoneReported)
            {
                var none = await ctx.Http.SendAsync(e.Method, path, algNone, ct: ct);
                if (none.Ok)
                {
                    algNoneReported = true; // é falha do validador, vale para a API toda
                    findings.Add(Make("API2-JWT-ALG-NONE", "JWT sem assinatura (alg=none) é aceito", Severity.Critical, 347, e,
                        "O token do usuário A foi reenviado com cabeçalho alg=none e sem assinatura, e a API aceitou. " +
                        "Qualquer pessoa pode forjar um token com o usuário e o papel que quiser.",
                        none, Fixes.JwtAlgNone) with { Endpoint = "*" });
                }
            }
        }

        if (protectedReads.Count == 0)
            ctx.Notes.Add("O contrato não declara nenhuma rota de leitura protegida (security). Confira se o OpenAPI documenta a autenticação.");
        return findings;
    }

    private static Finding Make(string id, string title, Severity sev, int cwe, Endpoint e, string desc, Exchange ex, string fix) => new()
    {
        RuleId = id, Title = title, Severity = sev, Category = Owasp.Api2, Cwe = cwe, Endpoint = e.Key,
        Description = desc, Evidence = ex.Summary(), Remediation = fix,
    };
}

/// <summary>
/// API2: análise offline do JWT do usuário A. Não faz requisição: confere se o
/// segredo HS256 está numa lista de segredos padrão e se a validade é longa demais.
/// </summary>
public sealed class JwtConfigurationCheck : IScanCheck
{
    public string Name => "Configuração do JWT";

    // Valores que aparecem em tutoriais, templates e .env de exemplo.
    internal static readonly string[] CommonSecrets =
    [
        "secret", "secret123", "secretkey", "secret-key", "mysecret", "my-secret", "jwtsecret", "jwt-secret",
        "jwt_secret", "changeme", "change-me", "password", "123456", "12345678", "qwerty", "admin", "test",
        "development", "dev", "default", "key", "token", "supersecret", "super-secret", "your-256-bit-secret",
        "your_jwt_secret", "your-secret-key", "s3cr3t", "shhhhh", "keyboard cat", "secretOrPrivateKey",
    ];

    public Task<IReadOnlyList<Finding>> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var token = ctx.Options.TokenA;
        if (token is null || !Jwt.TryParse(token, out var header, out var payload))
            return Task.FromResult<IReadOnlyList<Finding>>([]);

        var findings = new List<Finding>();
        var alg = header.TryGetProperty("alg", out var a) ? a.GetString() : null;
        if (alg == "HS256")
        {
            var hit = CommonSecrets.Concat(ctx.Options.ExtraJwtSecrets).FirstOrDefault(s => Jwt.VerifyHs256(token, s));
            if (hit is not null)
            {
                findings.Add(new Finding
                {
                    RuleId = "API2-JWT-WEAK-SECRET",
                    Title = "JWT assinado com segredo fraco",
                    Severity = Severity.Critical,
                    Category = Owasp.Api2,
                    Cwe = 798,
                    Endpoint = "*",
                    Description = "A assinatura HS256 do token confere com um segredo de uma lista de valores padrão. " +
                                  "Com ele, qualquer pessoa emite tokens válidos para qualquer usuário.",
                    Evidence = $"Segredo encontrado: {hit[..Math.Min(2, hit.Length)]}{new string('*', Math.Max(0, hit.Length - 2))} ({hit.Length} caracteres)",
                    Remediation = Fixes.JwtWeakSecret,
                });
            }
        }

        if (!payload.TryGetProperty("exp", out var exp) || exp.ValueKind != JsonValueKind.Number)
        {
            findings.Add(Lifetime("O token não tem 'exp': vale para sempre se vazar.", Severity.High));
        }
        else if (payload.TryGetProperty("iat", out var iat) && iat.ValueKind == JsonValueKind.Number)
        {
            var hours = (exp.GetInt64() - iat.GetInt64()) / 3600.0;
            if (hours > 24)
                findings.Add(Lifetime($"O token de acesso vale {hours:0} horas.", Severity.Medium));
        }
        return Task.FromResult<IReadOnlyList<Finding>>(findings);
    }

    private static Finding Lifetime(string desc, Severity sev) => new()
    {
        RuleId = "API2-JWT-LIFETIME", Title = "Validade do token longa demais", Severity = sev,
        Category = Owasp.Api2, Cwe = 613, Endpoint = "*", Description = desc, Remediation = Fixes.JwtLifetime,
    };
}
