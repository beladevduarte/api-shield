using System.Text.Json;
using ApiShield.Http;
using ApiShield.Model;
using ApiShield.Remediation;

namespace ApiShield.Checks;

/// <summary>
/// API1 (BOLA): o usuário B consegue ler objetos que pertencem ao usuário A?
/// Só usa GET. Precisa de dois tokens e dos ids que pertencem a A.
/// </summary>
public sealed class BolaCheck : IScanCheck
{
    public string Name => "Autorização por objeto (BOLA)";

    public async Task<IReadOnlyList<Finding>> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        var o = ctx.Options;
        if (o.TokenA is null || o.TokenB is null || o.OwnedIds.Count == 0)
        {
            ctx.Notes.Add("BOLA não testado: informe --token-a, --token-b e --owned (ids que pertencem ao usuário A).");
            return [];
        }

        var findings = new List<Finding>();
        int tried = 0, readable = 0;
        foreach (var e in ctx.Readable.Where(e => e.RequiresAuth && e.PathParameters.Any()))
        {
            var path = ctx.BuildPath(e);
            if (path is null) continue;

            tried++;
            var owner = await ctx.Http.SendAsync(e.Method, path, o.TokenA, ct: ct);
            if (!owner.Ok) continue; // sem linha de base: A não lê o próprio objeto
            readable++;

            var other = await ctx.Http.SendAsync(e.Method, path, o.TokenB, ct: ct);
            if (other.Ok && SameObject(owner.Body, other.Body))
            {
                findings.Add(new Finding
                {
                    RuleId = "API1-BOLA",
                    Title = "Usuário acessa objeto de outro usuário",
                    Severity = Severity.High,
                    Category = Owasp.Api1,
                    Cwe = 639,
                    Endpoint = e.Key,
                    Description = "Com o token do usuário B, a API devolveu o mesmo objeto que devolve ao dono (usuário A). " +
                                  "Qualquer usuário autenticado pode ler dados alheios trocando o id na URL.",
                    Evidence = $"Dono: {owner.Summary(120)}\nOutro usuário: {other.Summary(120)}",
                    Remediation = Fixes.Bola,
                });
            }
        }
        if (tried > 0 && readable == 0)
            ctx.Inconclusive.Add("BOLA não concluído: o usuário A não conseguiu ler nenhum dos próprios objetos. Confira se o token venceu e os ids de --owned.");
        return findings;
    }

    /// <summary>
    /// O mesmo objeto, comparado valor a valor. Tolera poucos campos que mudam a cada resposta
    /// (horário, id de rastreio). Resposta sem nenhum dado, como uma lista filtrada, não vaza nada.
    /// </summary>
    internal static bool SameObject(string a, string b)
    {
        if (TryLeaves(a) is not { } first || TryLeaves(b) is not { } second)
            return a.Length > 0 && a == b;
        if (first.Count == 0 || second.Count == 0) return false;
        var equal = first.Count(x => second.TryGetValue(x.Key, out var v) && v == x.Value);
        var all = first.Keys.Union(second.Keys).Count();
        return equal >= all * 0.6;
    }

    private static Dictionary<string, string>? TryLeaves(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var leaves = new Dictionary<string, string>();
            Collect(doc.RootElement, "$", leaves);
            return leaves;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static void Collect(JsonElement e, string path, Dictionary<string, string> leaves)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var p in e.EnumerateObject()) Collect(p.Value, $"{path}.{p.Name}", leaves);
                break;
            case JsonValueKind.Array:
                var i = 0;
                foreach (var item in e.EnumerateArray()) Collect(item, $"{path}[{i++}]", leaves);
                break;
            case JsonValueKind.Null:
                break;
            default:
                leaves[path] = e.GetRawText();
                break;
        }
    }
}

/// <summary>API5 (BFLA): rotas administrativas aceitam token de usuário comum?</summary>
public sealed class FunctionAuthorizationCheck : IScanCheck
{
    public string Name => "Autorização por função (BFLA)";

    public async Task<IReadOnlyList<Finding>> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        if (ctx.Options.TokenA is null)
        {
            ctx.Notes.Add("BFLA não testado: informe --token-a com um usuário sem privilégio.");
            return [];
        }
        var findings = new List<Finding>();
        foreach (var e in ctx.Readable.Where(e => e.LooksAdministrative))
        {
            var path = ctx.BuildPath(e);
            if (path is null) continue;
            var r = await ctx.Http.SendAsync(e.Method, path, ctx.Options.TokenA, ct: ct);
            if (!r.Ok) continue;
            findings.Add(new Finding
            {
                RuleId = "API5-BFLA",
                Title = "Função administrativa liberada para usuário comum",
                Severity = Severity.High,
                Category = Owasp.Api5,
                Cwe = 285,
                Endpoint = e.Key,
                Description = "A rota é administrativa (caminho, tag ou x-required-role) e respondeu com sucesso ao token de um usuário sem privilégio.",
                Evidence = r.Summary(),
                Remediation = Fixes.Bfla,
            });
        }
        return findings;
    }
}

/// <summary>
/// API3: mass assignment. Só roda com --allow-writes, porque altera dados:
/// manda um campo privilegiado que não está no contrato e vê se ele foi aceito.
/// </summary>
public sealed class MassAssignmentCheck : IScanCheck
{
    public string Name => "Atribuição em massa";

    private static readonly (string Field, string Json, string Marker)[] Probes =
    [
        ("role", "\"admin\"", "\"role\":\"admin\""),
        ("isAdmin", "true", "\"isAdmin\":true"),
    ];

    public async Task<IReadOnlyList<Finding>> RunAsync(ScanContext ctx, CancellationToken ct)
    {
        if (!ctx.Options.AllowWrites || ctx.Options.TokenA is null)
        {
            ctx.Notes.Add("Mass assignment não testado: exige --allow-writes e --token-a (altera dados; use só em ambiente de teste).");
            return [];
        }
        var findings = new List<Finding>();
        foreach (var e in ctx.Spec.Endpoints.Where(e => e.Method is "PATCH" or "PUT" && e.BodyProperties.Count > 0))
        {
            var path = ctx.BuildPath(e);
            if (path is null) continue;
            foreach (var (field, json, marker) in Probes.Where(p => !e.BodyProperties.Contains(p.Field, StringComparer.OrdinalIgnoreCase)))
            {
                var documented = string.Join(",", e.BodyProperties.Select(p => $"\"{p}\":\"api-shield\""));
                var body = $"{{{documented},\"{field}\":{json}}}";
                var r = await ctx.Http.SendAsync(e.Method, path, ctx.Options.TokenA, body, ct: ct);
                var compact = r.Body.Replace(" ", "");
                if (!r.Ok || !compact.Contains(marker, StringComparison.OrdinalIgnoreCase)) continue;
                findings.Add(new Finding
                {
                    RuleId = "API3-MASS-ASSIGNMENT",
                    Title = $"Campo não documentado '{field}' aceito na escrita",
                    Severity = Severity.High,
                    Category = Owasp.Api3,
                    Cwe = 915,
                    Endpoint = e.Key,
                    Description = $"O contrato só prevê {string.Join(", ", e.BodyProperties)}, mas a API gravou '{field}' enviado pelo cliente. " +
                                  "Um usuário pode se promover a administrador.",
                    Evidence = $"Corpo enviado: {body}\n{r.Summary()}",
                    Remediation = Fixes.MassAssignment,
                });
                break;
            }
        }
        return findings;
    }
}
