using ApiShield.Checks;
using ApiShield.Http;
using ApiShield.Model;
using ApiShield.Scope;

namespace ApiShield;

public sealed class Scanner
{
    /// <summary>
    /// Ordem importa: as verificações ativas rodam primeiro e as passivas
    /// (dados sensíveis, cabeçalhos) analisam tudo o que já foi recebido.
    /// </summary>
    public static IReadOnlyList<IScanCheck> DefaultChecks() =>
    [
        new AuthenticationCheck(),
        new JwtConfigurationCheck(),
        new BolaCheck(),
        new FunctionAuthorizationCheck(),
        new MassAssignmentCheck(),
        new InventoryCheck(),
        new CorsCheck(),
        new VerboseErrorCheck(),
        new ResourceConsumptionCheck(),
        new SsrfSurfaceCheck(),
        new SensitiveDataCheck(),
        new SecurityHeadersCheck(),
    ];

    public static async Task<ScanReport> RunAsync(ApiSpec spec, Uri target, ScopeGuard scope, ScanOptions options,
        HttpMessageHandler? handler = null, IReadOnlyList<IScanCheck>? checks = null, Action<string>? log = null,
        TimeSpan? delay = null, CancellationToken ct = default)
    {
        var started = DateTimeOffset.UtcNow;
        using var http = new ScanHttpClient(target, scope, handler, delay);
        var ctx = new ScanContext(spec, http, options);
        var findings = new List<Finding>();

        foreach (var check in checks ?? DefaultChecks())
        {
            log?.Invoke($"→ {check.Name}");
            try
            {
                findings.AddRange(await check.RunAsync(ctx, ct));
            }
            catch (OutOfScopeException)
            {
                throw;
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                // Uma verificação com problema não derruba o scan inteiro.
                ctx.Notes.Add($"{check.Name} falhou: {e.Message}");
            }
        }

        return new ScanReport
        {
            Target = target.ToString(),
            StartedAt = started,
            FinishedAt = DateTimeOffset.UtcNow,
            Endpoints = spec.Endpoints.Count,
            Requests = http.RequestCount,
            Findings = Deduplicate(findings),
            Notes = ctx.Notes,
        };
    }

    private static List<Finding> Deduplicate(IEnumerable<Finding> findings) =>
        findings
            .GroupBy(f => (f.RuleId, f.Endpoint))
            .Select(g => g.First())
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.RuleId, StringComparer.Ordinal)
            .ThenBy(f => f.Endpoint, StringComparer.Ordinal)
            .ToList();
}
