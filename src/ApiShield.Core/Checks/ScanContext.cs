using System.Text.RegularExpressions;
using ApiShield.Http;
using ApiShield.Model;

namespace ApiShield.Checks;

public sealed record ScanOptions
{
    /// <summary>Token de um usuário comum (dono dos objetos de teste).</summary>
    public string? TokenA { get; init; }
    /// <summary>Token de outro usuário comum, usado para tentar ler os objetos do primeiro.</summary>
    public string? TokenB { get; init; }
    /// <summary>
    /// Valores dos parâmetros de rota que pertencem ao usuário A, por nome
    /// (id=101, accountId=101). "*" vale para qualquer parâmetro sem valor próprio.
    /// </summary>
    public IReadOnlyDictionary<string, string> OwnedIds { get; init; } = new Dictionary<string, string>();
    /// <summary>Permite POST/PUT/PATCH/DELETE. Desligado por padrão: o scan só lê.</summary>
    public bool AllowWrites { get; init; }
    /// <summary>Quantas requisições seguidas para testar limite de taxa (0 desliga).</summary>
    public int RateLimitProbe { get; init; } = 30;
    /// <summary>Lista extra de segredos para testar contra o JWT (um por linha).</summary>
    public IReadOnlyList<string> ExtraJwtSecrets { get; init; } = [];
}

public sealed class ScanContext(ApiSpec spec, ScanHttpClient http, ScanOptions options)
{
    public ApiSpec Spec { get; } = spec;
    public ScanHttpClient Http { get; } = http;
    public ScanOptions Options { get; } = options;
    public List<string> Notes { get; } = [];
    /// <summary>O que devia ter sido testado e não foi. Diferente de Notes, impede o pipeline de aprovar.</summary>
    public List<string> Inconclusive { get; } = [];

    private static readonly Regex PathParam = new(@"\{([^}]+)\}", RegexOptions.Compiled);

    /// <summary>Monta o caminho real trocando {param} pelo id do usuário A. Null se faltar valor.</summary>
    public string? BuildPath(Endpoint e, Func<string, string?>? valueFor = null)
    {
        var missing = false;
        var path = PathParam.Replace(e.Path, m =>
        {
            var name = m.Groups[1].Value;
            var value = valueFor?.Invoke(name)
                        ?? (Options.OwnedIds.TryGetValue(name, out var v) ? v : null)
                        ?? (Options.OwnedIds.TryGetValue("*", out var any) ? any : null);
            if (value is null) missing = true;
            return Uri.EscapeDataString(value ?? "");
        });
        return missing ? null : path;
    }

    public IEnumerable<Endpoint> Readable => Spec.Endpoints.Where(e => e.IsRead);
}

public interface IScanCheck
{
    string Name { get; }
    Task<IReadOnlyList<Finding>> RunAsync(ScanContext ctx, CancellationToken ct);
}
