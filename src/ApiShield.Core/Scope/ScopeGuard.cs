using System.Net;

namespace ApiShield.Scope;

/// <summary>
/// Garante que o scanner só fale com alvos autorizados.
///
/// Endereços locais (localhost, 127.0.0.0/8, ::1 e nomes de serviço do docker
/// compose sem ponto) são liberados por padrão, porque o uso típico é testar a
/// própria aplicação. Qualquer outro host precisa estar num arquivo de escopo
/// assinado por quem autorizou o teste. Toda requisição passa por aqui, inclusive
/// redirecionamentos, então o scanner nunca sai do escopo seguindo um Location.
/// </summary>
public sealed class ScopeGuard
{
    private readonly HashSet<string> _hosts;

    public ScopeGuard(IEnumerable<string> allowedHosts)
    {
        _hosts = new HashSet<string>(allowedHosts.Select(h => h.Trim().ToLowerInvariant()), StringComparer.Ordinal);
    }

    public IReadOnlyCollection<string> AllowedHosts => _hosts;

    public bool IsAllowed(Uri uri)
    {
        if (uri.Scheme is not ("http" or "https")) return false;
        var host = uri.Host.ToLowerInvariant();
        return IsLocal(host) || _hosts.Contains(host) || _hosts.Contains($"{host}:{uri.Port}");
    }

    public void Ensure(Uri uri)
    {
        if (!IsAllowed(uri))
            throw new OutOfScopeException(uri);
    }

    /// <remarks>O IP é interpretado, não comparado como texto: 127.exemplo.com é um domínio qualquer.</remarks>
    public static bool IsLocal(string host) =>
        host is "localhost"
        || IPAddress.TryParse(host.Trim('[', ']'), out var ip) && IPAddress.IsLoopback(ip)
        || host.EndsWith(".localhost", StringComparison.Ordinal)
        || !host.Contains('.') && !host.Contains(':');

    /// <summary>
    /// Arquivo de escopo: uma linha "authorized-by: nome" obrigatória e uma linha
    /// "host: exemplo.com" por alvo. Linhas com # são comentário.
    /// </summary>
    public static ScopeGuard FromFile(string path)
    {
        var lines = File.ReadAllLines(path)
            .Select(l => l.Trim())
            .Where(l => l.Length > 0 && !l.StartsWith('#'))
            .ToList();
        string Value(string line) => line[(line.IndexOf(':') + 1)..].Trim();
        var authorizedBy = lines.FirstOrDefault(l => l.StartsWith("authorized-by:", StringComparison.OrdinalIgnoreCase));
        if (authorizedBy is null || Value(authorizedBy).Length == 0)
            throw new InvalidDataException("O arquivo de escopo precisa de 'authorized-by: <quem autorizou o teste>'.");
        var hosts = lines.Where(l => l.StartsWith("host:", StringComparison.OrdinalIgnoreCase)).Select(Value).ToList();
        if (hosts.Count == 0)
            throw new InvalidDataException("O arquivo de escopo não lista nenhum 'host:'.");
        return new ScopeGuard(hosts);
    }
}

public sealed class OutOfScopeException(Uri uri)
    : Exception($"{uri.Host} está fora do escopo autorizado. Liste o host num arquivo de escopo (--scope).")
{
    public Uri Uri { get; } = uri;
}
