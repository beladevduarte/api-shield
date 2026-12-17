namespace ApiShield.Model;

public sealed record Parameter(string Name, string In, bool Required, string Type);

public sealed record Endpoint
{
    public required string Method { get; init; }
    public required string Path { get; init; }
    public bool RequiresAuth { get; init; }
    public bool Deprecated { get; init; }
    public IReadOnlyList<string> Tags { get; init; } = [];
    public IReadOnlyList<Parameter> Parameters { get; init; } = [];
    public IReadOnlyList<string> BodyProperties { get; init; } = [];
    /// <summary>Extensão x-required-role do OpenAPI, quando a API documenta o papel exigido.</summary>
    public string? RequiredRole { get; init; }

    public string Key => $"{Method} {Path}";
    public bool IsRead => Method is "GET" or "HEAD";
    public IEnumerable<Parameter> PathParameters => Parameters.Where(p => p.In == "path");
    public IEnumerable<Parameter> QueryParameters => Parameters.Where(p => p.In == "query");

    public bool LooksAdministrative =>
        RequiredRole is "admin" or "administrator"
        || Tags.Any(t => t.Contains("admin", StringComparison.OrdinalIgnoreCase))
        || Path.Split('/').Any(s => s.Equals("admin", StringComparison.OrdinalIgnoreCase));
}

public sealed record ApiSpec(string Title, string Version, IReadOnlyList<string> Servers, IReadOnlyList<Endpoint> Endpoints);
