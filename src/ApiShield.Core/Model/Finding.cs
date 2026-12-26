using System.Text.Json.Serialization;

namespace ApiShield.Model;

[JsonConverter(typeof(JsonStringEnumConverter<Severity>))]
public enum Severity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

/// <summary>Categorias do OWASP API Security Top 10, edição 2023.</summary>
public static class Owasp
{
    public const string Api1 = "API1:2023 Broken Object Level Authorization";
    public const string Api2 = "API2:2023 Broken Authentication";
    public const string Api3 = "API3:2023 Broken Object Property Level Authorization";
    public const string Api4 = "API4:2023 Unrestricted Resource Consumption";
    public const string Api5 = "API5:2023 Broken Function Level Authorization";
    public const string Api7 = "API7:2023 Server Side Request Forgery";
    public const string Api8 = "API8:2023 Security Misconfiguration";
    public const string Api9 = "API9:2023 Improper Inventory Management";

    public static string Link(string category) => category[..4] switch
    {
        "API1" => "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
        "API2" => "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/",
        "API3" => "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
        "API4" => "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
        "API5" => "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/",
        "API7" => "https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/",
        "API8" => "https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/",
        "API9" => "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
        _ => "https://owasp.org/API-Security/editions/2023/en/0x11-t10/",
    };
}

public sealed record Finding
{
    /// <summary>Identificador estável da verificação, por exemplo API1-BOLA.</summary>
    public required string RuleId { get; init; }
    public required string Title { get; init; }
    public required Severity Severity { get; init; }
    public required string Category { get; init; }
    public int? Cwe { get; init; }
    /// <summary>"GET /api/accounts/{id}" ou "*" quando vale para a API toda.</summary>
    public required string Endpoint { get; init; }
    public required string Description { get; init; }
    public string Evidence { get; init; } = "";
    public string Remediation { get; init; } = "";
    /// <summary>shield (verificações próprias) ou zap (importado do OWASP ZAP).</summary>
    public string Source { get; init; } = "shield";
}

public sealed record ScanReport
{
    public required string Target { get; init; }
    public required DateTimeOffset StartedAt { get; init; }
    public required DateTimeOffset FinishedAt { get; init; }
    public required int Endpoints { get; init; }
    public required int Requests { get; init; }
    public required IReadOnlyList<Finding> Findings { get; init; }
    public IReadOnlyList<string> Notes { get; init; } = [];
    /// <summary>Verificações que não puderam ser concluídas. Com itens aqui, a ausência de achados não prova nada.</summary>
    public IReadOnlyList<string> Inconclusive { get; init; } = [];

    public int Count(Severity s) => Findings.Count(f => f.Severity == s);

    /// <summary>Nota de A a F: a pior severidade encontrada decide.</summary>
    public string Grade => Findings.Count == 0 ? "A" : Findings.Max(f => f.Severity) switch
    {
        Severity.Critical => "F",
        Severity.High => "D",
        Severity.Medium => "C",
        Severity.Low => "B",
        _ => "A",
    };
}
