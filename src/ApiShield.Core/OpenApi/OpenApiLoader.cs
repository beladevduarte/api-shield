using System.Text.Json;
using ApiShield.Model;

namespace ApiShield.OpenApi;

/// <summary>
/// Lê um documento OpenAPI 3.x em JSON e extrai o que as verificações precisam:
/// rotas, métodos, parâmetros, propriedades do corpo e se a rota exige autenticação.
/// </summary>
public static class OpenApiLoader
{
    private static readonly string[] Methods = ["get", "post", "put", "patch", "delete", "head"];

    public static ApiSpec Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (!root.TryGetProperty("openapi", out var version) || !version.GetString()!.StartsWith('3'))
            throw new InvalidDataException("Só OpenAPI 3.x em JSON é suportado.");

        var info = root.GetProperty("info");
        var servers = root.TryGetProperty("servers", out var s)
            ? s.EnumerateArray().Select(x => x.GetProperty("url").GetString() ?? "").ToList()
            : [];

        // Segurança global vale para toda operação que não sobrescreve.
        var globalAuth = root.TryGetProperty("security", out var gs) && HasRequirement(gs);

        var endpoints = new List<Endpoint>();
        if (root.TryGetProperty("paths", out var paths))
        {
            foreach (var path in paths.EnumerateObject())
            {
                var shared = path.Value.TryGetProperty("parameters", out var sp) ? ReadParams(root, sp) : [];
                foreach (var op in path.Value.EnumerateObject().Where(o => Methods.Contains(o.Name)))
                {
                    var auth = op.Value.TryGetProperty("security", out var sec) ? HasRequirement(sec) : globalAuth;
                    var own = op.Value.TryGetProperty("parameters", out var p) ? ReadParams(root, p) : [];
                    endpoints.Add(new Endpoint
                    {
                        Method = op.Name.ToUpperInvariant(),
                        Path = path.Name,
                        RequiresAuth = auth,
                        Deprecated = op.Value.TryGetProperty("deprecated", out var d) && d.GetBoolean(),
                        Tags = op.Value.TryGetProperty("tags", out var t)
                            ? t.EnumerateArray().Select(x => x.GetString() ?? "").ToList() : [],
                        Parameters = [.. shared.Where(x => own.All(o => o.Name != x.Name)), .. own],
                        BodyProperties = ReadBodyProperties(root, op.Value),
                        RequiredRole = op.Value.TryGetProperty("x-required-role", out var role) ? role.GetString() : null,
                    });
                }
            }
        }

        return new ApiSpec(info.GetProperty("title").GetString() ?? "", info.GetProperty("version").GetString() ?? "",
            servers, endpoints);
    }

    /// <summary>Lista vazia de requisitos (security: []) significa rota pública.</summary>
    private static bool HasRequirement(JsonElement security) =>
        security.ValueKind == JsonValueKind.Array && security.EnumerateArray().Any(r => r.EnumerateObject().Any());

    private static List<Parameter> ReadParams(JsonElement root, JsonElement list) =>
        list.EnumerateArray().Select(p => Resolve(root, p)).Select(p => new Parameter(
            p.GetProperty("name").GetString()!,
            p.GetProperty("in").GetString()!,
            p.TryGetProperty("required", out var r) && r.GetBoolean(),
            p.TryGetProperty("schema", out var sch) && Resolve(root, sch).TryGetProperty("type", out var ty)
                ? ty.GetString() ?? "string" : "string")).ToList();

    private static List<string> ReadBodyProperties(JsonElement root, JsonElement op)
    {
        if (!op.TryGetProperty("requestBody", out var body)) return [];
        body = Resolve(root, body);
        if (!body.TryGetProperty("content", out var content)) return [];
        foreach (var media in content.EnumerateObject())
        {
            if (!media.Value.TryGetProperty("schema", out var schema)) continue;
            var names = Properties(root, schema).Distinct().ToList();
            if (names.Count > 0) return names;
        }
        return [];
    }

    /// <summary>Propriedades do esquema, somando as partes de allOf (herança no OpenAPI).</summary>
    private static IEnumerable<string> Properties(JsonElement root, JsonElement schema, int depth = 0)
    {
        if (depth > 10) yield break;
        schema = Resolve(root, schema);
        if (schema.TryGetProperty("properties", out var props))
            foreach (var p in props.EnumerateObject()) yield return p.Name;
        if (schema.TryGetProperty("allOf", out var parts))
            foreach (var part in parts.EnumerateArray())
                foreach (var name in Properties(root, part, depth + 1)) yield return name;
    }

    /// <summary>Segue $ref locais (#/components/...).</summary>
    private static JsonElement Resolve(JsonElement root, JsonElement element, int depth = 0)
    {
        if (depth > 10 || !element.TryGetProperty("$ref", out var r)) return element;
        var target = root;
        foreach (var part in r.GetString()!.TrimStart('#', '/').Split('/'))
        {
            if (!target.TryGetProperty(part.Replace("~1", "/").Replace("~0", "~"), out target))
                throw new InvalidDataException($"$ref não encontrado: {r.GetString()}");
        }
        return Resolve(root, target, depth + 1);
    }
}
