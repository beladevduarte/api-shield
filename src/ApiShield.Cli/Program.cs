using ApiShield;
using ApiShield.Checks;
using ApiShield.Model;
using ApiShield.OpenApi;
using ApiShield.Reporting;
using ApiShield.Scope;

const string Usage = """
    API Shield: testes de segurança de API guiados pelo contrato OpenAPI (OWASP API Top 10 2023)

    Use somente em APIs suas ou com autorização por escrito de quem é dono.

    api-shield scan --spec <arquivo|url> --target <url-base> [opções]
      --token-a <jwt>          usuário comum, dono dos objetos de teste
      --token-b <jwt>          outro usuário comum (para BOLA)
      --owned <nome=valor>     id que pertence ao usuário A; repita para cada parâmetro (ex.: id=101)
      --allow-writes           habilita testes que alteram dados (só em ambiente de teste)
      --rate-probe <n>         requisições seguidas no teste de limite de taxa (padrão 30, 0 desliga)
      --delay-ms <n>           intervalo mínimo entre requisições (padrão 0)
      --jwt-wordlist <arquivo> segredos extras para testar contra o JWT
      --scope <arquivo>        hosts autorizados além de localhost (veja scope.example.txt)
      --out <pasta>            onde gravar report.json, report.sarif, report.md e report.html (padrão: reports)
      --fail-on <severidade>   sai com código 2 se houver achado igual ou acima (info|low|medium|high|critical)
                               e com código 3 se alguma verificação não pôde ser concluída

    api-shield merge --report <report.json> --findings <zap-findings.json> [--out <pasta>]
      junta achados do OWASP ZAP (convertidos por zap/zap_to_shield.py) ao relatório
    """;

Console.OutputEncoding = System.Text.Encoding.UTF8;

if (args.Length == 0 || args[0] is "-h" or "--help")
{
    Console.WriteLine(Usage);
    return 0;
}

var opts = ParseArgs(args.Skip(1).ToArray());
try
{
    return args[0] switch
    {
        "scan" => await Scan(opts),
        "merge" => Merge(opts),
        _ => Fail($"comando desconhecido: {args[0]}"),
    };
}
catch (OutOfScopeException e)
{
    return Fail(e.Message);
}
catch (Exception e) when (e is InvalidDataException or FileNotFoundException or ArgumentException or HttpRequestException
    or FormatException or System.Text.Json.JsonException)
{
    return Fail(e.Message);
}

static async Task<int> Scan(Dictionary<string, List<string>> o)
{
    var failOn = Threshold(o);
    var specArg = Required(o, "spec");
    var target = new Uri(Required(o, "target").TrimEnd('/') + "/");
    var scope = o.TryGetValue("scope", out var sc) ? ScopeGuard.FromFile(sc[0]) : new ScopeGuard([]);
    scope.Ensure(target);

    string specJson;
    if (Uri.TryCreate(specArg, UriKind.Absolute, out var specUri) && specUri.Scheme.StartsWith("http"))
    {
        scope.Ensure(specUri);
        // Um redirecionamento levaria o download para um host que ninguém conferiu contra o escopo.
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
        specJson = await http.GetStringAsync(specUri);
    }
    else
    {
        specJson = await File.ReadAllTextAsync(specArg);
    }
    var spec = OpenApiLoader.Parse(specJson);

    var options = new ScanOptions
    {
        TokenA = One(o, "token-a"),
        TokenB = One(o, "token-b"),
        OwnedIds = (o.GetValueOrDefault("owned") ?? []).Select(x => x.Split('=', 2))
            .Where(p => p.Length == 2).ToDictionary(p => p[0], p => p[1]),
        AllowWrites = o.ContainsKey("allow-writes"),
        RateLimitProbe = int.TryParse(One(o, "rate-probe"), out var rp) ? rp : 30,
        ExtraJwtSecrets = One(o, "jwt-wordlist") is { } wl ? File.ReadAllLines(wl).Where(l => l.Length > 0).ToList() : [],
    };
    var delay = int.TryParse(One(o, "delay-ms"), out var ms) ? TimeSpan.FromMilliseconds(ms) : TimeSpan.Zero;

    Console.WriteLine($"API Shield · {spec.Title} {spec.Version} · {spec.Endpoints.Count} rotas · alvo {target}");
    var report = await Scanner.RunAsync(spec, target, scope, options, log: Console.WriteLine, delay: delay);
    var outDir = One(o, "out") ?? "reports";
    Write(report, outDir, specArg.StartsWith("http") ? "openapi.json" : specArg.Replace('\\', '/'));
    return Summarize(report, failOn);
}

static int Merge(Dictionary<string, List<string>> o)
{
    var failOn = Threshold(o);
    var report = Reports.FromJson(File.ReadAllText(Required(o, "report")));
    var extra = System.Text.Json.JsonSerializer.Deserialize<List<Finding>>(File.ReadAllText(Required(o, "findings")), Reports.Json) ?? [];
    var merged = Reports.Merge(report, extra);
    Write(merged, One(o, "out") ?? "reports", "openapi.json");
    return Summarize(merged, failOn);
}

static void Write(ScanReport report, string dir, string specPath)
{
    Directory.CreateDirectory(dir);
    File.WriteAllText(Path.Combine(dir, "report.json"), Reports.ToJson(report));
    File.WriteAllText(Path.Combine(dir, "report.sarif"), Reports.ToSarif(report, specPath));
    File.WriteAllText(Path.Combine(dir, "report.md"), Reports.ToMarkdown(report));
    File.WriteAllText(Path.Combine(dir, "report.html"), Reports.ToHtml(report));
    Console.WriteLine($"Relatórios em {Path.GetFullPath(dir)}");
}

// Conferido antes do scan: um erro de digitação não pode custar o scan inteiro.
static Severity? Threshold(Dictionary<string, List<string>> o) => One(o, "fail-on") switch
{
    null => null,
    var text when Enum.TryParse<Severity>(text, ignoreCase: true, out var s) && Enum.IsDefined(s) => s,
    var text => throw new ArgumentException($"--fail-on inválido: {text}"),
};

static int Summarize(ScanReport report, Severity? failOn)
{
    Console.WriteLine();
    Console.WriteLine($"Nota {report.Grade} · {report.Findings.Count} achados " +
                      $"(crítica {report.Count(Severity.Critical)}, alta {report.Count(Severity.High)}, " +
                      $"média {report.Count(Severity.Medium)}, baixa {report.Count(Severity.Low)}, info {report.Count(Severity.Info)})");
    foreach (var f in report.Findings)
        Console.WriteLine($"  [{Reports.Label(f.Severity),-7}] {f.RuleId,-22} {f.Endpoint}");
    foreach (var n in report.Notes)
        Console.WriteLine($"  obs: {n}");
    foreach (var n in report.Inconclusive)
        Console.WriteLine($"  incompleto: {n}");

    if (failOn is not { } threshold) return 0;
    if (report.Findings.Any(f => f.Severity >= threshold)) return 2;
    return report.Inconclusive.Count > 0 ? 3 : 0;
}

static Dictionary<string, List<string>> ParseArgs(string[] a)
{
    var d = new Dictionary<string, List<string>>();
    for (var i = 0; i < a.Length; i++)
    {
        if (!a[i].StartsWith("--")) throw new ArgumentException($"argumento inesperado: {a[i]}");
        var key = a[i][2..];
        var value = i + 1 < a.Length && !a[i + 1].StartsWith("--") ? a[++i] : "true";
        (d.TryGetValue(key, out var list) ? list : d[key] = []).Add(value);
    }
    return d;
}

static string? One(Dictionary<string, List<string>> o, string key) => o.TryGetValue(key, out var v) ? v[0] : null;

static string Required(Dictionary<string, List<string>> o, string key) =>
    One(o, key) ?? throw new ArgumentException($"--{key} é obrigatório");

static int Fail(string message)
{
    Console.Error.WriteLine($"erro: {message}");
    return 1;
}
