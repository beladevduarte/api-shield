using System.Text.Json;
using ApiShield.Checks;
using ApiShield.Http;
using ApiShield.Model;
using ApiShield.OpenApi;
using ApiShield.Reporting;
using ApiShield.Scope;

namespace ApiShield.Tests;

public class OpenApiLoaderTests
{
    private static ApiSpec Demo() => OpenApiLoader.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "openapi.json")));

    [Fact]
    public void Reads_operations_security_and_refs()
    {
        var spec = Demo();
        Assert.Equal(9, spec.Endpoints.Count);

        var login = spec.Endpoints.Single(e => e.Key == "POST /api/auth/login");
        Assert.False(login.RequiresAuth); // security: [] sobrescreve a global
        Assert.Equal(["username", "password"], login.BodyProperties);

        var account = spec.Endpoints.Single(e => e.Key == "GET /api/accounts/{id}");
        Assert.True(account.RequiresAuth);
        Assert.Equal("id", account.PathParameters.Single().Name); // veio de $ref no nível do caminho

        Assert.True(spec.Endpoints.Single(e => e.Path == "/api/admin/users").LooksAdministrative);
        Assert.True(spec.Endpoints.Single(e => e.Path == "/api/v1/legacy/export").Deprecated);
    }

    [Fact]
    public void Rejects_swagger_2()
    {
        Assert.Throws<InvalidDataException>(() => OpenApiLoader.Parse("""{"swagger":"2.0","info":{"title":"x","version":"1"}}"""));
    }
}

public class ScopeGuardTests
{
    [Theory]
    [InlineData("http://localhost:8080/", true)]
    [InlineData("http://127.0.0.1/", true)]
    [InlineData("http://bank:8080/", true)] // serviço do docker compose
    [InlineData("http://[::1]:8080/", true)]
    [InlineData("https://api.exemplo.com/", false)]
    [InlineData("https://127.exemplo.com/", false)] // domínio de terceiros que imita o loopback
    [InlineData("https://localhost.exemplo.com/", false)]
    [InlineData("ftp://localhost/", false)]
    public void Only_local_targets_are_allowed_by_default(string url, bool allowed) =>
        Assert.Equal(allowed, new ScopeGuard([]).IsAllowed(new Uri(url)));

    [Fact]
    public void Scope_file_needs_who_authorized()
    {
        var path = Path.GetTempFileName();
        File.WriteAllText(path, "host: api.exemplo.com\n");
        Assert.Throws<InvalidDataException>(() => ScopeGuard.FromFile(path));

        File.WriteAllText(path, "# teste contratado\nauthorized-by: Time de Segurança, ticket SEC-42\nhost: api.exemplo.com\n");
        var guard = ScopeGuard.FromFile(path);
        Assert.True(guard.IsAllowed(new Uri("https://api.exemplo.com/v1")));
        Assert.False(guard.IsAllowed(new Uri("https://outra.exemplo.com/")));
    }

    [Fact]
    public async Task Client_refuses_out_of_scope_requests()
    {
        using var http = new ScanHttpClient(new Uri("http://localhost/"), new ScopeGuard([]), new StubHandler());
        await Assert.ThrowsAsync<OutOfScopeException>(() => http.SendAsync("GET", "https://evil.example/x"));
    }

    private sealed class StubHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK));
    }
}

public class SameObjectTests
{
    [Theory]
    [InlineData("""{"id":1,"dono":"ana","saldo":10,"em":"10:00"}""", """{"id":1,"dono":"ana","saldo":10,"em":"10:01"}""", true)]
    [InlineData("""{"id":1,"dono":"ana","saldo":10}""", """{"id":2,"dono":"bia","saldo":99}""", false)] // mesmo tamanho, outro objeto
    [InlineData("[]", "[]", false)] // lista filtrada pelo usuário: nada vazou
    [InlineData("<p>a</p>", "<p>a</p>", true)]
    [InlineData("<p>a</p>", "<p>b</p>", false)]
    public void Compares_values_not_length(string owner, string other, bool same) =>
        Assert.Equal(same, BolaCheck.SameObject(owner, other));
}

public class InconclusiveScanTests
{
    private static ApiSpec Spec(string server = "/") => new("t", "1", [server],
    [
        new Endpoint { Method = "GET", Path = "/contas/{id}", RequiresAuth = true, Parameters = [new("id", "path", true, "integer")] },
    ]);

    private static readonly ScanOptions Options = new()
    {
        TokenA = "a", TokenB = "b", OwnedIds = new Dictionary<string, string> { ["id"] = "1" },
    };

    private static Task<ScanReport> Scan(HttpMessageHandler handler, string server = "/") =>
        Scanner.RunAsync(Spec(server), new Uri("http://localhost/"), new ScopeGuard([]), Options, handler, [new BolaCheck()]);

    [Fact]
    public async Task Target_that_never_answers_is_an_error_not_a_clean_report() =>
        await Assert.ThrowsAsync<HttpRequestException>(() => Scan(new Handler(_ => throw new HttpRequestException("recusada"))));

    [Fact]
    public async Task Expired_token_leaves_bola_inconclusive()
    {
        var report = await Scan(new Handler(_ => new(System.Net.HttpStatusCode.Unauthorized)));
        Assert.Empty(report.Findings);
        Assert.Contains(report.Inconclusive, n => n.StartsWith("BOLA não concluído"));
    }

    [Fact]
    public async Task Base_path_of_the_contract_missing_in_the_target_is_reported()
    {
        var report = await Scan(new Handler(_ => new(System.Net.HttpStatusCode.NotFound)), "https://api.exemplo.com/v2");
        Assert.Contains(report.Inconclusive, n => n.Contains("/v2"));
    }

    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(respond(request));
    }
}

public class JwtTests
{
    private const string Header = """{"alg":"HS256","typ":"JWT"}""";

    [Fact]
    public void Alg_none_keeps_payload_and_drops_signature()
    {
        var token = Jwt.SignHs256(Header, """{"sub":1}""", "x");
        var forged = Jwt.WithAlgNone(token);
        Assert.True(Jwt.TryParse(forged, out var header, out var payload));
        Assert.Equal("none", header.GetProperty("alg").GetString());
        Assert.Equal(1, payload.GetProperty("sub").GetInt32());
        Assert.EndsWith(".", forged);
    }

    [Fact]
    public void Verifies_hs256()
    {
        var token = Jwt.SignHs256(Header, """{"sub":1}""", "correct horse");
        Assert.True(Jwt.VerifyHs256(token, "correct horse"));
        Assert.False(Jwt.VerifyHs256(token, "secret"));
    }

    [Fact]
    public async Task Weak_secret_is_reported_and_masked()
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var token = Jwt.SignHs256(Header, $$"""{"sub":1,"iat":{{now}},"exp":{{now + 600}}}""", "changeme");
        var findings = await RunJwtCheck(token);
        var f = Assert.Single(findings);
        Assert.Equal("API2-JWT-WEAK-SECRET", f.RuleId);
        Assert.DoesNotContain("changeme", f.Evidence);
    }

    [Fact]
    public async Task Token_without_exp_is_reported()
    {
        var token = Jwt.SignHs256(Header, """{"sub":1}""", Convert.ToBase64String(Guid.NewGuid().ToByteArray()));
        var f = Assert.Single(await RunJwtCheck(token));
        Assert.Equal("API2-JWT-LIFETIME", f.RuleId);
        Assert.Equal(Severity.High, f.Severity);
    }

    private static async Task<IReadOnlyList<Finding>> RunJwtCheck(string token)
    {
        using var http = new ScanHttpClient(new Uri("http://localhost/"), new ScopeGuard([]), new HttpClientHandler());
        var ctx = new ScanContext(new ApiSpec("t", "1", [], []), http, new ScanOptions { TokenA = token });
        return await new JwtConfigurationCheck().RunAsync(ctx, CancellationToken.None);
    }
}

public class ReportTests
{
    private static ScanReport Sample() => new()
    {
        Target = "http://localhost/",
        StartedAt = DateTimeOffset.UnixEpoch,
        FinishedAt = DateTimeOffset.UnixEpoch,
        Endpoints = 3,
        Requests = 10,
        Findings =
        [
            new Finding
            {
                RuleId = "API1-BOLA", Title = "Usuário acessa objeto de outro usuário", Severity = Severity.High,
                Category = Owasp.Api1, Cwe = 639, Endpoint = "GET /a/{id}", Description = "d", Remediation = "r",
                Evidence = "<script>alert(1)</script>",
            },
        ],
    };

    [Fact]
    public void Sarif_has_rule_result_and_severity()
    {
        using var doc = JsonDocument.Parse(Reports.ToSarif(Sample()));
        var run = doc.RootElement.GetProperty("runs")[0];
        var rule = run.GetProperty("tool").GetProperty("driver").GetProperty("rules")[0];
        Assert.Equal("API1-BOLA", rule.GetProperty("id").GetString());
        Assert.Equal("8.0", rule.GetProperty("properties").GetProperty("security-severity").GetString());
        Assert.Equal("error", run.GetProperty("results")[0].GetProperty("level").GetString());
    }

    [Fact]
    public void Html_escapes_evidence()
    {
        var html = Reports.ToHtml(Sample());
        Assert.DoesNotContain("<script>alert(1)</script>", html);
        Assert.Contains("&lt;script&gt;", html);
    }

    [Fact]
    public void Json_round_trip_and_merge()
    {
        var report = Reports.FromJson(Reports.ToJson(Sample()));
        var zap = new Finding
        {
            RuleId = "ZAP-10021", Title = "X-Content-Type-Options Header Missing", Severity = Severity.Low,
            Category = Owasp.Api8, Endpoint = "GET /a/1", Description = "d", Source = "zap",
        };
        var merged = Reports.Merge(report, [zap, zap]);
        Assert.Equal(2, merged.Findings.Count);
        Assert.Equal("D", merged.Grade);
    }

    [Fact]
    public void Counts_sensitive_keys_in_nested_json()
    {
        var keys = SensitiveDataCheck.SensitiveKeys("""{"user":{"name":"a","passwordHash":"x","tokens":[{"refresh_token":"y"}]}}""").ToList();
        Assert.Contains("passwordHash", keys);
        Assert.Contains("refresh_token", keys);
        Assert.DoesNotContain("name", keys);
    }
}

public class ZapBridgeContractTests
{
    /// <summary>Mesmo formato que zap/zap_to_shield.py produz.</summary>
    [Fact]
    public void Reads_findings_written_by_the_python_bridge()
    {
        const string json = """
            [{"ruleId":"ZAP-40018","title":"SQL Injection","severity":"High","category":"API8:2023 Security Misconfiguration",
              "cwe":89,"endpoint":"GET /api/accounts/{id}","description":"d","evidence":"e","remediation":"r","source":"zap"},
             {"ruleId":"ZAP-10021","title":"X","severity":"Low","category":"API8:2023 Security Misconfiguration",
              "cwe":null,"endpoint":"GET /api/products","description":"d","evidence":"","remediation":"","source":"zap"}]
            """;
        var findings = JsonSerializer.Deserialize<List<Finding>>(json, Reports.Json)!;
        Assert.Equal(Severity.High, findings[0].Severity);
        Assert.Equal(89, findings[0].Cwe);
        Assert.Null(findings[1].Cwe);
    }
}
