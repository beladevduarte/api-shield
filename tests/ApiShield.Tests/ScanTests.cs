using ApiShield.Model;

namespace ApiShield.Tests;

public class ScanTests
{
    [Fact]
    public async Task Vulnerable_bank_has_one_finding_per_planted_flaw()
    {
        await using var bank = new Bank(secure: false);
        var report = await bank.ScanAsync();
        var ids = report.Findings.Select(f => (f.RuleId, f.Endpoint)).ToList();

        Assert.Contains(("API1-BOLA", "GET /api/accounts/{id}"), ids);
        Assert.Contains(("API1-BOLA", "GET /api/accounts/{id}/transactions"), ids);
        Assert.Contains(("API2-JWT-ALG-NONE", "*"), ids);
        Assert.Contains(("API2-JWT-WEAK-SECRET", "*"), ids);
        Assert.Contains(("API2-JWT-LIFETIME", "*"), ids);
        Assert.Contains(("API3-EXCESSIVE-DATA", "GET /api/users/me"), ids);
        Assert.Contains(("API3-MASS-ASSIGNMENT", "PATCH /api/users/me"), ids);
        Assert.Contains(("API4-NO-RATE-LIMIT", "GET /api/products"), ids);
        Assert.Contains(("API4-UNBOUNDED-PAGE", "GET /api/products"), ids);
        Assert.Contains(("API5-BFLA", "GET /api/admin/users"), ids);
        Assert.Contains(("API7-SSRF-SURFACE", "POST /api/webhooks"), ids);
        Assert.Contains(("API8-CORS-REFLECT", "*"), ids);
        Assert.Contains(("API8-VERBOSE-ERROR", "GET /api/accounts/{id}"), ids);
        Assert.Contains(("API9-DEPRECATED-LIVE", "GET /api/v1/legacy/export"), ids);
        Assert.Contains(("API9-EXPOSED-PATH", "GET /api/debug/config"), ids);

        Assert.Equal("F", report.Grade);
        Assert.Equal(Severity.High, report.Findings.Single(f => f.RuleId == "API8-CORS-REFLECT").Severity);
    }

    [Fact]
    public async Task Secure_bank_only_leaves_the_manual_review_note()
    {
        await using var bank = new Bank(secure: true);
        var report = await bank.ScanAsync();

        Assert.DoesNotContain(report.Findings, f => f.Severity >= Severity.Low);
        Assert.Contains(report.Findings, f => f.RuleId == "API7-SSRF-SURFACE");
        Assert.Equal("A", report.Grade);
    }

    [Fact]
    public async Task Read_only_scan_does_not_try_mass_assignment()
    {
        await using var bank = new Bank(secure: false);
        var report = await bank.ScanAsync(allowWrites: false);

        Assert.DoesNotContain(report.Findings, f => f.RuleId == "API3-MASS-ASSIGNMENT");
        Assert.Contains(report.Notes, n => n.Contains("--allow-writes"));
    }

    [Fact]
    public async Task Missing_second_user_skips_bola_with_a_note()
    {
        await using var bank = new Bank(secure: false);
        var spec = OpenApi.OpenApiLoader.Parse(await bank.CreateClient().GetStringAsync("/openapi.json"));
        var report = await Scanner.RunAsync(spec, new Uri("http://localhost/"), new Scope.ScopeGuard([]),
            new Checks.ScanOptions { TokenA = await bank.LoginAsync("alice") }, bank.Server.CreateHandler(),
            checks: [new Checks.BolaCheck()]);

        Assert.Empty(report.Findings);
        Assert.Contains(report.Notes, n => n.StartsWith("BOLA não testado"));
    }
}
