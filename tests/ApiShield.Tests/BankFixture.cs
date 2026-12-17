using System.Net.Http.Json;
using ApiShield.Checks;
using ApiShield.Model;
using ApiShield.OpenApi;
using ApiShield.Scope;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;

namespace ApiShield.Tests;

/// <summary>Sobe o VulnerableBank em memória, no modo pedido, e roda o scan contra ele.</summary>
public sealed class Bank(bool secure) : WebApplicationFactory<Program>
{
    protected override void ConfigureWebHost(IWebHostBuilder builder) =>
        builder.UseSetting("Bank:Secure", secure ? "true" : "false");

    public async Task<string> LoginAsync(string user)
    {
        var client = CreateClient();
        var resp = await client.PostAsJsonAsync("/api/auth/login", new { username = user, password = $"{user}-pass" });
        resp.EnsureSuccessStatusCode();
        var body = await resp.Content.ReadFromJsonAsync<Dictionary<string, string>>();
        return body!["token"];
    }

    public async Task<ScanReport> ScanAsync(bool allowWrites = true)
    {
        var spec = OpenApiLoader.Parse(await CreateClient().GetStringAsync("/openapi.json"));
        var options = new ScanOptions
        {
            TokenA = await LoginAsync("alice"),
            TokenB = await LoginAsync("bob"),
            OwnedIds = new Dictionary<string, string> { ["id"] = "101" },
            AllowWrites = allowWrites,
        };
        return await Scanner.RunAsync(spec, new Uri("http://localhost/"), new ScopeGuard([]), options, Server.CreateHandler());
    }
}
