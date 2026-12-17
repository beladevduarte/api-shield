// VulnerableBank: API de banco de mentira para treinar e validar o API Shield.
//
// Com Bank:Secure=false (padrão) ela tem uma falha de cada categoria do OWASP API
// Top 10. Com Bank:Secure=true as mesmas rotas aplicam a correção. Rodar o scan
// nos dois modos mostra o antes e o depois de cada vulnerabilidade.
//
// Não publique esta API em rede aberta.

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;
using VulnerableBank;

var builder = WebApplication.CreateBuilder(args);
var secure = builder.Configuration.GetValue<bool>("Bank:Secure");

// Segredo fraco e fixo no modo vulnerável; aleatório no modo seguro.
var jwtSecret = secure ? Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) : "secret123";
var tokens = new TokenService(jwtSecret, secure);
var store = new BankStore();

builder.Services.AddProblemDetails();
if (secure)
{
    builder.WebHost.ConfigureKestrel(o => o.AddServerHeader = false);
    builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.WithOrigins("https://bank.example").AllowAnyHeader()));
    builder.Services.AddRateLimiter(o =>
    {
        o.RejectionStatusCode = 429;
        o.AddPolicy("strict", ctx => RateLimitPartition.GetFixedWindowLimiter(
            ctx.Connection.RemoteIpAddress?.ToString() ?? "local",
            _ => new FixedWindowRateLimiterOptions { PermitLimit = 20, Window = TimeSpan.FromMinutes(1) }));
    });
}

var app = builder.Build();

if (secure)
{
    app.UseExceptionHandler();
    app.UseCors();
    app.UseRateLimiter();
    app.Use(async (ctx, next) =>
    {
        ctx.Response.Headers.XContentTypeOptions = "nosniff";
        ctx.Response.Headers.CacheControl = "no-store";
        await next();
    });
}
else
{
    app.UseDeveloperExceptionPage();
    // CORS "liberado": devolve a origem que pedir, com credenciais.
    app.Use(async (ctx, next) =>
    {
        if (ctx.Request.Headers.Origin is { Count: > 0 } origin)
        {
            ctx.Response.Headers.AccessControlAllowOrigin = origin.ToString();
            ctx.Response.Headers.AccessControlAllowCredentials = "true";
        }
        await next();
    });
}

// Autenticação: lê o Bearer e guarda o usuário em HttpContext.Items.
app.Use(async (ctx, next) =>
{
    var auth = ctx.Request.Headers.Authorization.ToString();
    if (auth.StartsWith("Bearer ", StringComparison.Ordinal) && tokens.Validate(auth[7..]) is int userId)
        ctx.Items["user"] = store.Users[userId];
    await next();
});

static User? Current(HttpContext ctx) => ctx.Items["user"] as User;

app.MapGet("/openapi.json", () => Results.File(Path.Combine(AppContext.BaseDirectory, "openapi.json"), "application/json"));
app.MapGet("/health", () => Results.Ok(new { status = "ok", secure }));

var login = app.MapPost("/api/auth/login", (LoginRequest req) =>
{
    var user = store.Users.Values.FirstOrDefault(u => u.Username == req.Username);
    if (user is null || !BankStore.CheckPassword(user, req.Password)) return Results.Unauthorized();
    return Results.Ok(new { token = tokens.Issue(user) });
});

app.MapGet("/api/users/me", (HttpContext ctx) =>
    Current(ctx) is { } u ? Results.Ok(secure ? Views.Public(u) : u) : Results.Unauthorized());

app.MapPatch("/api/users/me", async (HttpContext ctx) =>
{
    if (Current(ctx) is not { } u) return Results.Unauthorized();
    var body = await JsonNode.ParseAsync(ctx.Request.Body) as JsonObject ?? [];
    if (body["displayName"]?.GetValue<string>() is { } name) u.DisplayName = name;
    if (!secure)
    {
        // Falha de mass assignment: copia qualquer campo que vier.
        if (body["role"]?.GetValue<string>() is { } role) u.Role = role;
        if (body["isAdmin"]?.GetValue<bool>() is true) u.Role = "admin";
    }
    return Results.Ok(secure ? Views.Public(u) : u);
});

app.MapGet("/api/accounts/{id}", (string id, HttpContext ctx) => AccountRoute(id, ctx, a => a));
app.MapGet("/api/accounts/{id}/transactions", (string id, HttpContext ctx) =>
    AccountRoute(id, ctx, a => store.Transactions.Where(t => t.AccountId == a.Id).ToList()));

IResult AccountRoute(string id, HttpContext ctx, Func<Account, object> view)
{
    if (Current(ctx) is not { } u) return Results.Unauthorized();
    int accountId;
    if (secure)
    {
        if (!int.TryParse(id, out accountId)) return Results.Problem("id inválido", statusCode: 400);
    }
    else
    {
        accountId = int.Parse(id); // estoura com stack trace na página de exceção
    }
    if (!store.Accounts.TryGetValue(accountId, out var account)) return Results.NotFound();
    // BOLA: no modo vulnerável não confere o dono.
    if (secure && account.OwnerId != u.Id) return Results.NotFound();
    return Results.Ok(view(account));
}

app.MapGet("/api/admin/users", (HttpContext ctx) =>
{
    if (Current(ctx) is not { } u) return Results.Unauthorized();
    if (secure && u.Role != "admin") return Results.StatusCode(403);
    return Results.Ok(secure ? store.Users.Values.Select(Views.Public) : store.Users.Values);
});

var products = app.MapGet("/api/products", (int? limit) =>
{
    var take = secure ? Math.Clamp(limit ?? 20, 1, 100) : limit ?? 20;
    return Results.Ok(store.Products.Take(take));
});

app.MapGet("/api/v1/legacy/export", (HttpContext ctx) =>
{
    if (secure) return Results.StatusCode(410);
    return Current(ctx) is null ? Results.Unauthorized() : Results.Ok(store.Accounts.Values);
});

var webhooks = new ConcurrentBag<object>();
app.MapPost("/api/webhooks", (JsonObject body, HttpContext ctx) =>
{
    if (Current(ctx) is null) return Results.Unauthorized();
    // A URL só é guardada. Esta API nunca faz requisição para ela.
    webhooks.Add(body);
    return Results.Created("/api/webhooks", body);
});

if (!secure)
{
    // Rota de depuração esquecida no ar, fora do contrato.
    app.MapGet("/api/debug/config", () => Results.Ok(new
    {
        environment = app.Environment.EnvironmentName,
        jwtSecret,
        database = "Server=db;User=sa;Password=Bank@123",
    }));
}
else
{
    login.RequireRateLimiting("strict");
    products.RequireRateLimiting("strict");
}

app.Run();

namespace VulnerableBank
{
    public sealed record LoginRequest(string Username, string Password);

    public sealed class User
    {
        public int Id { get; init; }
        public required string Username { get; init; }
        public required string DisplayName { get; set; }
        public required string Role { get; set; }
        public required string PasswordHash { get; init; }
        public required string Email { get; init; }
    }

    public sealed record Account(int Id, int OwnerId, string Iban, decimal Balance);
    public sealed record Transaction(int Id, int AccountId, DateOnly Date, string Description, decimal Amount);
    public sealed record Product(int Id, string Name, decimal Price);

    public static class Views
    {
        public static object Public(User u) => new { u.Id, u.Username, u.DisplayName };
    }

    public sealed class BankStore
    {
        public Dictionary<int, User> Users { get; } = new[]
        {
            NewUser(1, "alice", "Alice", "user", "alice-pass"),
            NewUser(2, "bob", "Bob", "user", "bob-pass"),
            NewUser(3, "carol", "Carol", "admin", "carol-pass"),
        }.ToDictionary(u => u.Id);

        public Dictionary<int, Account> Accounts { get; } = new()
        {
            [101] = new(101, 1, "BR00 0000 0000 0101", 2350.10m),
            [102] = new(102, 2, "BR00 0000 0000 0102", 18.75m),
            [103] = new(103, 3, "BR00 0000 0000 0103", 99000m),
        };

        public List<Transaction> Transactions { get; } =
        [
            new(1, 101, new DateOnly(2026, 12, 1), "Salário", 5200m),
            new(2, 101, new DateOnly(2026, 12, 3), "Aluguel", -1800m),
            new(3, 102, new DateOnly(2026, 12, 2), "Mercado", -230.4m),
        ];

        public List<Product> Products { get; } =
            Enumerable.Range(1, 2000).Select(i => new Product(i, $"Produto {i}", 10 + i % 90)).ToList();

        private static User NewUser(int id, string name, string display, string role, string password) => new()
        {
            Id = id, Username = name, DisplayName = display, Role = role, Email = $"{name}@bank.example",
            PasswordHash = Hash(password),
        };

        private static string Hash(string password) =>
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(password))).ToLowerInvariant();

        public static bool CheckPassword(User u, string password) => u.PasswordHash == Hash(password);
    }

    /// <summary>JWT HS256 feito à mão para deixar as falhas visíveis no código.</summary>
    public sealed class TokenService(string secret, bool secure)
    {
        public string Issue(User u)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var lifetime = secure ? 15 * 60 : 30 * 24 * 3600;
            var header = Enc("{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
            var payload = Enc(JsonSerializer.Serialize(new { sub = u.Id, name = u.Username, role = u.Role, iat = now, exp = now + lifetime }));
            return $"{header}.{payload}.{Sign($"{header}.{payload}")}";
        }

        public int? Validate(string token)
        {
            var parts = token.Split('.');
            if (parts.Length != 3) return null;
            try
            {
                using var header = JsonDocument.Parse(Dec(parts[0]));
                using var payload = JsonDocument.Parse(Dec(parts[1]));
                var alg = header.RootElement.GetProperty("alg").GetString();

                if (alg == "none" && !secure)
                {
                    // Falha clássica: confia no algoritmo que o próprio token declara.
                }
                else if (alg != "HS256" || !CryptographicOperations.FixedTimeEquals(
                             Encoding.ASCII.GetBytes(Sign($"{parts[0]}.{parts[1]}")), Encoding.ASCII.GetBytes(parts[2])))
                {
                    return null;
                }

                var p = payload.RootElement;
                if (secure && p.GetProperty("exp").GetInt64() < DateTimeOffset.UtcNow.ToUnixTimeSeconds()) return null;
                return p.GetProperty("sub").GetInt32();
            }
            catch (Exception e) when (e is JsonException or FormatException or KeyNotFoundException or InvalidOperationException)
            {
                return null;
            }
        }

        private string Sign(string data) =>
            Enc(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.ASCII.GetBytes(data)));

        private static string Enc(string s) => Enc(Encoding.UTF8.GetBytes(s));
        private static string Enc(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        private static byte[] Dec(string s)
        {
            s = s.Replace('-', '+').Replace('_', '/');
            return Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
        }
    }
}

public partial class Program;
