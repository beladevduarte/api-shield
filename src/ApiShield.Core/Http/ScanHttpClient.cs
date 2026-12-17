using System.Net;
using System.Text;
using ApiShield.Scope;

namespace ApiShield.Http;

public sealed record Exchange(string Method, string Url, int Status, IReadOnlyDictionary<string, string> Headers, string Body)
{
    public bool Ok => Status is >= 200 and < 300;

    public string Header(string name) =>
        Headers.TryGetValue(name.ToLowerInvariant(), out var v) ? v : "";

    /// <summary>Resumo para o relatório, sem cabeçalho de autorização e com corpo cortado.</summary>
    public string Summary(int bodyChars = 300) =>
        $"{Method} {Url} -> {Status}" + (Body.Length > 0 ? $"\n{Truncate(Body, bodyChars)}" : "");

    private static string Truncate(string s, int n) => s.Length <= n ? s : s[..n] + "…";
}

/// <summary>
/// Cliente HTTP do scanner: confere o escopo antes de cada requisição, não segue
/// redirecionamento sozinho, respeita um intervalo mínimo entre chamadas e guarda
/// as respostas para as verificações passivas.
/// </summary>
public sealed class ScanHttpClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly ScopeGuard _scope;
    private readonly TimeSpan _delay;
    private readonly List<Exchange> _history = [];
    private readonly Lock _lock = new();
    private DateTime _last = DateTime.MinValue;

    public ScanHttpClient(Uri baseUri, ScopeGuard scope, HttpMessageHandler? handler = null, TimeSpan? delay = null)
    {
        _scope = scope;
        _scope.Ensure(baseUri);
        handler ??= new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false };
        _http = new HttpClient(handler) { BaseAddress = baseUri, Timeout = TimeSpan.FromSeconds(20) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("api-shield/1.0 (+authorized security test)");
        _delay = delay ?? TimeSpan.Zero;
    }

    public Uri BaseUri => _http.BaseAddress!;
    public int RequestCount { get { lock (_lock) return _history.Count; } }
    public IReadOnlyList<Exchange> History { get { lock (_lock) return [.. _history]; } }

    public async Task<Exchange> SendAsync(string method, string path, string? bearer = null,
        string? jsonBody = null, IDictionary<string, string>? headers = null, CancellationToken ct = default)
    {
        var uri = new Uri(BaseUri, path.TrimStart('/'));
        _scope.Ensure(uri);
        await ThrottleAsync(ct);

        using var req = new HttpRequestMessage(new HttpMethod(method), uri);
        if (bearer is not null) req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {bearer}");
        foreach (var (k, v) in headers ?? new Dictionary<string, string>())
            req.Headers.TryAddWithoutValidation(k, v);
        if (jsonBody is not null) req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");

        Exchange ex;
        try
        {
            using var resp = await _http.SendAsync(req, ct);
            var body = await resp.Content.ReadAsStringAsync(ct);
            var all = resp.Headers.Concat(resp.Content.Headers)
                .GroupBy(h => h.Key.ToLowerInvariant())
                .ToDictionary(g => g.Key, g => string.Join(", ", g.SelectMany(h => h.Value)));
            ex = new Exchange(method, uri.PathAndQuery, (int)resp.StatusCode, all, body);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            ex = new Exchange(method, uri.PathAndQuery, 0, new Dictionary<string, string>(), e.Message);
        }

        lock (_lock) _history.Add(ex);
        return ex;
    }

    private async Task ThrottleAsync(CancellationToken ct)
    {
        if (_delay == TimeSpan.Zero) return;
        TimeSpan wait;
        lock (_lock)
        {
            var next = _last + _delay;
            wait = next - DateTime.UtcNow;
            _last = wait > TimeSpan.Zero ? next : DateTime.UtcNow;
        }
        if (wait > TimeSpan.Zero) await Task.Delay(wait, ct);
    }

    public static bool IsDenied(int status) => status is (int)HttpStatusCode.Unauthorized or (int)HttpStatusCode.Forbidden;

    public void Dispose() => _http.Dispose();
}
