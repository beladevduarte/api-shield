using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ApiShield.Checks;

/// <summary>Leitura de JWT sem dependência externa, só para as verificações.</summary>
public static class Jwt
{
    public static bool TryParse(string token, out JsonElement header, out JsonElement payload)
    {
        header = payload = default;
        var parts = token.Split('.');
        if (parts.Length != 3) return false;
        try
        {
            header = JsonDocument.Parse(Base64UrlDecode(parts[0])).RootElement.Clone();
            payload = JsonDocument.Parse(Base64UrlDecode(parts[1])).RootElement.Clone();
            return true;
        }
        catch (Exception e) when (e is FormatException or JsonException)
        {
            return false;
        }
    }

    /// <summary>Mesmo payload, cabeçalho alg=none e assinatura vazia.</summary>
    public static string WithAlgNone(string token)
    {
        var payload = token.Split('.')[1];
        var header = Base64UrlEncode("{\"alg\":\"none\",\"typ\":\"JWT\"}"u8.ToArray());
        return $"{header}.{payload}.";
    }

    public static bool VerifyHs256(string token, string secret)
    {
        var parts = token.Split('.');
        if (parts.Length != 3) return false;
        var expected = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"));
        byte[] actual;
        try { actual = Base64UrlDecode(parts[2]); }
        catch (FormatException) { return false; }
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }

    public static string SignHs256(string headerJson, string payloadJson, string secret)
    {
        var h = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));
        var p = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
        var sig = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.ASCII.GetBytes($"{h}.{p}"));
        return $"{h}.{p}.{Base64UrlEncode(sig)}";
    }

    public static byte[] Base64UrlDecode(string s)
    {
        s = s.Replace('-', '+').Replace('_', '/');
        s = s.PadRight(s.Length + (4 - s.Length % 4) % 4, '=');
        return Convert.FromBase64String(s);
    }

    public static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
