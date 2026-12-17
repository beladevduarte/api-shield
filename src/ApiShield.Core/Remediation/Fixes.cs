namespace ApiShield.Remediation;

/// <summary>Recomendações de correção, com o trecho equivalente em ASP.NET Core.</summary>
public static class Fixes
{
    public const string Bola =
        "Verifique no servidor se o objeto pertence ao usuário autenticado antes de devolvê-lo; nunca confie " +
        "no id que vem na URL. Prefira filtrar a consulta pelo dono: " +
        "`db.Accounts.Where(a => a.Id == id && a.OwnerId == userId)`. Em ASP.NET Core, um " +
        "IAuthorizationHandler baseado em recurso centraliza essa regra. Ids aleatórios (UUID) dificultam a " +
        "enumeração, mas não substituem a checagem.";

    public const string NoAuth =
        "Exija autenticação por padrão e libere rotas públicas explicitamente. Em ASP.NET Core: " +
        "`builder.Services.AddAuthorization(o => o.FallbackPolicy = new AuthorizationPolicyBuilder()" +
        ".RequireAuthenticatedUser().Build())` e `[AllowAnonymous]` só onde for público.";

    public const string JwtAlgNone =
        "Fixe o algoritmo aceito na validação e rejeite tokens sem assinatura. Em ASP.NET Core: " +
        "`TokenValidationParameters { ValidAlgorithms = [\"HS256\"], RequireSignedTokens = true, " +
        "ValidateIssuerSigningKey = true }`. Nunca leia o algoritmo do cabeçalho do próprio token para decidir como validar.";

    public const string JwtWeakSecret =
        "Troque o segredo por uma chave aleatória de pelo menos 256 bits guardada em cofre (Key Vault, " +
        "Secrets Manager), invalide os tokens emitidos com a chave antiga e considere RS256/ES256 para que " +
        "só o emissor tenha a chave privada.";

    public const string JwtLifetime =
        "Defina expiração curta (5 a 60 minutos) no token de acesso e use refresh token rotativo para sessões longas.";

    public const string Bfla =
        "Proteja rotas administrativas por papel ou política, não só por estar autenticado: " +
        "`app.MapGroup(\"/api/admin\").RequireAuthorization(p => p.RequireRole(\"admin\"))`. Negue por padrão.";

    public const string ExcessiveData =
        "Devolva DTOs com só os campos que o cliente precisa, em vez da entidade do banco. Hash de senha, " +
        "papéis internos e segredos nunca devem sair da API.";

    public const string MassAssignment =
        "Faça o bind para um DTO de entrada com só os campos editáveis (ex.: `UpdateProfileRequest(string DisplayName)`) " +
        "e copie campo a campo para a entidade. Nunca faça bind direto na entidade.";

    public const string RateLimit =
        "Aplique limite de taxa por usuário e por IP, mais rígido em login. Em ASP.NET Core 7+: " +
        "`builder.Services.AddRateLimiter(...)` com `FixedWindowLimiter` e `app.UseRateLimiter()`; " +
        "responda 429 com Retry-After.";

    public const string Pagination =
        "Imponha um teto no tamanho da página no servidor (ex.: `limit = Math.Clamp(limit, 1, 100)`), " +
        "independentemente do que o cliente pedir.";

    public const string Cors =
        "Use uma lista fixa de origens confiáveis: `policy.WithOrigins(\"https://app.exemplo.com\")`. " +
        "Nunca reflita o cabeçalho Origin, e não combine credenciais com origem coringa.";

    public const string VerboseErrors =
        "Em produção, troque a página de exceção do desenvolvedor por `app.UseExceptionHandler()` com " +
        "`AddProblemDetails()`, devolvendo um id de correlação e registrando o detalhe só no log.";

    public const string Headers =
        "Envie `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` em respostas autenticadas, HSTS em HTTPS " +
        "e remova cabeçalhos que revelam tecnologia (`builder.WebHost.ConfigureKestrel(o => o.AddServerHeader = false)`).";

    public const string Inventory =
        "Mantenha o inventário de rotas em dia: desligue versões e rotas obsoletas (responda 410), " +
        "remova endpoints de depuração do build de produção e publique a documentação só onde for necessário.";

    public const string Ssrf =
        "Valide URLs de saída com lista de destinos permitidos, bloqueie IPs privados e de metadados " +
        "(169.254.169.254) depois de resolver o DNS e desligue redirecionamentos no cliente HTTP.";
}
