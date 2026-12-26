# API Shield

[![ci](https://github.com/beladevduarte/api-shield/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/beladevduarte/api-shield/actions/workflows/ci.yml)
[![dast](https://github.com/beladevduarte/api-shield/actions/workflows/dast.yml/badge.svg?branch=main)](https://github.com/beladevduarte/api-shield/actions/workflows/dast.yml)

Scanner de segurança de APIs guiado pelo contrato OpenAPI. Lê as rotas, entende
quais exigem autenticação e testa as falhas do **OWASP API Security Top 10
(2023)** que scanners genéricos não pegam sem contexto: um usuário lendo dados de
outro, usuário comum chamando rota administrativa, campo privilegiado aceito na
escrita, JWT forjável. Os achados do **OWASP ZAP** entram no mesmo relatório.

> *API security scanner driven by the OpenAPI contract. It finds the authorization flaws of the OWASP API Security Top 10 that generic scanners miss, and reports them as HTML, Markdown and SARIF. C#, Python, OWASP ZAP and Docker.*

![Relatório do API Shield com nota F: JWT sem assinatura aceito e segredo fraco, com evidência e correção](docs/telas/relatorio.png)

**Stack:** C# / .NET 10 · Python · OWASP ZAP · Docker · GitHub Actions

> Use somente em APIs suas ou com autorização por escrito do dono. O scanner
> recusa qualquer host fora de `localhost` que não esteja num arquivo de escopo.

## O resultado

O repositório traz uma API de banco com falhas plantadas e a mesma API corrigida. O pipeline roda o scanner e o OWASP ZAP nas duas:

| | Nota | Crítica | Alta | Média |
|---|---|---|---|---|
| VulnerableBank com falhas | **F** | 2 | 8 | 4 |
| VulnerableBank corrigida | **A** | 0 | 0 | 0 |

Se a versão com falhas passar, ou a corrigida reprovar, o CI quebra. A imagem acima é o relatório gerado por essa execução.

## O que é verificado

| Categoria OWASP 2023 | Regra | Como |
|---|---|---|
| API1 · Broken Object Level Authorization | `API1-BOLA` | Lê o objeto com o token do dono e depois com o token de outro usuário. Resposta igual = falha. |
| API2 · Broken Authentication | `API2-NO-AUTH`, `API2-INVALID-TOKEN` | Rotas que o contrato declara protegidas, chamadas sem token e com token inválido. |
| | `API2-JWT-ALG-NONE` | Reenvia o token do usuário com `alg=none` e sem assinatura. |
| | `API2-JWT-WEAK-SECRET` | Confere offline se o segredo HS256 do token está numa lista de segredos padrão (o segredo nunca aparece inteiro no relatório). |
| | `API2-JWT-LIFETIME` | Token sem `exp` ou com validade acima de 24 h. |
| API3 · Broken Object Property Level Authorization | `API3-EXCESSIVE-DATA` | Respostas com hash de senha, segredos, tokens, cartão. |
| | `API3-MASS-ASSIGNMENT` | Envia `role`/`isAdmin` fora do contrato num PATCH/PUT. Só com `--allow-writes`. |
| API4 · Unrestricted Resource Consumption | `API4-NO-RATE-LIMIT`, `API4-UNBOUNDED-PAGE` | Rajada de requisições sem 429; `limit=100000` atendido por inteiro. |
| API5 · Broken Function Level Authorization | `API5-BFLA` | Rotas administrativas (caminho, tag ou `x-required-role`) chamadas por usuário comum. |
| API7 · Server Side Request Forgery | `API7-SSRF-SURFACE` | Campos que recebem URL, para revisão manual. O scanner não dispara SSRF. |
| API8 · Security Misconfiguration | `API8-CORS-REFLECT`, `API8-VERBOSE-ERROR`, `API8-NOSNIFF`, `API8-HSTS`, `API8-CACHE`, `API8-BANNER` | CORS refletindo origem com credenciais, stack trace em erro, cabeçalhos de segurança. |
| API9 · Improper Inventory Management | `API9-DEPRECATED-LIVE`, `API9-EXPOSED-PATH`, `API9-HTTP-SERVER` | Rota obsoleta ainda no ar, `/.env` e rotas de depuração fora do contrato, servidor sem TLS. |
| Injeção, XSS e regras passivas | `ZAP-*` | OWASP ZAP (`zap-api-scan.py`) convertido por `zap/zap_to_shield.py`. |

Cada achado traz categoria, CWE, evidência (requisição e trecho da resposta, sem
o cabeçalho de autorização) e a correção com o trecho equivalente em ASP.NET Core.

## Relatórios

`report.json`, `report.md`, `report.html` (autocontido, para mandar a quem não
usa terminal) e `report.sarif`, que o GitHub Code Scanning importa e mostra na
aba Security do repositório. A nota vai de **A** (nada acima de informativo) a
**F** (algum achado crítico). `--fail-on <severidade>` sai com código 2 para
barrar o pipeline, e com código 3 se uma verificação não pôde ser concluída (token
vencido, contrato com caminho base diferente do alvo). Alvo que não responde é
erro, não nota A.

## Laboratório: VulnerableBank

`demo/VulnerableBank` é uma API de banco de mentira com uma falha plantada em
cada categoria. Com `Bank__Secure=true` as mesmas rotas aplicam a correção
(checagem de dono, papel de admin, DTOs, limite de taxa, CORS fixo,
`UseExceptionHandler`, JWT com algoritmo fixo e segredo aleatório). O CI roda o
scan nos dois modos: o vulnerável precisa reprovar com nota F e o seguro precisa
passar. É o teste de que o scanner acha as falhas e de que as correções funcionam.

```
Nota F · 19 achados (crítica 2, alta 8, média 4, baixa 3, info 2)
  [Crítica] API2-JWT-ALG-NONE      *
  [Crítica] API2-JWT-WEAK-SECRET   *
  [Alta   ] API1-BOLA              GET /api/accounts/{id}
  [Alta   ] API1-BOLA              GET /api/accounts/{id}/transactions
  [Alta   ] API3-EXCESSIVE-DATA    GET /api/users/me
  [Alta   ] API3-MASS-ASSIGNMENT   PATCH /api/users/me
  [Alta   ] API5-BFLA              GET /api/admin/users
  [Alta   ] API8-CORS-REFLECT      *
  [Alta   ] API9-EXPOSED-PATH      GET /api/debug/config
  ...
```

## Rodando

```bash
# laboratório completo em Docker
docker compose up -d bank
docker compose run --rm shield                 # relatórios em ./reports
docker compose --profile zap run --rm zap      # relatório do ZAP em ./zap/out
python zap/zap_to_shield.py zap/out/zap-report.json -o zap/out/zap-findings.json
dotnet run --project src/ApiShield.Cli -- merge --report reports/report.json --findings zap/out/zap-findings.json

# na sua API
dotnet run --project src/ApiShield.Cli -- scan \
  --spec https://localhost:5001/swagger/v1/swagger.json --target https://localhost:5001 \
  --token-a <jwt usuário A> --token-b <jwt usuário B> --owned id=<id de um objeto do A> \
  --fail-on high
```

Para alvos fora da máquina local, crie um arquivo como `scope.example.txt`, com
quem autorizou o teste e os hosts liberados, e passe `--scope`. O scanner confere
o escopo em toda requisição e não segue redirecionamentos sozinho.

### No pipeline da sua API

```yaml
- run: dotnet run --project api-shield/src/ApiShield.Cli -- scan --spec openapi.json
       --target http://localhost:8080 --token-a ${{ secrets.TEST_TOKEN_A }}
       --token-b ${{ secrets.TEST_TOKEN_B }} --owned id=1 --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: reports/report.sarif }
```

## Por que estas decisões

- **Contrato primeiro.** O OpenAPI diz quais rotas deveriam exigir login e quais
  campos o cliente pode enviar. Sem isso, "respondeu 200" não diz se é falha.
- **Dois usuários reais para BOLA.** É a falha número um do Top 10 e nenhum
  scanner acha só com um token: é preciso tentar ler o objeto de outra pessoa.
- **Somente leitura por padrão.** Testes que alteram dados exigem
  `--allow-writes`, pensados para ambiente de homologação.
- **ZAP em vez de reinventar.** O ZAP já tem centenas de regras de injeção e
  passivas; o API Shield cobre a lógica de autorização que depende de contexto.
- **Sem dependências no núcleo.** Só `System.Text.Json` e `HttpClient`; o
  executável roda em qualquer lugar com o runtime do .NET.

## Estrutura

```
src/ApiShield.Core      leitura do OpenAPI, escopo, cliente HTTP, verificações e relatórios
src/ApiShield.Cli       linha de comando (scan e merge)
demo/VulnerableBank     API de laboratório com modo vulnerável e modo corrigido
tests/ApiShield.Tests   testes unitários e scan ponta a ponta contra a VulnerableBank
zap/                    execução do OWASP ZAP e conversão do relatório (Python)
```

## Testes

```bash
dotnet test ApiShield.slnx
cd zap && pip install -r requirements-dev.txt && python -m pytest -q
```

## Licença

Todos os direitos reservados. O código está público para leitura e avaliação; para reutilizar, peça autorização. Veja o arquivo [LICENSE](LICENSE).
