FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY Directory.Build.props ./
COPY src/ApiShield.Core/ src/ApiShield.Core/
COPY src/ApiShield.Cli/ src/ApiShield.Cli/
RUN dotnet publish src/ApiShield.Cli -c Release -o /out

FROM mcr.microsoft.com/dotnet/runtime:10.0
# curl só para o script de demonstração fazer login na API de teste.
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
WORKDIR /work
COPY --from=build /out /app
USER app
ENTRYPOINT ["dotnet", "/app/api-shield.dll"]
