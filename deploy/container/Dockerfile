# Keyway server container (A21). UNTESTED: no container runtime was available where this was written.
# Build from the repository root:   docker build -f deploy/container/Dockerfile -t keyway-server .
# Programs: keyway-server (default), keyway-connector, keyway-agent; choose with --entrypoint.
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY . .
RUN dotnet publish src/keyway-server/keyway-server.csproj -c Release -o /out -r linux-x64 --self-contained true -p:InvariantGlobalization=true \
 && dotnet publish src/keyway-connector/keyway-connector.csproj -c Release -o /out -r linux-x64 --self-contained true -p:InvariantGlobalization=true \
 && dotnet publish src/keyway-agent/keyway-agent.csproj -c Release -o /out -r linux-x64 --self-contained true -p:InvariantGlobalization=true \
 && cp -R web /out/web && rm -f /out/*.pdb

FROM mcr.microsoft.com/dotnet/runtime-deps:10.0
RUN groupadd --system --gid 10001 keyway && useradd --system --uid 10001 --gid keyway --home-dir /data --no-create-home keyway \
 && mkdir -p /data && chown keyway:keyway /data
COPY --from=build /out /opt/keyway
USER 10001:10001
ENV KEYWAY_DATA=/data DOTNET_CLI_TELEMETRY_OPTOUT=1
VOLUME ["/data"]
# control 7443, relay 7444, console 7480 (keep it private), API 7481 (SSO callback, SCIM, REST, browser access), WebSocket 7445
EXPOSE 7443 7444 7481 7445
ENTRYPOINT ["/opt/keyway/keyway-server"]
CMD ["serve", "--data", "/data"]
