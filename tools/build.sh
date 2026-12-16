#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Keyway build with the .NET 10 SDK (dotnet on PATH, or ~/.dotnet). Output: bin/*.dll, run with `dotnet bin/<name>.dll`.
# Every project is LangVersion 5 (Directory.Build.props). Packages for each OS: tools/package.sh.
# Usage: tools/build.sh [test [filter]]          No SDK on a Windows box? tools/build-nosdk.sh
set -euo pipefail
cd "$(dirname "$0")/.."
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
DOTNET=""
for c in "$HOME/.dotnet/dotnet" "$HOME/.dotnet/dotnet.exe" "$(command -v dotnet 2>/dev/null || true)"; do
  if [ -n "$c" ] && [ -x "$c" ] && "$c" --list-sdks 2>/dev/null | grep -q '^10\.'; then DOTNET=$c; break; fi
done
[ -n "$DOTNET" ] || { echo "No .NET 10 SDK found. Install one (https://dot.net) or, on Windows, use tools/build-nosdk.sh"; exit 1; }
OUT=bin; rm -rf "$OUT"; mkdir -p "$OUT"
for p in src/keyway-server/keyway-server.csproj src/keyway-connector/keyway-connector.csproj \
         src/keyway-agent/keyway-agent.csproj src/keyway/keyway.csproj tests/keyway-tests.csproj; do
  if ! log=$("$DOTNET" publish "$p" -c Release -o "$OUT" --nologo -v quiet -p:UseAppHost=false 2>&1) || echo "$log" | grep -qE ": (error|warning) "; then
    echo "$log" | grep -E ": (error|warning) " | sort -u; echo "BUILD FAILED: $p"; exit 1
  fi
  echo "built $p"
done
if [ "${1:-}" = test ]; then "$DOTNET" "$OUT/keyway-tests.dll" "${@:2}"; fi
