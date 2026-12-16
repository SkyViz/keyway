#!/bin/sh
# Portable launcher: needs the .NET 10 runtime (dotnet) on PATH.
here=$(dirname "$(readlink -f "$0" 2>/dev/null || realpath "$0" 2>/dev/null || echo "$0")")
exec dotnet "$here/keyway-connector.dll" "$@"
