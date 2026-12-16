#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fallback build WITHOUT a .NET SDK (Windows only): the C# 5 compiler that ships with Windows against the installed
# .NET 10 runtime. It leaves out the BouncyCastle provider, so it only runs where the OS has ML-KEM/ML-DSA.
# Normal builds: tools/build.sh. Usage: tools/build-nosdk.sh [test]
set -euo pipefail
cd "$(dirname "$0")/.."
CSC=/c/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe
RT=$(ls -d "/c/Program Files/dotnet/shared/Microsoft.NETCore.App/10."* 2>/dev/null | sort -V | tail -1)
[ -n "$RT" ] || { echo "No .NET 10 runtime found"; exit 1; }
RTW=$(cygpath -m "$RT")
VER=$(basename "$RT")
OUT=bin; mkdir -p "$OUT"
REFS=(System.Runtime System.Private.CoreLib System.Console System.Security.Cryptography System.Collections
      System.Collections.Concurrent System.Linq System.Net.Primitives System.Net.Sockets System.Net.Http
      System.Net.NameResolution System.Net.NetworkInformation System.Net.Security System.Text.Json System.Memory
      System.Threading System.Threading.Thread System.Diagnostics.Process System.ComponentModel.Primitives
      System.Text.RegularExpressions System.Runtime.InteropServices System.IO.Compression System.Web.HttpUtility
      System.Text.Encoding.Extensions System.Runtime.Numerics System.Threading.ThreadPool System.Diagnostics.StackTrace System.Private.Uri
      System.IO.FileSystem System.Runtime.Extensions System.Net.Requests System.Net.Ping System.Linq.Expressions System.ObjectModel System.Collections.NonGeneric System.Diagnostics.Tracing System.IO.FileSystem.DriveInfo System.Runtime.InteropServices.RuntimeInformation Microsoft.Win32.Primitives
      System.Net.WebSockets System.Net.WebSockets.Client System.Net.WebProxy System.Security.Principal.Windows System.Security.Claims
      System.Xml.ReaderWriter System.Private.Xml System.Xml.Linq System.Private.Xml.Linq)
# Sources this build leaves out: the BouncyCastle cross-provider tests (there is no BouncyCastle here, see above).
SKIP=(tests/CryptoInteropTests.cs)
common_rsp() {
  echo "-nologo -nostdlib -optimize+ -warn:4 -nowarn:1685,1701,1702 -utf8output"
  for r in "${REFS[@]}"; do echo "-r:\"$RTW/${r}.dll\""; done
}
runtimeconfig() {
  printf '{"runtimeOptions":{"tfm":"net10.0","framework":{"name":"Microsoft.NETCore.App","version":"%s"},"configProperties":{"System.Globalization.Invariant":true}}}\n' "$VER" > "$OUT/$1.runtimeconfig.json"
}
build() { # name kind(library|exe) srcdir [extra refs...]
  if [ -z "$(find "$3" -name "*.cs" 2>/dev/null | head -1)" ]; then echo "skip $1 (no sources yet)"; return 0; fi
  local name=$1 kind=$2 dir=$3; shift 3
  local rsp="$OUT/$name.rsp"; local outw; outw=$(cygpath -m "$PWD/$OUT")
  { common_rsp; echo "-t:$kind -out:\"$outw/$name.dll\""
    for r in "$@"; do echo "-r:\"$outw/$r.dll\""; done
    find "$dir" -name '*.cs' | sort | while read -r f; do
      case " ${SKIP[*]} " in *" $f "*) continue;; esac
      echo "\"$(cygpath -w "$PWD/$f")\""
    done; } > "$rsp"
  "$CSC" -noconfig @"$rsp" | grep -vE 'warning CS1685|^$' || true
  [ -f "$OUT/$name.dll" ] || { echo "BUILD FAILED: $name"; exit 1; }
  [ "$kind" = exe ] && runtimeconfig "$name"
  echo "built $OUT/$name.dll"
}
rm -f "$OUT"/*.dll
build Keyway.Core library src/Keyway.Core
build Keyway.Server library src/Keyway.Server Keyway.Core
build Keyway.Node library src/Keyway.Node Keyway.Core
build keyway-server exe src/keyway-server Keyway.Core Keyway.Server Keyway.Node
build keyway-connector exe src/keyway-connector Keyway.Core Keyway.Node
build keyway-agent exe src/keyway-agent Keyway.Core Keyway.Node
build keyway exe src/keyway Keyway.Core Keyway.Node
build keyway-tests exe tests Keyway.Core Keyway.Server Keyway.Node
rm -f "$OUT"/*.rsp
if [ "${1:-}" = test ]; then dotnet "$OUT/keyway-tests.dll" "${@:2}"; fi
