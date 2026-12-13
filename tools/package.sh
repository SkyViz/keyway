#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds Keyway packages for every supported OS into dist/: self-contained (no .NET needed on the target) for
# Windows, Linux (glibc and musl/Alpine) and macOS on x64 and ARM64, plus one portable package for any other system
# with a .NET 10 runtime (FreeBSD and others). Writes dist/SHA256SUMS.   Usage: tools/package.sh [RID ...]
set -euo pipefail
cd "$(dirname "$0")/.."
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
DOTNET=""
for c in "$HOME/.dotnet/dotnet" "$HOME/.dotnet/dotnet.exe" "$(command -v dotnet 2>/dev/null || true)"; do
  if [ -n "$c" ] && [ -x "$c" ] && "$c" --list-sdks 2>/dev/null | grep -q '^10\.'; then DOTNET=$c; break; fi
done
[ -n "$DOTNET" ] || { echo "Needs the .NET 10 SDK"; exit 1; }
VER=$(grep -oE 'Version = "[^"]+"' src/Keyway.Node/Home.cs | cut -d'"' -f2)
RIDS=("$@"); [ ${#RIDS[@]} -gt 0 ] || RIDS=(win-x64 win-arm64 linux-x64 linux-arm64 linux-musl-x64 linux-musl-arm64 osx-x64 osx-arm64 portable)
PROGS=(keyway keyway-server keyway-connector keyway-agent)
mkdir -p dist; STAGE=dist/stage; rm -rf "$STAGE"; mkdir -p "$STAGE"
for rid in "${RIDS[@]}"; do
  name=keyway-$VER-$rid; out=$STAGE/$name; mkdir -p "$out"
  for p in "${PROGS[@]}"; do
    if [ "$rid" = portable ]; then extra=(-p:UseAppHost=false); else extra=(-r "$rid" --self-contained true -p:InvariantGlobalization=true); fi
    if ! log=$("$DOTNET" publish "src/$p/$p.csproj" -c Release -o "$out" --nologo -v quiet "${extra[@]}" 2>&1); then
      echo "$log" | grep -E "error" | sort -u | head; echo "PACKAGE FAILED: $rid $p"; exit 1
    fi
  done
  rm -f "$out"/*.pdb
  cp -R web "$out/web"; mkdir -p "$out/docs"
  cp README.md SECURITY.md "$out/"; cp -R LICENSES "$out/LICENSES"
  # F65: the .NET runtime's own license and notices (self-contained packages include the runtime)
  if [ "$rid" != portable ]; then
    rt=$(ls -d "${NUGET_PACKAGES:-$HOME/.nuget/packages}"/microsoft.netcore.app.runtime.$rid/*/ 2>/dev/null | sort -V | tail -1 || true)
    for f in LICENSE.TXT THIRD-PARTY-NOTICES.TXT; do if [ -n "$rt" ] && [ -f "$rt$f" ]; then cp "$rt$f" "$out/LICENSES/dotnet-runtime-$f"; fi; done
  fi
  cp docs/BUILDING.md docs/STATUS.md docs/PROTOCOL.md docs/PLATFORMS.md "$out/docs/" 2>/dev/null || true
  cp policy/examples/org.json "$out/docs/example-policy.json"
  case $rid in
    win-*) cp deploy/packaging/install.ps1 "$out/" ;;
    portable) cp deploy/packaging/install.sh deploy/packaging/install.ps1 "$out/"
              for p in "${PROGS[@]}"; do cp deploy/packaging/$p.sh "$out/"; cp deploy/packaging/portable.cmd "$out/$p.cmd"; done ;;
    *) cp deploy/packaging/install.sh "$out/" ;;
  esac
  ( cd "$STAGE"
    case $rid in
      win-*) rm -f "../$name.zip"; powershell.exe -NoProfile -Command "Compress-Archive -Path '$name' -DestinationPath '../$name.zip' -Force" >/dev/null ;;
      *) # Windows file systems have no execute bit, so set modes explicitly: programs and scripts 755, the rest 644.
         exe=(); for f in "$name"/keyway* "$name"/createdump "$name"/*.sh; do
           case $f in *.dll|*.json|*.pdb|*.cmd|*.ps1) ;; *) [ -f "$f" ] && exe+=("$f") ;; esac; done
         excl=(); for f in "${exe[@]}"; do excl+=(--exclude="$f"); done
         tar --owner=0 --group=0 --mode='u=rwX,go=rX' "${excl[@]}" -cf "../$name.tar" "$name"
         [ ${#exe[@]} -gt 0 ] && tar --owner=0 --group=0 --mode=0755 -rf "../$name.tar" "${exe[@]}"
         gzip -9f "../$name.tar" ;;
    esac )
  echo "packaged $rid"
done
( cd dist && sha256sum keyway-$VER-*.zip keyway-$VER-*.tar.gz 2>/dev/null > SHA256SUMS; ls -la keyway-$VER-* | awk '{printf "%8.1f MB  %s\n", $5/1048576, $9}' )
# F54: sign the checksums when a release key is given (KEYWAY_RELEASE_KEY=path/to/release.key). Verify with:
#   keyway-server release verify dist/SHA256SUMS --pub <published release public key>
if [ -n "${KEYWAY_RELEASE_KEY:-}" ]; then
  "$DOTNET" bin/keyway-server.dll release sign --key "$KEYWAY_RELEASE_KEY" dist/SHA256SUMS
fi
