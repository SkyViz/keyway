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
# F65, vote 8: the Corresponding Source (AGPL-3.0 section 13). One reproducible archive of exactly the files git tracks, as
# they are on disk (the tree that is compiled below), with a manifest of the commit. Every package carries it in source/,
# and the server offers it at /source. Guards: a git checkout, no untracked files (they would be built but left out), and
# nothing that looks like a key, a token or local data.
SRC=keyway-$VER-source; SRCDIR=dist/source
git rev-parse --git-dir >/dev/null 2>&1 || { echo "Needs a git checkout: the source archive is built from the files git tracks"; exit 1; }
UNTRACKED=$(git status --porcelain --untracked-files=all | sed -n 's/^?? //p')
if [ -n "$UNTRACKED" ]; then echo "These untracked files would be built but left out of the source archive. git add or remove them:"; echo "$UNTRACKED" | head -20; exit 1; fi
rm -rf "$SRCDIR"; mkdir -p "$SRCDIR"
REG=$(mktemp); EXEC=$(mktemp); NFILES=0
while IFS= read -r -d '' line; do
  mode=${line%% *}; path=${line#*$'\t'}
  [ -f "$path" ] || continue                              # deleted but not yet committed: not part of this tree
  case $mode in 100755) printf '%s\0' "$path" >> "$EXEC" ;; 100644) printf '%s\0' "$path" >> "$REG" ;; *) continue ;; esac
  NFILES=$((NFILES+1))
  if printf '%s\n' "$path" | grep -qE '(^|/)(data|dist|bin)/|\.(key|pfx|p12|pem)$|(^|/)\.env|(^|/)server\.json$'; then
    echo "SOURCE ARCHIVE REFUSED: $path looks like a key or local data"; exit 1; fi
done < <(git ls-files -s -z)
PATTERN='BEGIN [A-Z ]*PRIVATE KEY|kwapi_[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{20,}|kwc1\.[A-Za-z0-9_-]{40,}'
# Vote 8b-8d (P1, P4): grep exits 0 (found), 1 (nothing found) or 2 (could not read a file). Each grep below turns 1 into 0
# and 2 into 255, which makes xargs stop with 124, so a clean run gives 0 and a read error is refused. 123 stays allowed
# only as a harmless fallback. `|| rc=$?` keeps set -e from ending the script before the check runs; matches are caught
# by the -z "$LEAK" test below.
rc=0
LEAK=$(cat "$REG" "$EXEC" | xargs -0 sh -c 'grep -lE "$0" "$@"; r=$?; [ $r -le 1 ] || exit 255' "$PATTERN") || rc=$?
case $rc in 0|123) ;; *) echo "SOURCE ARCHIVE REFUSED: the leak check could not read every file (exit $rc)"; exit 1 ;; esac
[ -z "$LEAK" ] || { echo "SOURCE ARCHIVE REFUSED: these files contain a private key or token:"; echo "$LEAK"; exit 1; }
MTIME=$(git log -1 --format=%ct); COMMIT=$(git rev-parse HEAD)
DIRTY=false; [ -z "$(git status --porcelain --untracked-files=no)" ] || DIRTY=true
TAROPT=(--sort=name --mtime="@$MTIME" --owner=0 --group=0 --numeric-owner --format=gnu --transform "s,^,$SRC/,")
tar "${TAROPT[@]}" --mode=0644 --null -T "$REG" -cf "$SRCDIR/$SRC.tar"
[ -s "$EXEC" ] && tar "${TAROPT[@]}" --mode=0755 --null -T "$EXEC" -rf "$SRCDIR/$SRC.tar"
gzip -9n "$SRCDIR/$SRC.tar"; rm -f "$REG" "$EXEC"
SRCSHA=$(sha256sum "$SRCDIR/$SRC.tar.gz" | cut -d' ' -f1); SRCBYTES=$(wc -c < "$SRCDIR/$SRC.tar.gz" | tr -d ' ')
printf '{"version":"%s","commit":"%s","dirty":%s,"files":%s,"bytes":%s,"sha256":"%s"}\n' "$VER" "$COMMIT" "$DIRTY" "$NFILES" "$SRCBYTES" "$SRCSHA" > "$SRCDIR/$SRC.json"
cp "$SRCDIR/$SRC.tar.gz" dist/
echo "source archive: $SRC.tar.gz, $NFILES files, $SRCBYTES bytes, commit ${COMMIT:0:12}$([ "$DIRTY" = true ] && echo ' with local changes')"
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
  mkdir -p "$out/source"; cp "$SRCDIR/$SRC.tar.gz" "$SRCDIR/$SRC.json" "$out/source/"   # vote 8: served at /source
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
# The source archive matches keyway-$VER-*.tar.gz too, so SHA256SUMS lists it.
( cd dist && sha256sum keyway-$VER-*.zip keyway-$VER-*.tar.gz 2>/dev/null > SHA256SUMS; ls -la keyway-$VER-* | awk '{printf "%8.1f MB  %s\n", $5/1048576, $9}' )
# F54: sign the checksums when a release key is given (KEYWAY_RELEASE_KEY=path/to/release.key). Verify with:
#   keyway-server release verify dist/SHA256SUMS --pub <published release public key>
if [ -n "${KEYWAY_RELEASE_KEY:-}" ]; then
  "$DOTNET" bin/keyway-server.dll release sign --key "$KEYWAY_RELEASE_KEY" dist/SHA256SUMS
fi
