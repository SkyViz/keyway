#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Installs a Keyway package on Linux, macOS or a BSD: copies it to /opt/keyway and links the programs into
# /usr/local/bin. Run from the unpacked package folder, as root:  sudo ./install.sh     (remove: sudo ./install.sh --remove)
# Keyway is EXPERIMENTAL and has not been audited.
set -eu
PREFIX=${KEYWAY_PREFIX:-/opt/keyway}
BIN=${KEYWAY_BIN:-/usr/local/bin}
PROGRAMS="keyway keyway-server keyway-connector keyway-agent"
here=$(cd "$(dirname "$0")" && pwd)

if [ "$(id -u)" != 0 ]; then echo "Run as root: sudo $0 $*" >&2; exit 1; fi

if [ "${1:-}" = "--remove" ]; then
  for p in $PROGRAMS; do [ -L "$BIN/$p" ] && rm -f "$BIN/$p"; done
  rm -rf "$PREFIX"
  echo "Removed $PREFIX and the links in $BIN. Services and data folders (/var/lib/keyway, /var/db/keyway,"
  echo "/Library/Application Support/Keyway) were left alone: run 'keyway-connector service uninstall' etc. first."
  exit 0
fi

# Portable packages run on an installed .NET 10 runtime; the others carry their own.
if [ -f "$here/keyway.dll" ] && [ ! -f "$here/keyway" ]; then
  command -v dotnet >/dev/null 2>&1 || { echo "This portable package needs the .NET 10 runtime (dotnet) on PATH." >&2; exit 1; }
fi

mkdir -p "$PREFIX" "$BIN"
cp -R "$here"/. "$PREFIX"/
chown -R 0:0 "$PREFIX" 2>/dev/null || true
chmod -R go-w "$PREFIX"
for p in $PROGRAMS; do
  if [ -f "$PREFIX/$p" ]; then chmod 755 "$PREFIX/$p"; ln -sf "$PREFIX/$p" "$BIN/$p"
  elif [ -f "$PREFIX/$p.sh" ]; then chmod 755 "$PREFIX/$p.sh"; ln -sf "$PREFIX/$p.sh" "$BIN/$p"; fi
done
# macOS: files from a downloaded archive carry the quarantine flag, which stops unsigned programs from starting.
if [ "$(uname -s)" = Darwin ]; then xattr -dr com.apple.quarantine "$PREFIX" 2>/dev/null || true; fi
echo "Installed to $PREFIX. Try: keyway help"
"$BIN/keyway" help >/dev/null 2>&1 && echo "keyway runs on this system." || echo "WARNING: 'keyway help' failed; see docs/PLATFORMS.md." >&2
