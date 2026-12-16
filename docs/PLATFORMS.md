# Platforms

Keyway is built for every common desktop and server operating system. Where it can't run itself, it still reaches and
watches the machine without an agent. **Experimental and unaudited.** "Tested" below means tested by the project;
everything else is built and expected to work but hasn't been run there yet.

## Where Keyway runs

| OS | CPU | Package | Post-quantum crypto from | Services (`service install`) | Tested |
|---|---|---|---|---|---|
| Windows 11 24H2+, Server 2025 | x64, ARM64 | `win-x64.zip`, `win-arm64.zip` | Windows CNG | Windows Service Control Manager | **Windows 11 x64** (test suite, end-to-end, console) |
| Windows 10, 11 before 24H2, Server 2016–2022 | x64, ARM64 | same | BouncyCastle (bundled) | Windows SCM | no |
| Linux (Ubuntu, Debian, RHEL/Rocky/Alma, Fedora, SUSE, Arch …) with glibc | x64, ARM64 | `linux-x64`, `linux-arm64` | OpenSSL 3.5+ if present, otherwise BouncyCastle | systemd (hardened unit), OpenRC | no (Ubuntu 24.04 VM ready; see below) |
| Alpine and other musl Linux | x64, ARM64 | `linux-musl-x64`, `linux-musl-arm64` | as above | OpenRC | no |
| macOS 12+ | Intel, Apple silicon | `osx-x64`, `osx-arm64` | BouncyCastle | launchd (`/Library/LaunchDaemons`) | no |
| ChromeOS (Linux environment) | x64, ARM64 | Linux packages | as Linux | — (client only) | no |
| FreeBSD 13/14 | x64 | `portable` + a .NET 10 runtime for FreeBSD (community build) | BouncyCastle | rc.d + `daemon(8)` | no |
| Anything else with a .NET 10 runtime | any | `portable` | best available | `service print` for templates | no |

The crypto suite is the same everywhere (ML-KEM-1024 + ECDH P-384, ML-DSA-65/87 + ECDSA P-384, AES-256-GCM).
The OS-native and BouncyCastle implementations produce identical keys, ciphertexts and signatures (seed-based keys,
FIPS 203/204), and the test suite checks they interoperate both ways (`CryptoInteropTests`). The whole test suite
also passes with `KEYWAY_CRYPTO=bc`, the path macOS and BSD take. Keyway never falls back to classical-only crypto: if
neither implementation is available it refuses to start.

## Machines Keyway can't run on: agentless

AIX, Solaris/illumos, HP-UX, OpenBSD, NetBSD, IBM i, older Linux and BSD, NAS boxes and network appliances:

- **Access:** a connector on the same network forwards any TCP service (SSH, RDP, VNC, HTTP(S), databases) to
  authorized users under the same policy, MFA, approvals, recording and audit as everything else. Nothing is
  installed on the target.
- **Management:** list them under `remoteHosts` in an agent's `agent.json`. The agent logs in with the system OpenSSH
  client and a key and runs one fixed, read-only POSIX script: OS, release, architecture, hostname, uptime, and
  filesystems. Unreachable hosts and low disk space raise the usual alerts. Host keys must already be in
  `known_hosts`; nothing is trusted on first use.

```json
{ "remoteHosts": [
    { "name": "aix-erp", "ssh": "monitor@10.0.0.20", "identityFile": "/var/lib/keyway/agent/monitor_ed25519",
      "knownHostsFile": "/var/lib/keyway/agent/known_hosts", "minFreePercent": 10 } ] }
```

## Desktop clients: what `keyway` opens on each OS

| | Windows | macOS | Linux / BSD |
|---|---|---|---|
| `keyway rdp NAME` | Remote Desktop (`mstsc`) | Windows App (`rdp://` link) | FreeRDP 3/2, Remmina or KRDC, the first one installed |
| `keyway vnc NAME` | `vncviewer` / TightVNC | built-in Screen Sharing | `vncviewer`, Remmina or KRDC |
| `keyway web NAME` | default browser | default browser | `xdg-open` |
| `keyway open NAME` / `proxy` / `ssh-config` | any client, OpenSSH `ProxyCommand` | same | same |

## `keyway up` local auth on each OS

`keyway up` runs a local SOCKS5 / HTTP CONNECT proxy for all your resources. Other users on the same machine must
not be able to use it, so it checks who is connecting and refuses when it can't tell:

| OS | Mode | How | Tested |
|---|---|---|---|
| Windows | owner check | `GetExtendedTcpTable` finds the PID that owns the connecting socket (exact 4-tuple); its token's user SID must be yours | yes (WORKSTATION) |
| Linux | owner check | `/proc/net/tcp` and `tcp6` give the uid that owns the connecting socket; it must be your effective uid. Both tables are searched: a dual-stack socket connecting to 127.0.0.1 is listed in `tcp6` as `::ffff:127.0.0.1` | parser unit-tested; real sockets (IPv4 and dual-stack) in the CI ubuntu job |
| macOS, FreeBSD, OpenBSD, NetBSD, others | secret | per-user `proxy.secret` (mode 0600): SOCKS5 user `keyway` + the secret, or `Proxy-Authorization: Basic`; PAC URL needs `?k=SECRET` | exercised on Windows with `--local-auth secret`; **untested on macOS/BSD** |

`--no-local-auth` turns the check off. It is never the default, no installer sets it, and it warns on every start.
`keyway status` shows the active mode.

## Revoked nodes and service managers

A revoked connector or agent exits with code 3 and writes `REVOKED` in its folder, so it never reconnects in a loop:
systemd `RestartPreventExitStatus=3`; launchd restarts once, sees the marker and exits 0 (`KeepAlive` only on
failure); OpenRC `respawn_max=3`; the Windows service reports a clean stop so the SCM's restart-on-failure doesn't
fire. FreeBSD `daemon -r` keeps restarting it every 5 s; each start exits at once (no network) until you run
`service NAME stop`. Only the Windows and process-level behaviour is tested here.

## Install

Windows (PowerShell opened with **Run as administrator**, in the unpacked folder):

```powershell
.\install.ps1
```

Linux, macOS, BSD (in the unpacked folder):

```
sudo ./install.sh
```

Run a connector, agent or server at boot with nobody signed in:

```
sudo keyway-connector enroll --machine --server HOST:7443 --token kwe1...
sudo keyway-connector service install --machine --allow 10.0.0.5:3389
keyway-connector service status
```

On Windows, run the same commands from an elevated PowerShell, without `sudo`. `service print --init systemd`
(or `openrc`, `launchd`, `freebsd`, `openbsd`, `netbsd`, `windows`) shows the definition without changing anything.

Machine installs keep their keys in `C:\ProgramData\Keyway\<program>`: DPAPI machine scope, readable by SYSTEM and
Administrators only. On macOS the folder is `/Library/Application Support/Keyway/<program>`; on Linux
`/var/lib/keyway/<program>`; on the BSDs `/var/db/keyway/<program>`. The Unix folders are mode 0700, the files 0600,
owned by root.

## Split DNS (`keyway dns`) on each OS

`keyway dns` answers only `NAME.keyway` on 127.0.0.1 (a high port by default, C5) and never forwards other names.
Pointing the OS at it is up to you; Keyway does not change resolver settings:
- **Windows:** an NRPT rule for `.keyway` (Group Policy or `Add-DnsClientNrptRule -Namespace .keyway
  -NameServers 127.0.0.1`; NRPT needs port 53, so run `keyway dns --listen 127.0.0.1:53` as an administrator).
- **Linux (systemd-resolved):** `resolvectl dns lo 127.0.0.1:PORT` and `resolvectl domain lo ~keyway`.
- **macOS:** `/etc/resolver/keyway` with `nameserver 127.0.0.1` and `port PORT`. Loopback addresses other than
  127.0.0.1 need an alias first: `sudo ifconfig lo0 alias 127.77.0.1` (one per resource address).
- **BSD:** a `local-zone`/stub zone in unbound for `keyway.` pointing at 127.0.0.1@PORT.

None of these was tested on a real system (only the DNS answers are tested).

## Login autostart (`keyway up --autostart install`)

| OS | What it writes | Local auth |
|---|---|---|
| Windows | `Startup\\Keyway up.cmd` in your Start Menu folder | owner check |
| Linux | `~/.config/systemd/user/keyway-up.service` (enable with `systemctl --user enable --now keyway-up`) | per-user secret |
| macOS | `~/Library/LaunchAgents/dev.keyway.up.plist` | per-user secret |
| others | refused (start `keyway up` from your shell profile) | |

`--autostart show` prints the file without writing it; `remove` deletes it. `--no-local-auth` is refused.
Only the Windows file was used for real; the others are checked as text.

## Containers and Kubernetes

`deploy/container/` (Dockerfile, compose, connector sidecar) and `deploy/helm/keyway-server/`: untested, see the
README there.

## Not done yet

- macOS and Windows binaries aren't code-signed or notarized. On macOS, `install.sh` removes the quarantine flag.
- There are no `.deb`, `.rpm`, `.pkg`, `.msi`, Homebrew or winget packages yet; use the archives and the install scripts.
- Mobile apps (iOS, Android) aren't part of this release.
