# Implementation status (2026-12-13, version 0.1.0-dev, cross-platform)

**Experimental and unaudited.** The cryptography uses standard post-quantum algorithms (ML-KEM-1024, ML-DSA) from the
OS or from BouncyCastle, nothing hand-rolled, but the KWP/1 protocol around them is new and has not been reviewed by
outside cryptographers. Don't rely on it to protect anything important until it has been.

Legend: ✅ implemented and covered by a test · ◐ partly implemented (what's missing is listed) · **X** cannot be built
on WORKSTATION (the blocker is listed in [list X](#list-x-cannot-be-built-here)).
Feature numbers are from [`../../FEATURES.md`](../../FEATURES.md) Part 4. Tests: `tools/build.sh test` (176 tests, also run with `KEYWAY_CRYPTO=bc`; `tools/e2e.sh` 46 checks)
and `tools/e2e.sh` (33 process-level checks, including an HA takeover after a hard kill). Both pass on WORKSTATION
(Windows 11, .NET 10) with Windows CNG and with BouncyCastle only (`KEYWAY_CRYPTO=bc`, the macOS/BSD path).
Platforms: [PLATFORMS.md](PLATFORMS.md). Comparison with Tailscale and Twingate: [PARITY.md](PARITY.md).

**Totals: 38 ✅ · 22 ◐ · 6 X** of 66 (after the final review, [round 5](panel/round-5-tally.md)).

**Untested** (built, but never run on a real system; tests use fakes or recorded output):
- Linux and macOS posture probes, the Linux `/proc` owner check, secret-file local auth on macOS/BSD, and autostart
  on real Linux and macOS logins (the generated files are checked as text).
- Hypervisor, backup, patch and UPS actions against real Hyper-V, libvirt, VirtualBox, package managers and UPSes
  (a fake process runner and a fake `upsd` stand in, decision C7).
- The container, Helm and sidecar files (no container runtime here).
- `wss://`, publish and browser-access TLS with real certificates (tests use loopback and test certificates).
- HA: tested with two processes on one local disk only; never across machines or on network storage.
- OIDC: tested for real with Okta only (2026-12-13), never Google or Entra. SCIM: only against an in-test mock.
- SIEM export: syslog (UDP, TCP, TLS) and RELP are tested against a real rsyslog 8.2512 in CI (`tools/relp-interop.sh`); HTTPS only against a local fake collector.

| F | Feature | Status | What exists / what's missing | Evidence |
|---|---|---|---|---|
| F1 | Outbound-only connectors, HA | ✅ | Connector only dials out; several connectors per site, a random online one is picked; once the server sees a stopped connector as offline (its control channel closes, or the heartbeat timeout passes for a silent one), new sessions use another; sessions opened before that can fail | E2E.E02/E03, DataPlaneE2E.D98, e2e.sh |
| F2 | Peer-to-peer, NAT traversal, WireGuard | X | Replaced by KWP/1 over TCP (decision 0006). See list X | |
| F3 | Self-hostable relays + peer relays | ◐ | Built-in relay, standalone `keyway-server relay`, and a WebSocket front door (`--ws`) for both. Peer relays missing | E2E.E08, DataPlaneE2E.D02 |
| F4 | Fallback transports (443, WebSocket, QUIC), proxy-aware | ◐ | `ws://` and `wss://` transport (KWP/1 inside, any port incl. 443 behind a reverse proxy) and HTTP CONNECT proxies (`KEYWAY_PROXY`, `HTTPS_PROXY`); clients try a comma-separated address list in order. QUIC missing (same blocker as F2) | DataPlaneE2E.D02/D03 |
| F5 | Name-based resources across overlapping subnets | ✅ | Resources are names, resolved inside the site by its connector | E2E.E03 |
| F6 | Automatic shortest path | ◐ | Direct to the connector when it offers a direct address, else the relay. No LAN discovery or NAT traversal (F2) | E2E.E07 |
| F7 | Subnet routing, site-to-site | ✅ | Subnet resources (`cidr` + `ports`) with the connector re-checking its own allow list (a pre-existing bug that skipped this check was fixed, see decision 0009); site-to-site: a connector forwards a local port to a resource behind another site's connector. VPN-style routing is F10 | CidrTests.*, DataPlaneE2E.D06/D10 |
| F8 | Exit nodes, DNS filtering | ◐ | `exit:NAME` rules, `keyway up --exit-node`; names resolved at the exit; private, loopback, link-local and own addresses (also inside NAT64 and 6to4) refused unless allow-listed (C4); each vetted address tried in turn; a domain blocklist (`--exit-block`, subdomains included; IP-literal destinations skip it); every destination audited, refusals at the exit included (as `session.end` denied, found by the VM test). Tested for real on Ubuntu 24.04 (see below). Only apps using `keyway up` go through the exit: whole-device exit needs VPN mode (list X) | DataPlaneE2E.D05 |
| F9 | Publish a service publicly | ✅ | `keyway-connector run --publish RES@HOST:PORT` over TLS with your certificate; needs `public: true` on the resource and `--public` for non-loopback binds; exact target allow list; visits audited | DataPlaneE2E.D09 |
| F10 | App-level tunnels, optional VPN mode | ◐ | `keyway up` (SOCKS5 + HTTP CONNECT + PAC, local auth), split DNS (`keyway dns`: NAME.keyway → 127.77.x.y with its own listener; only `.keyway`, REFUSED for the rest, never forwards), port forwards, stdio proxy. VPN mode: list X | E2E.E22–E24, DataPlaneE2E.D07 |
| F11 | Quantum-safe everywhere, required | ◐ | Every Keyway control and data channel is KWP/1 (ML-KEM-1024 + ECDH P-384, ML-DSA + ECDSA P-384); data at rest sealed the same way. Classical by necessity (D5 exceptions): OIDC/JWT signatures from IdPs, TLS on the API, `wss://`, publish, browser access and syslog; SSH certificates; DPAPI; TOTP | CryptoTests.* |
| F12 | Any IdP, SCIM | ◐ | OIDC sign-in (code + PKCE, RS256/ES256 via JWKS, iss/aud/nonce/exp, allowed domains, an exact `allowedEmails` list that needs `email_verified`, groups claim; a user stays bound to the IdP account (issuer + `sub`) that first signed in), SCIM 2.0 Users/Groups, GitHub team sync. SAML not built. OIDC tested for real with Okta (sign-in, groups, access); SCIM only against a mock | IdentityUnitTests.Oidc*, OidcClientAuthTests, OidcAllowedEmailsTests, IdentityE2E.I04/I05, Okta test |
| F13 | Push deprovisioning, fail-closed | ✅ | Revocation ends sessions within 5 s; SCIM deactivation revokes the user's devices and blocks enrollment; revoked connectors exit with code 3; GitHub memberships fail closed after 7 days | E2E.E16/E20, IdentityE2E.I05, e2e.sh |
| F14 | Per-person server accounts | ✅ | SSH certificates carry the person's own principal (`account: "{user}"`) | IdentityE2E.I11, E2E.E11 |
| F15 | Hardware-bound device keys | X | See list X | |
| F16 | Device posture | ✅ | Clients and agents report OS version, disk encryption, firewall, screen lock; `require.posture` fails closed on unknown or stale facts. Probes outside Windows untested | IdentityUnitTests.Posture*, IdentityE2E.I06 |
| F17 | MFA at connect, step-up per resource | ✅ | TOTP, per-rule `mfaWithinMinutes`, replay-protected, seeds sealed at rest | E2E.E06 |
| F18 | Multi-org, guest invites | ✅ | Multi-tenant server; single-use guest invites with a guest group and an expiry | E2E.E15, IdentityE2E.I08 |
| F19 | Policy as code + visual editor | ◐ | Strict JSON policy, CLI/REST check and set, console text editor. No Git sync or visual editor | PolicyTests.* |
| F20 | All dimensions in one rule | ◐ | who (users, groups, tags, sites), to, account, MFA, hours, JIT, signed device, posture, recording, unused-expiry. No location (no geo database; anomaly alerts use address prefixes) | PolicyTests.*, IdentityE2E.I06 |
| F21 | Just-in-time access with approvals | ✅ | Request → approve/deny → time-boxed | E2E.E05 |
| F22 | Per-account session fences on Windows | X | See list X | |
| F23 | SSH command rules, sudo on approval | ✅ | `ssh.forceCommand`, `noPty` and extra principals in the certificate; sudo on approval = a JIT rule granting a sudo principal | IdentityE2E.I11 |
| F24 | Usage-based expiry | ✅ | `expireUnusedDays` on a server-side clock; `access renew` | EligibilityTests.*, E2E.E25 |
| F25 | Capability discovery | ✅ | `keyway ls` with reasons and next steps; `ping`, `netcheck` | E2E.E04/E27 |
| F26 | RDP credential brokering | X | See list X | |
| F27 | Per-session Windows password rotation | X | See list X | |
| F28 | Short-lived SSH certificates | ✅ | ECDSA P-384 SSH CA, ≤12 h, policy-checked | E2E.E11 |
| F29 | Database/Kubernetes/web with injected credentials | ◐ | Web (browser access): identity headers, a signed assertion, and `injectHeaders` from secrets sealed on the server (`secrets set`; never shown to the browser or logged). Database and Kubernetes credential injection: list X | ClientsE2E.C04 |
| F30 | Session recording | ◐ | Every byte both ways, sealed to the org key. Protocol-aware RDP video / SSH replay: list X | E2E.E09 |
| F31 | Live view, shadowing, kill switch | ✅ | Kill switch and lifetimes; live view of recorded sessions (`sessions watch SID`, audited once per viewer and session). Watching only, no taking control | E2E.E19–E21, ClientsE2E.C06 |
| F32 | Browser access, no install | ◐ | `web` resources through the server after SSO (`/b/TENANT/NAME/`), policy per request, audited. RDP/SSH in the browser: list X | ClientsE2E.C04 |
| F33 | File transfer and clipboard control | ◐ | `keyway send FILE --to USER` / `keyway receive` (receiver accepts, size cap, SHA-256 check, no overwrite). Clipboard control: only off/on in generated .rdp files | ClientsE2E.C02 |
| F34 | One launcher on every platform | ◐ | `keyway` CLI and `keyway ui` (local web UI) for Windows, Linux, macOS, BSD/portable. Mobile apps: list X | ClientsE2E.C03, PortabilityTests |
| F35 | One-tap "open my desktop" | ✅ | `keyway rdp RES --file X.rdp` (username prefilled, no drive redirection, no password stored); `keyway wake` | ClientsE2E.C05 |
| F36 | Works with stock tools | ✅ | Forwards, `proxy` for OpenSSH, ssh-config | e2e.sh |
| F37 | Widgets, Shortcuts | X | See list X | |
| F38 | Plain-language errors | ✅ | Refusals say why and what to do | E2E.E04/E06/E08 |
| F39 | Generated developer setup | ✅ | `keyway dev-setup`: ssh_config, .rdp files, `keyway.env` with fixed local ports, `pg_service.conf`, kubeconfig cluster stubs (no credentials) | ClientsE2E.C05 |
| F40 | Fleet inventory | ✅ | Agent inventory; agentless SSH inventory | E2E.E12 |
| F41 | Hypervisor control | ◐ | `vm:start\|stop\|status:NAME` for Hyper-V, libvirt, VirtualBox; VMs allow-listed in the agent's own `agent.json`. No console or snapshots; no Proxmox, ESXi or cloud. Real hypervisors untested | OpsE2E.O02 |
| F42 | Wake-on-LAN through a site node | ✅ | | E2E.E11 |
| F43 | Verified backups with restore tests | ✅ | `backup`: runs the backup, a restore test, then compares a sample file's SHA-256; failure alerts. Tested for real with tar + zstd on Ubuntu 24.04 (restore verified); restic, borg and Windows backup untested | OpsE2E.O04, VM test |
| F44 | Patch orchestration | ✅ | `patch rollout`: one host at a time, only inside `maintenance.window`, stops at the first failure; presets apt, dnf, zypper, winget, brew, pkg or your own command; agents report their runs in every heartbeat, so a patch is no longer marked lost by a fixed 3 h limit while the agent keeps reporting it; each step still stops at its timeout (default 4 h) and a run at 24 h. A run the agent stops reporting for 10 min, or that passes the 24 h deadline, becomes `lost`, is alerted and stops the rollout; a late result is still recorded. Real apt tested only as a simulation (`apt-get -s`, no root) on Ubuntu 24.04; no real upgrade, and dnf, zypper, winget, brew, pkg untested | OpsE2E.O06/O13/O15/O16, VM test |
| F45 | Config drift detection | ✅ | | E2E.E12 |
| F46 | Group commands with approval and recording | ✅ | Four-eyes approval (`commands.needApproval`; the requester can't approve), output captured and audited | E2E.E12, OpsE2E.O03 |
| F47 | UPS integration | ✅ | NUT network protocol (upsd, TCP 3493) and apcupsd; on battery and low, a local action runs once (decided on the machine, works offline). Real UPSes untested (fake upsd) | OpsE2E.O05 |
| F48 | Health monitoring and alerts | ✅ | | E2E.E12/E17 |
| F49 | Node signing against control-plane compromise | ✅ | Lock keys (offline, ML-DSA-65 + ECDSA) sign device keys; with the lock on, connectors refuse unsigned or wrongly signed devices whatever the control plane says | IdentityUnitTests.NodeLock*, IdentityE2E.I07 |
| F50 | End-to-end encryption | ✅ | Relays and WebSocket bridges see ciphertext only | E2E.E03/E08 |
| F51 | Pinned server identity | ✅ | | E2E.E02 |
| F52 | Offline break-glass keys with alerts | ◐ | Root-signed single-use grants. The alert is the connector log plus a report when control is reachable | E2E.E10 |
| F53 | Anomaly alerts | ✅ | New device, new address prefix, unusual hour, refusal bursts | IdentityE2E.I10/I10b |
| F54 | Reproducible signed releases, audits, bounty | ◐ | `release keygen/sign/verify` (ML-DSA-65 + ECDSA P-384 release key; `package.sh` signs SHA256SUMS when `KEYWAY_RELEASE_KEY` is set); deterministic build flags. A second builder has not reproduced the bytes yet; audit and bounty: list X | OpsE2E.O11 |
| F55 | Central audit log | ✅ | Hash chain + ML-DSA signature per entry | E2E.E17 |
| F56 | Streaming to your storage or SIEM | ✅ | `siem`: RFC 5424 syslog (UDP, TCP, TLS; octet counting), RELP (`relp://`, `relps://`) and HTTPS JSON batches (token from an environment variable), reading the signed log from a saved cursor. HTTPS and RELP are at-least-once across restarts and outages: a batch waits for a 2xx, and RELP moves the cursor only past messages the collector acknowledged. TCP/TLS syslog has no application-level ack: Keyway keeps one read open on the connection, so a collector that refused the client certificate (TLS 1.3 refuses after the handshake; a new connection waits 0.3-3 s for that) or closed the connection is seen before a write, and the entries wait; a refusal slower than that wait, or a close after a write has started, can still lose that batch. Use `relps://` when every entry must arrive. Quiet reconnects after an idle close show as `margins.siem.reconnects` in `status`. UDP syslog is best effort (2 KB datagrams, an entry too big loses `details` and says `"truncated":true`). An export that falls behind by `siem.maxLagMinutes` (default 15), or one entry the collector keeps refusing, is alerted and audited. RELP is tested against a real rsyslog 8.2512 `imrelp` in the CI ubuntu job (`relp://` and `relps://`, a collector outage and restart, refused certificates, and the organization's client certificate against imrelp fingerprint auth on GnuTLS and OpenSSL, with a staged rotation). Syslog (vote 16) against rsyslog `imudp` and `imtcp`: UDP trimming, TCP octet counting (an entry over 2 KB whole, a line feed in a field escaped), an imtcp restart, `tls://` on the GnuTLS and OpenSSL drivers with the collector's name and CA checked, and the client certificate with `x509/fingerprint` and `x509/name` (refusals proven on GnuTLS) and a staged rotation. rsyslog's OpenSSL imtcp driver checks the chain but not reliably `permittedPeer` (unpinned client certificates accepted: Keyway's in every run, a test certificate in some runs, over TLS 1.2 and 1.3), so the CLI prints the GnuTLS line. HTTPS only against a local fake collector | OpsE2E.O08/O19/O21, RelpTests, tools/relp-interop.sh |
| F57 | "Who can reach what" reports | ✅ | `report access`, `access explain` | PolicyTests.WhoCanReach, OpsE2E.O09 |
| F58 | Compliance evidence, data region | ✅ | `compliance export`: policy, people and their access, MFA, devices, API keys, audit-chain check, declared data region (`init --region`), signed by the server key | OpsE2E.O09 |
| F59 | API, Terraform, CLI, webhooks | ◐ | REST API `/api/v1` with hashed, scoped, expiring API keys and an OpenAPI 3 document; CLI; webhooks; MCP. Terraform provider: list X | OpsE2E.O07 |
| F60 | Delegated admin roles | ✅ | Roles with abilities, scoped to sites. Web (vote 9): per-person sign-in with `keyway account` links (or SSO), roles checked by the server for every call from a default-deny method table, admin roles only on the 127.0.0.1 console; a self-service user panel for two-factor (QR setup, vote 10), SSH keys, devices and own access | IdentityE2E.I09, WebRbacTests.*, QrTests.*, e2e.sh |
| F61 | Kubernetes operator, Docker sidecar | ◐ | Dockerfile, compose, Helm chart, connector sidecar example, all **untested**. No operator | deploy/container, deploy/helm |
| F62 | MCP server for AI agents | ✅ | `keyway mcp` (as the user: ls, status; `--allow-connect` adds forwards and JIT requests, all policy-checked by the server) and `keyway-server mcp` (admin, over the REST API with an API key so root.key stays offline; read-only unless `--allow-writes` and a key with `sessions:write`) | ClientsE2E.C07, OpsE2E.O10 |
| F63 | Self-hostable single binary, HA option | ◐ | One process; service units for every OS; `serve --standby` on the same data folder takes over when the active process stops or dies (exclusive lock; clients list both addresses). Tested with two processes on one local disk: it survives a process crash, not the loss of the machine (keys are DPAPI-bound on Windows; elsewhere they would sit on shared storage). `serve` fences itself: if its serving path stalls (the state lock or the control accept loop) for 45 s, it kills itself without a crash dump, the standby takes over and audits it, and `service install --ha` brings the fenced node back as a standby. A frozen process (SIGSTOP, a paused VM) or a dead host still needs an external watchdog | OpsE2E.O12/O18, e2e.sh |
| F64 | Offline operation on cached policy | ✅ | `keyway offline` fetches signed offline grants for unconditional rules; when control is down, sessions use them on the direct path | DataPlaneE2E.D08 |
| F65 | Open source, open policy format | ◐ | SPDX headers everywhere, license split decided (0006), .NET runtime license and notices shipped in packages. Full AGPL-3.0 and Apache-2.0 texts in `LICENSES/` (2026-12-13). AGPL section 13 source offer (vote 8): packages bundle a reproducible archive of the built tree, served at `/source` on the console and API, linked from the console, `openapi.json`, Keyway's own `/b/` and SSO pages and `keyway status` (docs/OPERATIONS.md). Missing: publishing: list X | SourceOfferTests.*, e2e.sh |
| F66 | Free self-hosted; free hosted tier | ◐ | Self-hosted works; multi-tenant mode exists. Hosted service: list X | |

## Panel items outside F1–F66

| Item | Status | What exists | Evidence |
|---|---|---|---|
| A19 DoS admission gate | ✅ | Every pre-auth listener (control, relay, WebSocket, connector direct, publish, forwards) | GateTests.*, E2E.E18 |
| A12 Tags, reusable/ephemeral keys, key expiry | ✅ | Tags at enrollment, reusable tokens, ephemeral devices removed after N min offline, key expiry with re-auth | IdentityE2E.I02/I03 |
| A4 Device sharing | ✅ | `keyway share NAME --port N` (loopback targets only), `share:USER/NAME` rules | DataPlaneE2E.D04 |
| A16 Local UI | ✅ | `keyway ui`: cookie from a one-time URL, Host and Origin checks, CSP | ClientsE2E.C03 |
| T3 Autostart | ✅ | `keyway up --autostart install\|show\|remove` (Windows owner mode; Linux/macOS secret mode; refuses `--no-local-auth`). Real logins untested outside Windows | ClientsE2E.C05 |
| R7.1 Reconnect jitter | ✅ | | GateTests.ReconnectBackoffIsJittered |

## List X: cannot be built here

Each with what blocks it on WORKSTATION. None is promised; each needs a new decision.

| Item | Blocker |
|---|---|
| F2 NAT traversal / P2P over UDP; QUIC (F4) | Needs a reliable stream over UDP. `System.Net.Quic` needs msquic, which isn't bundled on Linux or macOS; writing our own reliable UDP transport would be a new, unaudited protocol. Ballot condition C6 moved it here |
| F10 VPN mode (A2) | Needs a TUN driver (Wintun, utun, /dev/net/tun): a download and admin rights |
| F15 TPM-bound keys | The Windows Platform Crypto Provider has no P-384 or ML-DSA keys |
| F22 Windows per-account fences, F27 password rotation | Would change real Windows accounts; the owner said to leave accounts alone |
| F26 RDP brokering, F30 protocol-aware RDP/SSH replay, F32 RDP/SSH in the browser | Need RDP and SSH protocol termination (large third-party stacks) |
| F29 database and Kubernetes credential injection | Needs protocol-aware proxies (Postgres, MySQL, Kubernetes API) |
| F34 mobile apps, F37 widgets and Shortcuts | Need Xcode, the Android SDK and store accounts |
| Terraform provider (F59) | Needs Go; the REST API and OpenAPI document are the substitute |
| F54 external audit and bug bounty, F65 publishing, F66 hosted service | Owner or third-party actions |

## Known security limitations (read before trying it)

1. KWP/1 is unaudited. Its design follows TLS 1.3 / Noise patterns ([PROTOCOL.md](PROTOCOL.md)).
2. Revoking a device ends its open sessions within 5 s if its connector is online; an offline connector ends them
   when it reconnects. Sessions also end at their maximum lifetime (default 12 h). Offline grants (F64) are
   capped by `devices.offlineHours` and the key's expiry, and only work on the direct path.
3. Pre-auth listeners have an admission gate, but each admitted handshake still costs one ML-KEM encapsulation and
   one ML-DSA signature (no stateless cookie yet).
4. Connectors trust the control plane's signed tickets unless the node-signing lock (F49) is on. Turn it on, and
   use `keyway-connector run --allow ...`, if a compromised control plane is in your threat model.
5. `root.key` sits in the server data folder after `init`. Move it offline once set up. `keyway-server mcp --use-root-key` brings it back
   online while it runs (it warns on every start); use an API key instead.
6. The console is plain HTTP on 127.0.0.1, and admin roles exist only there (vote 9); the API listener serves only the user panel. API keys (A17) are admin credentials: every key can read, and each write needs its own scope
   (`sessions:write`, `nodes:write`, `policy:write`, `tokens:write`, `runs:write`); they are stored as hashes only. `policy:write`,
   `tokens:write` and the legacy `write` are as strong as an admin (they can grant any access):
   give such keys a short `--days`, and turn the node-signing lock (F49) on so new devices still need a lock signature. A public API without `--api-cert` is refused unless
   `--api-insecure-http` is given. Failed API and SCIM sign-ins write one audit entry per minute plus a summary.
7. Key files are DPAPI-protected on Windows and owner-only files elsewhere.
8. `keyway up --no-local-auth` lets any local user use your access; it warns, is never the default, and autostart
   refuses it.
9. Browser access (A15) and header injection (F29) run on the server: the server sees that traffic in clear, unlike
   every other path, where only the client and connector do.
10. HA relies on an exclusive file lock on the shared data folder. Network file systems with unreliable locking
    could let two servers run at once; use local disks or storage with working locks. Self-fencing (R1) needs the
    process to run: a frozen process or a dead host is covered only by the standby's lock wait and an external watchdog.
11. `identity.oidc.emailVerifiedOptional` lets `allowedEmails` admit addresses the IdP never verified. It is unsafe
    wherever users can edit their own e-mail (the server warns at every start and audits each such sign-in). Binding a
    user to the IdP's `sub` protects users who have signed in before, not a first sign-in under a listed address.

## Follow-ups

Round 6 ([tally](panel/round-6-tally.md)) built the round-5 follow-ups: HA self-fencing (R1), run reporting and
deadlines (R2), per-route API key scopes (R3), RELP (R4) and `allowedEmails` (R5). Still open:

- **SSO:** a real test with Google or Entra, with the owner's accounts.
- ~~**RELP:** an interop test against a real rsyslog `imrelp`~~ Done 2026-12-16: `tools/relp-interop.sh` runs in the CI ubuntu
  job against rsyslog 8.2512. It found one bug (no RELP `close` when the export moved to another collector, fixed) and two
  limits now in OPERATIONS.md (relps needs imrelp not to demand a client certificate, and a revocation-checkable certificate).
- **SIEM client certificate (vote 13, 2026-12-16):** `siem.clientCert: "generated"` gives each organization its own
  certificate for `tls://` and `relps://`, pinned on rsyslog imrelp by SHA-1 fingerprint (`keyway-server siem client-cert`),
  with staged rotation and expiry alerts. This lifts the first limit above: the default GnuTLS imrelp works too.
  Option A (an operator's own PKCS#12, for CA-based `authmode`) waits until someone asks.
  Vote 15: the name is `CN=keyway-siem-<8 random hex>`, new for each certificate, so TLS 1.2 does not show the
  organization; the audit entries, `status` and the expiry alert record the name and SHA-1 to map it back.
- **SIEM token variable (vote 12, fixed 2026-12-16):** `siem.tokenEnv` could name any server environment variable, so in
  multi-tenant mode one organization's admin could have another's token (or a cloud key) sent to a collector they
  chose. It must now be exactly `KEYWAY_SIEM_<ORG>_TOKEN` (an exact name: a prefix let `acme` read `acme-eu`'s, vote 14), checked at `policy set` and again before each send.
- **Console (vote 7):** redesigned on the modern web platform (`console/README.md`). The `// @ts-check` JSDoc is type-checked
  in CI since 2026-12-16 (TypeScript 6.0.3, `console/tsconfig.json`; it found 3 loose types). Still to do: an outside accessibility review.
- **Licenses (R6, vote 8):** the full texts are in `LICENSES/`, and the AGPL section 13 source offer is built (2026-12-13).
  A public download of the source depends on the owner's decision to publish the repository.
- **CI (R7):** on since 2026-12-15 (`.github/workflows/ci.yml`): Ubuntu on every push to main, Windows on pull requests and by hand. Dependabot (`.github/dependabot.yml`) is on since 2026-12-16: one grouped pull request a month each for the actions and NuGet.
- **HA across machines:** the lock is per data folder; a second machine needs storage with working locks.

## Real-system test: Ubuntu Server 24.04.5 VM (2026-12-12)

The `linux-x64` package ran on the `ubuntu-server` Hyper-V VM as the `dev` user, without sudo, on 127.0.0.1 only,
from a temporary folder that was deleted afterwards. A Windows client on the host reached it through an SSH tunnel.

| Check | Result |
|---|---|
| `tools/e2e.sh` with the packaged Linux binaries (`KW_PKG`) | 33/33, including the HA standby takeover after `kill -9`, Linux local auth (`/proc/net/tcp` uid) and key files 0600 in 0700 folders |
| Windows client enrolled against the Linux server | yes; post-quantum handshake; `netcheck` reaches control and relay |
| Windows OpenSSH through `keyway proxy` to the VM's real sshd | reached OpenSSH 9.6p1 and the host key matched the known one; the session recording decrypts |
| Exit node on Linux (`--exit --exit-block`) | example.com 200; example.org (blocklisted), the VM's own address, 192.168.1.1, 10.1.2.3 and `localhost` refused |
| Agent runbooks with real tools | `df`, `uptime`, `systemctl is-active ssh` done; a failing command reported failed; inventory reports "Ubuntu 24.04.5 LTS" |
| F43 backup with tar + zstd | done, and the restore test restored the sample file intact (SHA-256 match) |
| F44 patch with `apt-get -s upgrade` | ran without root; nothing changed (17 packages were upgradable on the VM) |
| Signed audit log | verified after every step |

Found and fixed by this test:
- `tools/e2e.sh` called `cygpath`, which exists only on Windows. It now works on Linux, and its key-at-rest check is
  per OS (DPAPI on Windows, 0600 elsewhere).
- `keyway-server policy set ""` aborted with a core dump. All CLIs now turn file, permission and argument errors
  into a clear message, and any other unexpected error into "internal error" with exit code 70.
- Exit-node refusals (blocklist, private address) were only in the connector's local log. They now reach the signed
  audit log as `session.end` "denied" with the destination (DataPlaneE2E.D05 checks it).
- The e2e recording check picked one recording file at random. It now checks all of them and fails loudly.

Still not tested on a real system: F41 hypervisors (the VM has none), F47 UPSes, a real (non-simulated) patch run,
OIDC with Google or Entra and SCIM with a real IdP, SIEM against a real collector, HA across machines, and macOS, BSD and arm64.

## Real-system test: Okta SSO (2026-12-13 UTC, 2026-12-12 local)

A temporary Keyway server on WORKSTATION (127.0.0.1 only) used a real Okta org (Integrator Free Plan) as its
OIDC identity provider. The owner created the Okta app and group and typed the client secret into the server
window, where the start script checked it with Okta first. The secret was never written to a file or shown.

| Check | Result |
|---|---|
| Discovery (issuer, endpoints, `groups` scope) | matched |
| Sign-in: code + PKCE, client secret, ID token checks | signed in as the owner's Okta user; device enrolled, valid for 1 day (`sessionDays`) |
| Groups from Okta | `everyone`, `keyway-staff` arrived in Okta's `groups` claim |
| Policy rule on the IdP group | `okta-staff` allowed `console-http`; reached through the PQ tunnel |
| Audit | sign-in, connect (rule okta-staff), session end; chain and signatures verified |

Found and fixed by this test:
- Keyway sent the client secret only in the request body. It now uses HTTP Basic by default (RFC 6749 requires
  every IdP to accept it), `post` when the IdP lists only that, or `identity.oidc.tokenAuth` to choose.
- An empty `clientSecretEnv` variable made Keyway silently act as a public client. It now refuses with a clear
  error, and token errors show the IdP's own explanation.
- E-mail users are named by the part before `@`, so `alice@a.com` and `alice@b.com` became one user when two
  domains were allowed. The first address to sign in now owns the name; another address is refused and audited.
- A missing groups claim was silent. It is now audited (`oidc.groups` missing) with the claim names received
  (names only, never values). That is how this test found Okta's claim.
- A groups claim with one group as a string, not a list, is now accepted.
- `keyway login --sso` always opened a browser on the machine running it; `--no-browser` now prints the link only.

Okta notes for operators: with the org authorization server, ask for the `groups` scope (Keyway does) and read
the `groups` claim; Okta reserves that name, so app-level "Token claims" can't define it. A personal mail domain
in `allowedDomains` admits anyone at that provider who is assigned to the Okta app: Okta's assignment is the
real gate there. Exact e-mail allow-lists are on the roadmap.
