# Ballot 4: "complete the whole project" (owner, 2026-12-12). Pass = 4 of 5.

The owner asked to complete the whole project: every one of F1-F66 and full Tailscale/Twingate parity.
Today: 17 done, 25 partly done, 24 not started (docs/STATUS.md, docs/PARITY.md). Rules from earlier rounds still
apply: it must be tested here, anything untested is marked as untested, no new downloads, the live setup
(VM, gateway, router, accounts) is not touched, nothing is called quantum-safe without "experimental, unaudited",
and C# 5 only.

## Q1. What "complete" means here
(a) Build EVERY item in lists B1-B4 below, each to the depth shown, with tests. Write list X (cannot be done on
    WORKSTATION) into PARITY/STATUS, each item with the exact thing that blocks it, so nothing is dropped quietly.
(b) Like (a), but build only B1+B2 now and defer B3+B4.
(c) Something else (say what).

## Q2. Build order
(a) B1 -> B2 -> B3 -> B4, with a test run after each list, so a stop part-way leaves a green tree.
(b) A different order (say which).

## Lists

B1 identity and policy (all pure C#, testable in process):
- A12: node tags in policy (`to: tag:x` already exists; add tags assigned at enrollment), reusable and
  ephemeral enrollment keys (auto-remove after offline N min), device key expiry with re-auth.
- A7: OIDC relying party (authorization code + PKCE, ID token signature check RS256/ES256 against JWKS, iss/aud/
  nonce/exp checks), maps `email`/`groups` claims to users/groups. Tested against an in-test mock IdP.
- A8: SCIM 2.0 Users/Groups endpoints (bearer token), deactivate -> revoke devices and kill sessions.
- A9 / F16: posture. The client and agent report OS version, disk encryption, firewall and screen lock
  (best-effort per OS). The rule gets a `posture: {minOs, diskEncrypted, firewall}` condition. If a fact is unknown, the check fails closed.
- A11 / F49: node-signing lock. Offline lock keys (ML-DSA-65 + ECDSA) sign device keys. When the lock is on, connectors refuse
  tickets for unsigned client keys, even if the control plane says otherwise.
- F18 guest invites (single-use invite link, guest group, expiry). F60 per-site admin roles.
- F14 per-person server accounts and F23 SSH command rules: SSH certs carry the principal per person
  (`account: "{user}"`) and `force-command` / `no-pty` from the rule; sudo-on-approval = a JIT rule whose
  certificate carries a principal mapped to a sudo group (no change to any real server here).
- F53 anomaly alerts: new device, new source country (the address prefix, since there is no geo database), unusual hour, burst of refusals -> webhook.

B2 data plane (userspace, no driver):
- F4: WebSocket transport (`wss`/`ws` on an admin-chosen port, e.g. behind 443 reverse proxy) and HTTP CONNECT
  proxy awareness for outbound dials. KWP/1 runs inside it unchanged.
- A4 mesh share: `keyway share PORT` publishes a local service of an enrolled device as a resource (the device acts
  as its own connector, policy decides who reaches it).
- A5 site-to-site: one connector forwards a local listen port to a resource behind another connector.
- A6 / F8 exit node: a connector with `exit: true` serves `keyway up --exit NODE`. Non-Keyway destinations go
  out through that node, with an optional domain blocklist. It is opt-in and audited per destination host.
- A13 / F9 publish: the server exposes a resource on a public HTTP(S) port with an admin-supplied certificate (PFX).
  It is off by default and audited.
- A23 split DNS: `keyway up --dns` runs a local DNS responder that answers NAME.keyway with a per-resource loopback address
  (127.77.x.y). Each address gets its own listener, so plain clients work without a proxy setting. Changing the OS
  resolver is documented, not done by us.
- F64 offline: connectors cache the last signed policy+device list and honour signed tickets issued before the outage
  for their lifetime; new sessions while control is down only via break-glass (unchanged).
- F2 NAT traversal: UDP hole punching coordinated by the control plane, with a minimal reliable stream (KWP/1 over it). Built
  last in B2, behind a flag and marked experimental, OR deferred to X if it is not stable.

B3 clients and sessions:
- A14 / F33 file send `keyway send DEVICE FILE` (end-to-end through a session; receiver must accept; size cap).
- A16 `keyway ui`: local web page on 127.0.0.1 with a random token. It shows status and resources and has connect, MFA and requests.
- A15 / F32 browser access: the console acts as an authenticated reverse proxy to `web` resources (policy per request,
  audited). Web only; RDP/SSH-in-browser go to X.
- F29 web: header injection (`injectHeaders` per resource, secrets sealed at rest). DB/K8s injection goes to X.
- F31 live view: admins can tail a live session's recording stream (bytes and timing), for sessions with recording on.
- F39: `keyway dev-setup` generates ssh-config, kubeconfig/pgservice stubs, and an env file of local ports.
- F35: `keyway rdp` writes a .rdp file with username prefilled (no password).
- T3: `keyway up` login autostart (per-user: Windows Run key/Task Scheduler user task, systemd --user, LaunchAgent).
  Only after the Linux and macOS local-auth paths are marked untested.

B4 operations:
- A17 / F59: REST API with scoped API keys and an OpenAPI 3 document; the console uses the same handlers.
- A18 / F56: SIEM streaming (RFC 5424 syslog over TCP/TLS, HTTPS JSON batches), at-least-once with a cursor.
- A21 / F61: Dockerfile, compose, Helm chart and a connector sidecar example. Files only; docker is not installed here, so they are marked untested.
- A20 / F63 HA: active/standby. The standby replays signed store snapshots and audit; failover is manual or by
  lease file on shared storage. Tested with two processes.
- F41 hypervisor: agent runbooks for Hyper-V (PowerShell) and libvirt (virsh) list/start/stop; no real VM touched in
  tests (command runner faked). F44 patching: agent runbooks apt/dnf/winget/brew in a maintenance window.
- F43 restore tests: an agent check that runs an admin-defined restore command and verifies a hash.
- F46: approval step for group commands. F47 UPS: NUT (upsd TCP 3493) client check and on-battery alerts.
- F54: release signing. SHA256SUMS is signed with the ML-DSA-87 root (`keyway-server release sign/verify`), plus deterministic build flags.
- F58: compliance evidence export (policy, access report, audit verify result, signed bundle).
- F62: MCP server (`keyway mcp`, stdio JSON-RPC) exposing ls/status/open-forward/request to AI agents, policy-checked.
- F65: SPDX headers already in place. The full license texts must be added verbatim by the owner from the official source,
  since I won't type them from memory.

X cannot be done on WORKSTATION (goes into PARITY/STATUS with what blocks it):
- Kernel VPN mode (F10, A2): needs the Wintun/utun driver, a download and admin rights.
- iOS/Android apps and widgets (F34 mobile, F37): need Xcode, the Android SDK and store accounts.
- Protocol-aware RDP video and SSH terminal replay (F30) and RDP credential brokering (F26): need RDP/SSH protocol
  termination.
- Windows per-account fences (F22) and password rotation (F27): would change real Windows accounts, which the owner told us to leave alone.
- TPM-bound keys (F15): Windows Platform Crypto Provider has no P-384/ML-DSA.
- Terraform provider (needs Go): REST + OpenAPI is the substitute.
- External audit, bug bounty, hosted service and publishing the repo (F54 part, F66, F65 part): owner or third-party actions.

Reply ONLY:
Q1: a|b|c - one sentence
Q2: a|b - one sentence
CONDITIONS (max 3, each one line, only real requirements)
