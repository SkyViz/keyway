# Architecture

Feature numbers (E/F) refer to [`../../FEATURES.md`](../../FEATURES.md).

## Components

```
                 ┌──────────────────────── control plane (control/ + console/) ───────────────────────┐
  identity ────► │ sign-in (OIDC/SAML/GitHub) · SCIM · policy engine · key & cert authority ·          │
  providers      │ coordination (who is where) · audit · API · web console                             │
                 └───────▲───────────────────▲──────────────────────▲──────────────────────▲───────────┘
                         │ control (TLS)     │                      │                      │
                 ┌───────┴──────┐    ┌───────┴───────┐      ┌───────┴───────┐      ┌───────┴───────┐
                 │   client     │    │    relay      │      │  connector    │      │    agent      │
                 │ desktop/phone│◄──►│ (fallback     │◄────►│ (one per site,│      │ (on a server: │
                 │ CLI/browser  │    │  data path)   │      │  outbound-only│      │  direct access│
                 └──────┬───────┘    └───────────────┘      │  gateway)     │      │  + management)│
                        │   peer-to-peer when possible       └──────┬────────┘      └──────┬────────┘
                        └──────────────────────────────────────────┼──────────────────────┘
                                                                    ▼
                                                     servers without an agent (agentless)
```

| Component | Runs on | Responsibilities | Main features |
|---|---|---|---|
| **control** | Self-hosted server or the hosted service | Identity, policy evaluation, device and key registry, SSH/RDP certificate authority, coordination, audit, API | F12–F21, F24, F28, F49, F55–F60, F63–F64 |
| **console** | Served by control | Web dashboard: sites, servers, people, policies, sessions, health, approvals | F19, F31, F40, F48, F57, F60 |
| **relay** | Anywhere with a public address (self-hosted or hosted) | Forwards encrypted traffic when peers can't connect directly; WireGuard over UDP, plus TCP/443, WebSocket, QUIC fallback | F3, F4, F6 |
| **connector** | One or more machines per site (HA pair) | Outbound-only link to control/relays; reaches agentless servers on its network; L7 gateways for RDP/SSH/VNC/HTTP/DB/k8s (credential injection, recording); Wake-on-LAN; local DNS for resource names | F1, F5, F7, F22, F26–F33, F42 |
| **agent** | On a managed server (Windows, Linux, macOS) | Direct access without a connector; per-person accounts; password rotation; inventory, patching, backups, drift, hypervisor control, UPS | F14, F27, F40–F47 |
| **clients** | User devices | Sign-in, device key, capability discovery, tunnels (app-level by default, VPN mode optional), launch RDP/SSH/VS Code, stock-tool configs | F10, F15, F25, F34–F39 |

## Planes

> **As built (0.1.0-dev):** the planes below describe the original design. The implementation replaced TLS and WireGuard
> with KWP/1 over TCP (decision 0006): hybrid ML-KEM-1024 + ECDH P-384, ML-DSA + ECDSA P-384, AES-256-GCM, end to end
> between client and connector, relays splicing ciphertext only. See [PROTOCOL.md](PROTOCOL.md) and [STATUS.md](STATUS.md).

- **Cryptography:** every plane uses the post-quantum hybrid profile `kw-pq-hybrid-v1` (ML-KEM-1024 + ECDH P-384 key
  exchange, ML-DSA-65/87 + ECDSA P-384 signatures, 256-bit symmetric). Experimental, unaudited. See decisions 0005 and 0006.
- **Control plane:** TLS 1.3 (`X25519MLKEM768` only) to `control`. Carries sign-in, policy, keys and coordination. Never carries user traffic.
- **Data plane:** WireGuard between client and connector/agent, end-to-end (F50). Direct when NAT traversal works
  (F2); otherwise through a relay that sees only encrypted packets (F3). Each tunnel also runs a hybrid ML-KEM
  exchange whose result is WireGuard's pre-shared key, rotated every 2 minutes (F11). When on the same LAN, direct local path (F6).
- **Session plane:** inside the encrypted tunnel, the connector/agent terminates the protocol when policy needs it
  (credential injection, recording, command rules). Otherwise it's a plain port forward.

## Naming

Each resource gets a stable name: `<resource>.<server>.<site>.<org-domain>`, for example
`rdp.workstation.home.example.com`. Clients resolve these names locally (split DNS); the connector of the matching
site maps them to addresses inside its own network, so two sites using `192.168.1.0/24` never clash (F5).

## Connection flow (RDP example)

1. The user opens the client. It holds a device key (hardware-bound where possible, F15) and a sign-in session.
2. The client asks control: "what can I reach?" Control evaluates policy and returns the allowed resources only
   (capability discovery, F25), with the reason for anything blocked (F38).
3. The user taps **workstation desktop**. If policy requires it: MFA step-up (F17), device posture check (F16),
   JIT approval (F21).
4. Control issues a short-lived grant: the peer's public key, candidate paths (LAN, direct, relays allowed by the
   org's routing policy) and a one-time credential ticket.
5. The client builds the WireGuard tunnel to the site's connector (or the server's agent), trying the paths in order.
6. The connector checks the grant, fetches or rotates the Windows credential (F26, F27), opens RDP to the server on
   the account's own listener (F22), starts recording if required (F30), and hands the client a session.
7. The client opens the RDP client (or the browser client, F32) and signs in automatically.
8. On disconnect: credential rotated, recording sealed, audit event written (F55).

## Trust anchors

- **Identity:** the organization's IdP. Control never stores passwords for people.
- **Devices:** each device key is registered and, with node signing on, must be signed by an admin device (F49).
- **Servers:** each connector/agent has a pinned identity key that clients verify (F51).
- **Credentials:** stored only on the connector/agent of the site (sealed with the machine's TPM where available),
  never in the hosted console.
- **Break-glass:** offline admin keys that bypass the console, with an alert on use (F52).

## Storage

- Self-hosted default: SQLite (single node). HA and hosted: PostgreSQL.
- Recordings and audit logs: local disk, S3-compatible storage, Azure Blob or OneDrive, chosen per organization.

## Reuse from the WORKSTATION project

| Existing piece | Becomes |
|---|---|
| `../host/gh-sync.ps1`, `../vm/gh-sync.sh` (team → account sync, fail-closed) | Identity sync backstop (F13) and per-person accounts (F14) |
| `../host/rdp-pw.cmd`, `../host/setup-rdp-listeners.ps1` | RDP credential broker and per-account listeners (F22, F26) |
| `../launcher/` (Windows, Mac, Android, iOS) | Starting point for `clients/` (F25, F34) |
| `../host/vm-backup.ps1`, `vm-restore.ps1` | Agent backup module (F43) |
| `../host/audit-admin.ps1` | Drift detection checks (F45) |
