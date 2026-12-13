# Keyway

**Open-source remote access and remote server management.** Reach any server on any network (home, office, cloud,
Kubernetes) through one policy, then manage those servers from the same place. Run it entirely on your own
infrastructure, use a hosted console, or mix the two so that **your traffic only ever crosses your own network and
domain**.

> Status: **0.1.0-dev, experimental and unaudited.** Control plane, relay, web console, REST API, connector, server
> agent, CLI and local web UI, all speaking a post-quantum hybrid protocol. Of the 66 planned features (F1–F66 in
> [`../FEATURES.md`](../FEATURES.md)), **38 are implemented, 22 partly, and 6 can't be built on the development
> machine** (F2 NAT traversal, F15 TPM keys, F22/F27 Windows account changes, F26 RDP brokering, F37 mobile
> widgets; each blocker is listed): see [docs/STATUS.md](docs/STATUS.md). How it compares with Tailscale and Twingate (close in userspace;
> no VPN driver, NAT traversal or mobile apps): [docs/PARITY.md](docs/PARITY.md). Build and try it: [docs/BUILDING.md](docs/BUILDING.md). Don't protect anything
> important with it until the protocol ([docs/PROTOCOL.md](docs/PROTOCOL.md)) has had an outside review.
> Runs on Windows, Linux, macOS and other Unix systems (packages, services, agentless management): [docs/PLATFORMS.md](docs/PLATFORMS.md).
>
> Quick taste: `keyway up` starts a local SOCKS5 / HTTP proxy; then `curl --proxy socks5h://127.0.0.1:1080 http://NAME.keyway/`
> reaches any resource you're allowed to use. Each connection is checked by policy and audited.

## Why another one

Tailscale and Twingate are excellent, but:

- their control planes are closed SaaS, and Twingate's relays are always theirs;
- neither handles Windows Remote Desktop properly (per-account isolation, credential brokering, automatic sign-in);
- neither manages the servers themselves (VMs, backups, patching, drift, health);
- both take the phone's single VPN slot.

Keyway is built around the setup that already runs on WORKSTATION (see [`../SETUP-LOG.md`](../SETUP-LOG.md)) and
generalizes it to many servers, many networks and many organizations. The comparison is in
[`../FEATURES.md`](../FEATURES.md), Part 5.

## Three ways to run it

| Mode | Console (management) | Traffic (routing) | Domain |
|---|---|---|---|
| **Self-hosted** | On your server | Your connectors and relays only | Your domain, e.g. `access.example.com` |
| **Hosted** | The Keyway console at `<console-domain>` | Keyway-run relays, or direct peer-to-peer | `yourorg.<console-domain>`, or your own domain on top |
| **Hosted console + your routing** | The Keyway console at `<console-domain>` | **Only your relays, on your domain and network.** The hosted side never carries your traffic | Your domain for relays and resource names |

Same software, same features in every mode, and an organization can move between modes (export/import).
Every mode uses the same quantum-safe cryptography ([decision 0005](docs/decisions/0005-post-quantum-cryptography.md)).
Details: [docs/DEPLOYMENT-MODES.md](docs/DEPLOYMENT-MODES.md). `<console-domain>` is the domain you plan to buy;
it's a setting, not hard-coded.

## What it covers (summary of the feature map)

- **Connect:** outbound-only connectors (no router ports, works behind CGNAT), direct client-to-connector path or relays (no peer-to-peer mesh yet), relays
  you can self-host, fallback over HTTPS/443, name-based resources (overlapping subnets are fine), automatic
  shortest path (LAN direct when on site).
- **Who and how:** any identity provider (GitHub, Google, Entra, Okta, OIDC, SAML, SCIM), device-bound keys, device
  posture, MFA per resource, policy as code in Git, just-in-time access with approvals.
- **Privileged access:** RDP, SSH, VNC, web apps, databases and Kubernetes, with brokered credentials, per-session
  Windows password rotation, session recording, and browser access with nothing to install.
- **Server management:** inventory, VM and hypervisor control, Wake-on-LAN, encrypted backups with restore tests,
  patch windows, drift detection, group commands, UPS handling, health alerts.
- **Clients:** Windows, macOS, Linux, iOS, Android, ChromeOS, browser, CLI, and stock tools (`ssh`, VS Code,
  Windows App). Phones use app-level tunnels, so no VPN profile is needed.
- **Quantum-safe by default:** post-quantum hybrid key exchange (ML-KEM-1024 + ECDH P-384) on every channel,
  hybrid signatures (ML-DSA-65/87 + ECDSA P-384), AES-256-GCM; classical-only connections are refused
  ([decision 0005](docs/decisions/0005-post-quantum-cryptography.md), as implemented: [decision 0006](docs/decisions/0006-panel-2026-12-11.md)).
- **Trust:** end-to-end encryption, node signing (a compromised console can't add devices), pinned server identity,
  offline break-glass keys, full audit log to your own storage.

The mapping of every feature to a component and milestone: [docs/FEATURE-TRACEABILITY.md](docs/FEATURE-TRACEABILITY.md).

## Layout

| Folder | Component |
|---|---|
| [`control/`](control/) | Control plane: identity, policy, keys, coordination, API |
| [`console/`](console/) | Web admin console (dashboard) |
| [`relay/`](relay/) | Relay servers (fallback data path), self-hostable anywhere |
| [`connector/`](connector/) | Site connector: outbound-only gateway into one network, agentless access |
| [`agent/`](agent/) | Server agent: direct access plus server management on the machine itself |
| [`clients/`](clients/) | Desktop, mobile, CLI and browser clients |
| [`policy/`](policy/) | Policy schema and examples |
| [`deploy/`](deploy/) | Deployment recipes for each mode |
| [`docs/`](docs/) | Architecture, deployment modes, security model, roadmap, decisions |
| [`src/`](src/) | **The code:** `Keyway.Core`, `Keyway.Node`, `Keyway.Server` libraries and the four programs |
| [`web/`](web/) | Console front end (plain HTML/CSS/JS) |
| [`tests/`](tests/), [`tools/`](tools/) | Tests, build script and end-to-end script |

## Documents

- [Implementation status](docs/STATUS.md) · [Parity with Tailscale / Twingate](docs/PARITY.md) · [Platforms](docs/PLATFORMS.md) · [Protocol KWP/1](docs/PROTOCOL.md) · [Building](docs/BUILDING.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Deployment modes](docs/DEPLOYMENT-MODES.md) · [Operations: settings and limits](docs/OPERATIONS.md)
- [Security model](docs/SECURITY-MODEL.md)
- [Feature traceability](docs/FEATURE-TRACEABILITY.md) (links every F-number in [`../FEATURES.md`](../FEATURES.md))
- [Roadmap](docs/ROADMAP.md)
- [Decisions](docs/decisions/)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## License

Open source. Server parts (`src/Keyway.Server`, `src/keyway-server`, `web/`) are AGPL-3.0-only; everything else
(core library, connector, agent, CLI, protocol) is Apache-2.0. Every file carries an SPDX header. See
[LICENSES/README.md](LICENSES/README.md) and [decision 0006](docs/decisions/0006-panel-2026-12-11.md), accepted by the owner on 2026-12-12.
