# Feature traceability

Implementation status per feature: [STATUS.md](STATUS.md). Source of truth for features: [`../../FEATURES.md`](../../FEATURES.md) (Part 4, F1–F66). This table says which
component builds each one and in which milestone ([ROADMAP.md](ROADMAP.md)). When a feature changes there, update
this table in the same commit. If Keyway moves to its own repository, copy `FEATURES.md` into `docs/` and fix the links.

Modes: **S** self-hosted, **H** hosted, **B** hosted console + your routing. All features apply to all three
unless noted.

| F | Feature | Component(s) | Milestone | Mode notes |
|---|---|---|---|---|
| F1 | Outbound-only connectors, HA | connector, control | M1 | |
| F2 | Peer-to-peer, NAT traversal, WireGuard | clients, connector, agent | M2 | |
| F3 | Self-hostable relays + peer relays | relay | M2 | B: own relays only |
| F4 | Fallback transports (443, WebSocket, HTTP/2, QUIC), proxy-aware | relay, clients | M1 | |
| F5 | Name-based resources across overlapping subnets | connector, clients | M1 | |
| F6 | Automatic shortest path (LAN → direct → relay) | clients, control | M1 | |
| F7 | Subnet routing, site-to-site | connector | M6 | |
| F8 | Exit nodes / static egress IP, DNS filtering | connector, relay | M6 | |
| F9 | Publish a service publicly behind sign-in | relay, control | M6 | B: published on your relay and domain |
| F10 | App-level tunnels everywhere, VPN mode optional | clients | M2 | |
| F11 | Quantum-safe everywhere, required (decision 0005) | all | M1 | Same profile in every mode |
| F12 | Any IdP (GitHub, Google, Entra, Okta, OIDC, SAML), SCIM | control | M1 | S: also local accounts; R5: allowedEmails, sub binding (OPERATIONS.md) |
| F13 | Push-based deprovisioning, polling backstop, fail-closed | control | M5 | |
| F14 | Per-person server accounts on every OS | agent | M4 | |
| F15 | Hardware-bound device keys | clients | M2 | |
| F16 | Device posture (OS, encryption, EDR) | clients, control | M5 | |
| F17 | MFA at connect, step-up per resource | control, clients | M2 | |
| F18 | Multi-org accounts, guest invite links | control, console | M5 | |
| F19 | Policy as code in Git + visual editor | policy, control, console | M1 | |
| F20 | All policy dimensions in one rule | policy, control | M6 | |
| F21 | Just-in-time access with approvals | control, console | M3 | |
| F22 | Per-account session fences on Windows | connector, agent | M1 | |
| F23 | SSH command rules, sudo on approval | connector, agent | M3 | |
| F24 | Usage-based expiry | control | M3 | |
| F25 | Capability discovery in every client | clients, control | M1 | |
| F26 | RDP credential brokering + automatic sign-in | connector, agent, clients | M1 | Credentials stay on site, never in the console |
| F27 | Per-session Windows password rotation | agent, connector | M3 | |
| F28 | Short-lived SSH certificates | control, agent | M1 | |
| F29 | Database, Kubernetes, web apps with injected credentials | connector | M3 | |
| F30 | Session recording (SSH, RDP, VNC) | connector | M3 | Stored where you choose |
| F31 | Live view, shadowing, kill switch | connector, console | M3 | |
| F32 | Browser access (RDP, SSH, VNC), no install | console, connector | M3 | B: browser traffic via your relay |
| F33 | File transfer and clipboard control | connector, clients | M3 | |
| F34 | One launcher on every platform | clients | M2 | |
| F35 | One-tap "open my desktop" (pick, wake, sign in) | clients, agent | M4 | |
| F36 | Works with stock tools | clients | M1 | |
| F37 | Widgets, Shortcuts, on-demand connect | clients | M2 | |
| F38 | Plain-language errors | clients, control | M1 | |
| F39 | Generated developer setup (SSH, VS Code, DB clients) | clients | M2 | |
| F40 | Fleet inventory | agent, console | M4 | |
| F41 | Hypervisor control (Hyper-V, Proxmox, ESXi, cloud) | agent | M4 | |
| F42 | Wake-on-LAN through any site node | connector, agent | M4 | |
| F43 | Encrypted, verified backups with restore tests | agent | M4 | Backup storage is yours in every mode |
| F44 | Patch orchestration with maintenance windows | agent, control | M4 | R2: run reporting and deadlines (PROTOCOL.md, Agent runs) |
| F45 | Config drift detection | agent | M4 | |
| F46 | Group commands with approval and recording | agent, control | M4 | |
| F47 | UPS integration | agent | M4 | |
| F48 | Health monitoring and alerts | control, agent, console | M4 | |
| F49 | Node signing against control-plane compromise | control, clients, agent | M5 | Essential for H and B |
| F50 | End-to-end encryption | clients, connector, agent | M2 | |
| F51 | Pinned server identity, mismatch warnings | clients | M1 | |
| F52 | Offline break-glass keys with alerts | agent, control | M1 | |
| F53 | Anomaly alerts | control | M5 | |
| F54 | Reproducible, signed releases; audits; bug bounty | all | M6 | |
| F55 | Central audit log | control | M3 | |
| F56 | Audit/recording streaming to your storage or SIEM | control, connector | M3 | H/B: "your storage only" option; R4: RELP, lag alert |
| F57 | "Who can reach what" reports | control, console | M3 | |
| F58 | Compliance evidence, data-region choice | control | M6 | H: region choice |
| F59 | API, Terraform provider, CLI, webhooks | control, clients | M5 | |
| F60 | Delegated admin roles per site or group | control, console | M5 | |
| F61 | Kubernetes operator, Docker sidecar | connector, agent | M6 | |
| F62 | MCP server for AI agents | control | M6 | |
| F63 | Self-hostable control plane, single binary, HA option | control, deploy | M1 | R1: self-fencing watchdog, service install --ha |
| F64 | Offline operation on cached policy | control, clients, connector, agent | M5 | |
| F65 | Open-source everything, open policy format | all | M1 | |
| F66 | Free self-hosted; free small hosted tier | deploy, console | M5 | |

## Existing features carried over (E1–E36)

E1–E7 (identity) → F12, F13, F14, F25. E8–E13 (least privilege) → F20, F22, F23. E14–E16 (credentials) → F15, F26,
F27. E17–E24 (network) → F1, F4, F6, F51, F64. E25–E30 (clients) → F10, F34, F36, F39. E31–E36 (operations) →
F41, F43, F45, F48, F52, F63, F66.
