# Keyway vs Tailscale and Twingate (2026-12-12, 0.1.0-dev)

Panel decision D4: a feature counts as **done** only if [STATUS.md](STATUS.md) shows ✅ with test evidence.
◐ = partly built (STATUS lists what is missing). **X** = cannot be built on WORKSTATION ([list X](STATUS.md#list-x-cannot-be-built-here)
names the blocker). The Tailscale and Twingate columns are from their public documentation as known to the panel;
check their current docs before relying on a row. Keyway is **experimental and unaudited**.

## Summary

Keyway now covers most of both products' feature lists **in userspace**: outbound-only connectors, named and subnet
resources, site-to-site, exit nodes with a domain filter, public publishing, device sharing, split DNS, WebSocket
and proxy fallback, OIDC + SCIM, posture, a node-signing lock, browser access, file sending, a REST API, SIEM
streaming, HA and an MCP server. It adds things neither has: post-quantum hybrid crypto on every Keyway channel,
sealed session recording with live view, offline grants and break-glass, and fleet operations (inventory, drift,
four-eyes runbooks, verified backups, patch rollouts, UPS, hypervisor control).

Several rows are only partly there (SAML, whole-device exit, cross-machine HA; see the ◐ rows), and it is **not** at parity where a kernel driver, UDP transport or native apps are needed: no VPN (TUN) mode, no NAT
traversal / peer-to-peer over UDP, no mobile apps. Those are in list X with their blockers.

| Area | Tailscale | Twingate | Keyway | Keyway status |
|---|---|---|---|---|
| **Connectivity** | | | | |
| Outbound-only connectors, no open ports | subnet router node | ✓ Connector | `keyway-connector` | ✅ F1 |
| Connector high availability | HA subnet routers | ✓ | several connectors per site; a stopped one is skipped | ✅ F1 (failover test DataPlaneE2E.D98) |
| Peer-to-peer with NAT traversal | ✓ (WireGuard, STUN) | ✓ | direct path when the connector has a reachable address | ◐ F6; NAT traversal **X** (F2) |
| Relay fallback | ✓ DERP | ✓ relays | built-in or self-hosted relay, ciphertext only | ◐ F3 (no peer relays) |
| Fallback over 443 / WebSocket / proxies | ✓ DERP over HTTPS | ✓ | `ws://`/`wss://` and HTTP CONNECT proxies | ◐ F4 (no QUIC: **X**) |
| Name-based resources, overlapping subnets | MagicDNS, subnets | ✓ | resource names resolved inside the site | ✅ F5 |
| Split DNS without a driver | MagicDNS | ✓ | `keyway dns`: NAME.keyway → per-resource loopback address | ✅ A23 (part of F10) |
| CIDR / subnet resources, site-to-site | ✓ subnet routes | ✓ | `cidr` + `ports`; connector-to-connector forwarding | ✅ F7 |
| Exit nodes / DNS filtering | ✓ exit nodes (whole device) | ✓ exit networks, Internet Security | `exit:NAME`, `--exit-block`; apps using `keyway up` only, whole-device exit needs VPN mode (X) | ◐ F8 |
| Publish a service publicly | ✓ Funnel | — | `keyway-connector run --publish` (TLS, opt-in, audited) | ✅ F9 |
| Share a device's service with others | ✓ sharing | — | `keyway share NAME --port N` | ✅ A4 |
| Full VPN mode (TUN) | ✓ | ✓ | no driver | **X** (F10 VPN mode) |
| Userspace / proxy mode | ✓ userspace networking | — | `keyway up`: SOCKS5 + HTTP CONNECT + PAC, local auth, autostart | ◐ F10 (VPN mode X) |
| Offline operation when control is down | — | — | signed offline grants | ✅ F64 |
| Connectivity diagnostics | `ping`, `netcheck` | ✓ | `keyway ping`, `keyway netcheck` | ✅ F25 |
| **Identity and policy** | | | | |
| SSO with Google / Microsoft / Okta / OIDC | ✓ | ✓ | OIDC + SCIM, allowed domains or exact addresses; SAML not built; OIDC tested for real with Okta, SCIM only against a mock | ◐ F12 |
| SCIM provisioning | ✓ | ✓ | SCIM 2.0 Users/Groups; deactivation revokes devices | ◐ F12, ✅ F13 |
| Policy as code | ✓ HuJSON | ✓ Terraform | strict JSON; CLI and REST | ◐ F19 (no visual editor or Git sync) |
| Device posture | ✓ | ✓ | OS version, disk encryption, firewall, screen lock; fails closed | ✅ F16 |
| MFA per resource | via IdP | ✓ | TOTP step-up per rule | ✅ F17 |
| Just-in-time access | ✓ (integrations) | ✓ | request, approve, time-boxed | ✅ F21 |
| Usage-based auto-lock | — | ✓ | `expireUnusedDays` | ✅ F24 |
| Tags, auth keys, ephemeral nodes, key expiry | ✓ | ✓ service accounts | tags, reusable tokens, ephemeral devices, key expiry + re-auth | ✅ A12 |
| Tailnet lock (control plane can't add nodes) | ✓ | — | node-signing lock, enforced by connectors | ✅ F49 |
| Guest invites, multi-org | ✓ sharing | ✓ | single-use invites; multi-tenant | ✅ F18 |
| Delegated admin roles | ✓ | ✓ | roles scoped to sites | ✅ F60 |
| **Sessions and audit** | | | | |
| SSH with short-lived certs | ✓ Tailscale SSH | ✓ | SSH CA, per-person principal, force-command, no-pty | ✅ F28, F14, F23 |
| Session recording | ✓ SSH recording | ✓ | every session, sealed to the org key | ◐ F30 (protocol-aware replay X) |
| Live session view and kill switch | — | ✓ | `sessions watch`, kill by session/user/device | ✅ F31 |
| Browser access without a client | — | ✓ (clientless) | web resources through the server after SSO, header injection | ◐ F32, F29 (RDP/SSH in browser X) |
| File sending | ✓ Taildrop | — | `keyway send` / `receive` | ◐ F33 (no clipboard policy) |
| Audit log | ✓ | ✓ | hash-chained, ML-DSA-signed | ✅ F55 |
| Log streaming to SIEM | ✓ | ✓ | HTTPS and RELP (at-least-once; RELP tested against a real rsyslog imrelp in CI) and syslog over UDP (best effort), TCP or TLS | ✅ F56 |
| Anomaly alerts | — | ✓ (some) | new device, new prefix, odd hour, refusal bursts | ✅ F53 |
| Compliance evidence | ✓ (enterprise) | ✓ | signed evidence bundle | ✅ F58 |
| **Platforms and operations** | | | | |
| Windows, macOS, Linux, BSD | ✓ | ✓ (no BSD) | CLI + local web UI on all; tested on Windows | ◐ F34 |
| iOS / Android apps | ✓ | ✓ | — | **X** (F34, F37) |
| REST API | ✓ | ✓ GraphQL | `/api/v1` + OpenAPI, API keys with per-route scopes | ◐ F59 (no Terraform: X) |
| MCP server for AI agents | ✓ (community) | — | `keyway mcp`, `keyway-server mcp` | ✅ F62 |
| Kubernetes | ✓ operator | ✓ operator | Dockerfile, Helm, sidecar (untested) | ◐ F61 (no operator) |
| Self-hosted control plane, HA | Headscale (third party) | — | `keyway-server`; standby on the same host survives a process crash or a stalled server (self-fencing), not a machine loss | ◐ F63 |
| Open source | clients yes, control plane no | no | everything (AGPL server, Apache clients) | ◐ F65 (not published) |
| Fleet operations (VMs, backups, patching, UPS) | — | — | agent runbooks with approvals and rollouts; real systems untested | ✅ F43, F44, F46, F47; ◐ F41 |
| **Security** | | | | |
| Post-quantum key exchange | classical WireGuard (optional PQ PSK) | classical TLS | ML-KEM-1024 + ECDH P-384 on Keyway channels, experimental | ◐ F11 (D5 exceptions) |
| DoS protection before authentication | ✓ | ✓ | admission gate on every pre-auth listener | ✅ A19 |
| End-to-end encryption past relays | ✓ | ✓ | ✓ | ✅ F50 |
| Offline break-glass access | — | — | root-signed single-use grants | ◐ F52 |

## How this was decided

Every batch passed 4/5 or 5/5 in the 5-agent panel; conflicts went to the 3-agent panel (`docs/panel/`).
Round 4 ([ballot-4](panel/ballot-4.md), [tally](panel/round-4-tally.md)) chose to build lists B1–B4 in order with a
test run after each, and to write list X with blockers. Decision [0009](decisions/0009-complete-the-project.md)
records what was built and every deviation from the ballot.
