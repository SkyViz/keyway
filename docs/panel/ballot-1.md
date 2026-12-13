# Panel ballot, round 1 (2026-12-12). Rule: an item or decision passes only with 4 of 5 votes for the same option.

Goal from the owner: "all features of Twingate and Tailscale", open source, keeping everything asked for before:
post-quantum crypto everywhere (experimental/unaudited, said honestly), self-hosted / hosted / hosted-console +
own-routing modes, every desktop and server OS, C# 5 code (LangVersion 5) on .NET 10, BouncyCastle allowed, AGPL
server + Apache rest. Current state: keyway/docs/STATUS.md (16 done, 24 partial, 26 not started), PLATFORMS.md,
PROTOCOL.md, decisions 0005-0007. Code: keyway/src. Admin rights only via a block the owner runs himself; no driver
can be installed unattended. One working session (several hours) is available now; the rest goes to a roadmap.

## Items: vote NOW (build this session) / DEFER (roadmap) / REJECT, and rank the NOW items 1..n
A1  Userspace "VPN": `keyway up` local SOCKS5 + HTTP CONNECT proxy reaching every allowed resource by name
    (name.keyway), by IP inside allowed CIDRs, with a PAC file. (Tailscale userspace networking, Twingate client)
A2  Kernel VPN mode (Wintun on Windows, utun on macOS, /dev/net/tun on Linux) with real IP routing.
A3  Peer-to-peer direct paths with NAT traversal (UDP hole punching coordinated by the control plane; reliable
    stream layer over UDP), relay only as fallback. (Tailscale DERP/disco)
A4  Mesh: any enrolled device can share its own local services (`keyway share 3389`), i.e. every node can be a
    connector for itself. (Tailscale peer-to-peer access)
A5  Subnet routes and site-to-site: CIDR resources ("10.1.0.0/16" with port lists) through a connector; connector-to-
    connector forwarding between sites.
A6  Exit nodes (all internet traffic through a chosen node) + DNS/domain filtering blocklists at the exit.
A7  SSO: built-in OIDC relying party (Google, Entra ID, Okta, Auth0, Keycloak, GitHub via OAuth) for user enrollment
    and periodic re-authentication; IdP MFA counts as MFA.
A8  SCIM 2.0 server endpoint (Users, Groups) for automatic provisioning and push deprovisioning -> revoke.
A9  Device posture: agent/client report OS version, disk encryption, firewall, screen lock; policy conditions on them.
A10 Live session registry, admin live view, kill switch (revoking a device or user cuts open tunnels at once).
A11 Node-signing lock (tailnet-lock equivalent): offline org signing keys sign device keys; connectors refuse
    tickets naming an unsigned client key even if the control plane is compromised.
A12 Key expiry and re-auth, ephemeral nodes (auto-removed), node tags usable in policy, reusable pre-auth keys.
A13 Public publishing (Funnel/Serve equivalent): an HTTPS endpoint on the server forwarding to a resource; ACME
    (Let's Encrypt) or a provided certificate.
A14 Device-to-device file send (Taildrop equivalent), end-to-end encrypted through the existing channels.
A15 Clientless browser access to internal web apps through the console as an authenticated reverse proxy.
A16 Desktop client UI on every OS: `keyway ui` local web page (status, resources, connect, MFA) instead of per-OS GUIs.
A17 Public REST API with API keys and an OpenAPI document (Terraform/automation ready; provider itself later).
A18 Audit/event streaming to a SIEM (syslog RFC 5424 over TLS, HTTPS JSON webhook batches).
A19 DoS hardening of unauthenticated handshakes: per-IP rate limits, concurrent-handshake caps, cost before crypto.
A20 High-availability control plane (two servers, shared state, failover).
A21 Container/Kubernetes deployment files (Dockerfile, compose, Helm chart, connector sidecar) - files only.
A22 Usage-based auto-lock completed (grants never used expire; Twingate "usage-based auto-lock").
A23 Split DNS / name-based interception without a driver: local DNS responder + per-resource loopback addresses.

## Decisions (pick one option each)
D1 Driverless networking: (a) A1 proxy first, TUN later; (b) TUN now; (c) both now.
D2 Peer-to-peer transport: (a) UDP + own reliability layer now; (b) TCP simultaneous-open hole punching now;
   (c) defer P2P, keep direct-to-connector + relays this session.
D3 SSO: (a) built-in OIDC relying party; (b) only via an external proxy (oauth2-proxy); (c) defer.
D4 How to report parity honestly: (a) a feature-by-feature table vs Tailscale and Twingate in docs/PARITY.md marking
   done / partial / missing; (b) only update STATUS.md.
D5 Crypto rule for new features: every new channel must use KWP/1 (no new classical-only paths), except where an
   outside standard forces otherwise (ACME/TLS for public publishing, OIDC/JWT signatures from IdPs, SCIM over TLS
   proxy), and each exception is listed in STATUS.md. (a) agree; (b) disagree (say what instead).
