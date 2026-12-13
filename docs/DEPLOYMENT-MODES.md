# Deployment modes

Keyway has one codebase and three ways to run it. Every feature works in every mode. The only things that change are
**who runs the console**, **who carries the traffic** and **whose domain names are used**.

`<console-domain>` below is the domain that will host the public Keyway console (to be purchased). It's a single
setting (`KEYWAY_CONSOLE_DOMAIN`), never hard-coded.

## Summary

| | Self-hosted | Hosted | Hosted console + your routing |
|---|---|---|---|
| Console and control plane | You | Keyway (`<console-domain>`) | Keyway (`<console-domain>`) |
| Relays | You | Keyway, multi-region | **You** (Keyway relays switched off for your org) |
| Connectors and agents | You | You | You |
| Domain for the console | `access.example.com` | `yourorg.<console-domain>` or a custom domain (CNAME) | `yourorg.<console-domain>` or a custom domain (CNAME) |
| Domain for relays | `relay.example.com` | `relay-<region>.<console-domain>` | `relay.example.com` |
| Domain for resource names | `*.example.com` or a private zone | `*.yourorg.<console-domain>` or your own | Your own |
| Can the operator see traffic contents? | n/a (you are the operator) | No: end-to-end encrypted | No, and it doesn't carry it either |
| Cryptography | Quantum-safe profile `pq-hybrid-v1` | Same | Same |
| Can the operator see metadata (who connected to what)? | n/a | Yes, unless audit is set to your storage only | Console events only; flows stay on your relays |
| Works if Keyway's service is down? | Yes | Cached policy keeps working (F64) | Cached policy keeps working (F64) |
| Router ports needed | One (443) on the relay host, or none if the relay is on a cloud VM | None | One (443) on your relay host, or none if it's on a cloud VM |
| Cost | Free | Paid tiers (free for small use) | Paid tiers |

## Mode 1: Self-hosted

Everything runs on your machines. Nothing talks to Keyway's servers, not even for updates (unless you allow it).

```
 your users ──► relay.example.com:443 ◄── connector (home)      ◄── servers at home
            └─► access.example.com      ◄── connector (office)    ◄── servers at the office
                (console + control)     ◄── agent on a cloud VM
```

- **Minimum:** one small Linux VM (or Docker host) with a public IP or a port-forward of 443, running the
  `keyway` server in "all-in-one" mode (control plane + console + relay). SQLite storage.
- **TLS:** automatic certificates for your domain (ACME / Let's Encrypt), or bring your own certificate.
- **No domain yet?** "Address mode": public IP or a dynamic-DNS name, with the server's key pinned in every client,
  the way WORKSTATION works today (E20, E22).
- **No public IP at all (CGNAT)?** Put the relay on any cheap cloud VM; connectors at home still connect outbound.
- **High availability:** control plane on PostgreSQL with 2+ instances; several relays in different places.
- **Identity:** your own IdP (GitHub org, Google, Entra, Okta, Authentik, Keycloak, any OIDC) or local accounts.
- **Updates:** signed releases; you choose automatic, notify-only or manual.

## Mode 2: Hosted

Sign up at `<console-domain>`, add connectors and agents, done.

- Each organization gets `yourorg.<console-domain>` and can add a custom console domain (`access.example.com`,
  CNAME plus automatic certificate).
- Keyway runs relays in several regions; clients still connect peer-to-peer whenever they can (F2), so most
  traffic never touches a relay.
- Traffic is end-to-end encrypted between client and connector/agent (F50). Relays forward encrypted packets.
- Audit logs can be streamed to your own storage, and optionally kept only there (F56).

## Mode 3: Hosted console, your routing ("bring your own routing")

For people who want the convenience of a managed console but **don't want any of their traffic to pass through
someone else's network**. This is the main difference from Twingate, whose relays are always Twingate's.

1. Deploy one or more `keyway relay` instances on your own domain and network (`relay.example.com`), for example on
   the same machine as a connector, or on a VPS you control.
2. Register them in the console. Each relay proves ownership with a signed enrollment token and a DNS TXT record.
3. Set the organization's routing policy to `relays: own-only`. From then on:
   - clients and connectors are told only about your relays;
   - Keyway-run relays refuse sessions for your organization;
   - the console shows a warning if none of your relays is reachable, instead of silently falling back.
4. Optional: resource names under your domain (`rdp.office.example.com`) served by your own DNS or by the connector.

What still goes to the hosted console: sign-in, policy, device registration, and coordination messages (which
device is where). With node signing (F49), even the hosted console can't add a device to your organization.

## Moving between modes

- **Export:** a signed bundle of the organization's policy, people-group mappings, sites, servers, resources and
  public device keys. No private keys or recorded sessions.
- **Import** into another control plane; devices re-enroll automatically with a one-time migration token.
- Typical path: start self-hosted at home → move to hosted when a team joins → keep your own relays (mode 3).

## Mixing per site

A routing policy can be set per site: for example, the office routes only through `relay.office.example.com`,
while laptops on the road may use the nearest hosted relay. Rules are in [`../policy/`](../policy/).
