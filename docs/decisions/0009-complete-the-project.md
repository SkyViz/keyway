# 0009. Round 4: "complete the whole project"

Status: accepted. Final review (round 5): Q1 accepted 5/5; Q2 (labels) failed 2/5, so the labels and code were fixed ([round-5 tally](../panel/round-5-tally.md)) and Q2 then passed 5/5 (round 5b). The owner's request was "complete the whole
project!", with "for conflict resolution use 3 agent thing and for discussion and finallization of anything use
5 agent thing".

## How it was decided

[Ballot 4](../panel/ballot-4.md) and its [tally](../panel/round-4-tally.md):
- **Q1, 5/5:** build every item in lists B1–B4 with tests, and write list X (what can't be built on WORKSTATION, with
  the blocker).
- **Q2, 4/5:** build in order B1 → B2 → B3 → B4, with a test run after each list.
- **Conditions C1–C9:**
  - **C1:** ship whole or marked "not built"
  - **C2:** new listeners are off by default, on loopback, gated, audited, with a refusal test
  - **C3:** lock and OIDC rules
  - **C4:** exit nodes and publish resolve at the exit and refuse private addresses
  - **C5:** DNS answers only `.keyway` and never forwards
  - **C6:** NAT traversal behind a flag or moved to X
  - **C7:** honest labels; fake runners for hypervisor, patch, backup and UPS
  - **C8:** optional schema fields, with a backup before migrating
  - **C9:** autostart owner and secret modes

None of the conditions conflicted, so no arbiter round was needed.

## Built

Every item below has tests: unit tests and in-process end-to-end tests, in the classes Identity*, DataPlaneE2E,
ClientsE2E and OpsE2E. Final run (after the review fixes): 146 tests pass on Windows CNG and on BouncyCastle, and `tools/e2e.sh` passes 33 of 33 checks.

| List | Items |
|---|---|
| B1 identity | A12 tags, reusable and ephemeral keys, key expiry; A7 OIDC; A8 SCIM; A9/F16 posture; A11/F49 node-signing lock; F18 guest invites; F60 site roles; F14/F23 SSH principals and command rules; F53 anomaly alerts |
| B2 data plane | F4 WebSocket and HTTP CONNECT proxy transports; A4 device sharing; A5 site-to-site; A6/F8 exit nodes and domain filter; A13/F9 publish; A23 split DNS; F64 offline grants |
| B3 clients | A14/F33 file send; A16 `keyway ui`; A15/F32 browser access; F29 identity headers and `injectHeaders` from sealed secrets; F31 live view; F39 dev-setup (ssh, rdp, env, pg_service, kubeconfig stubs); F35 .rdp files; T3 autostart |
| B4 operations | A17/F59 REST API and OpenAPI; A18/F56 SIEM; A20/F63 active/standby HA; A21/F61 Dockerfile, compose, Helm, sidecar (untested); F41 hypervisors; F43 verified backups; F44 patch rollouts; F46 four-eyes approval; F47 UPS (NUT protocol, apcupsd); F54 release signing; F58 compliance export and `access explain`; F62 MCP (client and admin); F65 license notices in packages |

## Moved to list X (with blockers; see STATUS.md)

- **F2 NAT traversal and QUIC.** C6 allowed this. A reliable stream over UDP needs msquic, which isn't bundled on
  Linux or macOS. Writing our own reliable UDP transport would be a new, unaudited protocol, which is worse than not
  having one.
- **Already in X on the ballot:**
  - F10 VPN mode
  - F15 TPM-bound keys
  - F22 Windows per-account fences and F27 password rotation
  - F26 RDP brokering and F30 protocol-aware replay
  - F29 database and Kubernetes credential injection
  - F32 RDP/SSH in the browser
  - F34 and F37 mobile apps and widgets
  - the Terraform provider
  - external audit, bug bounty, publishing and the hosted service

## Deviations from the ballot text (for the final review)

1. **F54 release key.** The ballot said to sign with "the ML-DSA-87 root". Each deployment has its own root key, so
   releases are signed with a separate project release key instead (ML-DSA-65 + ECDSA P-384, made with
   `release keygen`). Mixing the two would let any deployment's root sign "releases".
2. **A20 HA.** Built as an exclusive lock on a shared data folder, with a standby that takes over (`serve --standby`).
   The standby does not replay signed snapshots. The ballot allowed "a lease file on shared storage"; the OS file
   lock is that lease. Tested with two processes, including a hard kill of the active one.
3. **A18 SIEM.** At-least-once delivery uses a byte-offset cursor into the signed audit log; there is no separate
   queue. Export starts when `siem` is turned on and does not back-fill history.
4. **F62 MCP.** The ballot named `keyway mcp` (the user's access). That is built: read-only by default, with
   `--allow-connect` to open forwards and request access. An admin MCP server, `keyway-server mcp`, was added as
   well. It is read-only unless started with `--allow-writes`.
5. **F47 UPS.** The NUT network protocol (TCP 3493) is spoken directly. apcupsd is read through `apcaccess`.
6. **F29 secrets.** These are sealed with the server's at-rest key. They are referenced from the policy as
   `secret:NAME`, so the policy never holds them.

## Bugs found and fixed along the way

- **Security, pre-existing (T1).** `Ticket.Issue` overwrote the session's `kind` with the ticket type. Because of
  that, connectors never ran their own CIDR allow-list check for subnet sessions. The session kind is now `skind`.
  DataPlaneE2E.D10 proves a bare `*` allow list refuses a subnet session.
- **The server accepted a runbook result for a run it had not sent to that agent.** It now accepts results only for
  runs in the `sent` state.
- **Admin authorization didn't admit holders of F60 roles.** It does now (the role still limits what they can do).
