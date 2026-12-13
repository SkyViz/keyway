# Round 5 tally: final review of round 4. Pass = 4 of 5.

| | P1 security | P2 network | P3 product | P4 maintainer | P5 operations | Result |
|---|---|---|---|---|---|---|
| Q1 accept round 4 with the 6 deviations | a | a | a | a | a | **a, 5/5: accepted** |
| Q2 labels honest | b | a | b | b | a | **2/5: not passed.** Fix and vote again |

## Q2 label changes asked for

| Row | Asked by | Change | Applied |
|---|---|---|---|
| F1 | P4 | ◐, unless a connector failover test is added | Test added (DataPlaneE2E.D98: two connectors, the first stops, sessions continue); stays ✅ |
| F8 | P3 | ◐: exit covers apps using `keyway up` only; whole-device exit needs VPN mode (X) | ◐ |
| F12 | P3 | ◐: no SAML | ◐ |
| F41 | P3 | ◐: start, stop and status only; no console or snapshots; no Proxmox, ESXi or cloud | ◐ |
| F63 | P1 | ◐: HA tested as a standby on one host; keys are DPAPI-bound per machine | ◐ |

Totals go from 42 ✅ · 18 ◐ · 6 X to **38 ✅ · 22 ◐ · 6 X**.

## Conditions (merged)

Fixed in code:
- **P5, runs that never report:** runs stuck in `sent` become `lost` after a timeout, or when the agent reconnects. Either way it alerts, writes an audit entry, and stops a rollout.
- **P5, apt preset:** sets `DEBIAN_FRONTEND=noninteractive`.
- **P2, syslog transport:** syslog streams get a send timeout. UDP messages are kept to 2 KB (RFC 5426).
- **P2 and P1, exit node:** it tries every address it checked, not only the first. It refuses NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses that wrap a private IPv4 address. Docs: IP literals skip the domain blocklist.
- **P2, failover speed:** with several addresses, each gets a shorter dial timeout.
- **P1, API auth failures:** summarized once a minute instead of one signed audit entry each.
- **P1, plain HTTP API:** `--api-public` without a certificate is refused unless `--api-insecure-http` is given.
- **P1, MCP and the root key:** `keyway-server mcp` runs on a read-only REST API key (`--api URL --api-key-env VAR`). It no longer needs `root.key` online, unless `--use-root-key` is given.
- **P4:** the top-level `LICENSE` now points to `LICENSES/README.md`. The `Directory.Build.props` comment is fixed.
- **P3:** CLI usage text fixed for `dev-setup` and `rdp`.

Fixed in docs, in-row:
- F43, F44 and F47 say "real systems untested".
- F56 says UDP syslog is best effort, and TCP/TLS can lose the batch in flight. Only HTTPS is at-least-once.
- F63 says: tested with two processes on one local disk; takeover happens only when the active process dies or releases the lock, so use a watchdog for a hung server.
- The Untested list adds: OIDC and SCIM tested only against a mock IdP; SIEM tested only against local fake receivers.

## Round 5b: Q2 voted again after the fixes

| | P1 | P2 | P3 | P4 | P5 | Result |
|---|---|---|---|---|---|---|
| Q2 labels honest | a | a | a | a | a | **a, 5/5: passed** |

Final review complete: Q1 passed 5/5 and Q2 passed 5/5.

Fixed right away after 5b:
- **F1 row:** says failover happens once the server sees the stopped connector as offline. Sessions opened before that can fail.
- **`keyway-server mcp --use-root-key`:** warns on every start. Limitation #5 says it brings root.key back online.
- **Limitation #6:** a leaked write-scope API key can create tokens and replace the policy. Use a short `--days` and turn the F49 lock on.
- **README:** the list of what can't be built matches list X (F2, F15, F22, F26, F27, F37).
- **Agent run steps:** capped at 2.5 h (`MaxStepSeconds`), below the server's 3 h lost-run deadline.

Follow-ups moved to the roadmap in STATUS.md:
- **P2:** an HA heartbeat or lease, so the standby takes over from a hung server.
- **P2:** RELP for syslog that never drops a batch.
- **P5:** agents list their in-progress runs in `hello`, so a short reconnect doesn't mark a run lost.
- **P5:** derive the lost-run deadline from the run's own timeout. Today multi-step runs can exceed 3 h only if their steps are set that long.
- **P1:** per-route scopes for API keys.
- **P4:** copy the verbatim AGPL-3.0 and Apache-2.0 texts before publishing. F65 stays ◐ until then.
