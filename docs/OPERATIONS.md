# Operations: settings and limits (0.1.0-dev)

These are the settings added in panel round 6 ([tally](panel/round-6-tally.md)). Each one is a documented config value,
and `keyway-server status` shows how close each limit is, under `margins`.

## High availability (R1)

| Setting | Where | Default | Meaning |
|---|---|---|---|
| `fenceAfterSeconds` | `server.json` | 45 | `serve` kills itself if its serving path stalls this long. 0 turns it off; otherwise 15 to 600 |

- The watchdog probes every 5 s. A probe passes when two things work within 10 s each: taking the state lock, and the
  control accept loop taking a loopback probe connection. The server fences only after at least 3 failed probes, and
  only when the last good probe is older than `fenceAfterSeconds`.
- A fence kills the process without a crash dump, so no key material ends up in a dump file. The OS then releases
  `data/active.lock` and the standby takes over. The standby audits `ha.takeover`, naming the old server's host and
  pid from `data/active.lease`, and sends an alert. If the fenced server could still write, it also audited `ha.fence`.
- If the whole process was paused (a saved VM, a sleeping host, SIGSTOP), the watchdog starts over instead of fencing.
  A frozen process or a dead host can't fence itself, so keep an external watchdog for those cases.
- Install every HA node with `keyway-server service install --ha [--listen H:P ...]`. Its service runs
  `serve --standby`: whichever node takes the lock first becomes active, and a fenced or crashed node that the
  service manager restarts comes back as a standby. Without `--ha`, a restarted node would fail because the other
  server is active.
- A start that finds a cut last line in `audit.jsonl` (the process died mid-write) saves the cut bytes to
  `audit.jsonl.partial-*`, truncates the line and audits `audit.repair`.
- `status` → `margins.watchdog` shows `lastGoodProbeSecondsAgo`, `failedProbes` and `fenceAfterSeconds`.

## Runbook and patch runs (R2)

| Setting | Where | Default | Meaning |
|---|---|---|---|
| `alerts.runSilentMinutes` | policy | 10 | A run that its agent stops reporting as running for this long is `lost` |
| `alerts.runDeadlineHours` | policy | 24 (max 72) | No run stays `sent` longer than this |
| `stepTimeoutSeconds` | agent.json | 14400 (4 h) | Cap for a step without its own `timeoutSeconds`; no step runs longer than 24 h |

- Agents list their runs in every heartbeat (default every 30 s), so a long patch or backup is no longer marked lost by
  a fixed 3 h limit while the agent keeps reporting it; each step still stops at its timeout (default 4 h) and a run
  at 24 h. Agents from before round 6 keep the old rules: lost after 3 h, or when they reconnect without the
  result.
- A lost run alerts, is audited (`runbook.lost`) and stops a patch rollout. A result that arrives later is still
  recorded and audited (`runbook.late`).
- `status` → `margins.runs` shows `longestSilentSeconds` and `oldestSentSeconds` against their limits.

## REST API key scopes (R3)

`apikey create NAME --scope a,b` with these scopes:

| Scope | Allows |
|---|---|
| `read` | Every GET, plus `POST /api/v1/policy/check`. Every key has it |
| `sessions:write` | Ending sessions; `keyway-server mcp --allow-writes` needs it |
| `nodes:write` | Revoking nodes |
| `policy:write` | Replacing the policy (as strong as an admin) |
| `tokens:write` | Creating enrollment tokens (as strong as an admin) |
| `runs:write` | Starting runbooks |
| `approvals:write` | Reserved for approving access requests. No key may hold it together with `runs:write` |
| `write` | Legacy (keys made before round 6): every write |

- A route without a scope is refused to every key.
- A 403 names the missing scope and is audited (`api.call` denied, `needs`).
- OpenAPI (`/openapi.json`) shows each route's scope as `x-keyway-scope`.

## SIEM export (R4)

| Setting | Where | Default | Meaning |
|---|---|---|---|
| `siem.syslog` | policy | | `udp://`, `tcp://`, `tls://`, `relp://` or `relps://` HOST:PORT |
| `siem.maxLagMinutes` | policy | 15 | Alert and audit (`siem.lag`) when the export falls this far behind the audit log |
| `siem.maxMessageBytes` | policy | 8192 | RELP messages are cut to this size (details first) |

- RELP runs one session with up to 32 messages in flight. The cursor moves only past messages the collector
  acknowledged with 200. A refusal, a timeout (connect 10 s, answer 30 s), `serverclose` or an answer out of order
  ends the session. The export then resends from the first unacknowledged entry after a jittered backoff.
- One entry that the collector refuses 3 times in a row is alerted and audited (`siem.poison`). Later entries wait
  behind it, and none is skipped.
- `relps://` verifies the collector like `tls://` (system trust store and host name), with no plaintext fallback.
- RELP has been tested only against an in-repo fake collector, not yet against a real rsyslog `imrelp`.
- `status` → `margins.siem` shows `behindSeconds`, `sent` and `failures`.

## SSO allow-lists (R5)

| Setting | Where | Meaning |
|---|---|---|
| `identity.oidc.allowedDomains` | policy | E-mail domains that may sign in (today's rule) |
| `identity.oidc.allowedEmails` | policy | Exact lower-case addresses that may sign in; the IdP must send `email_verified: true` |
| `identity.oidc.emailVerifiedOptional` | policy | Unsafe: lets `allowedEmails` admit addresses without `email_verified`. Warns at every start and audits `oidc.unverified` |

- Either list can admit a sign-in, and the audit (`oidc.admit`) records which one did.
- With `userClaim: email`, at least one of the two lists is required.
- The first sign-in binds the Keyway user to the IdP account (issuer + `sub`). A later sign-in to that user from a
  different account is refused and audited. `keyway-server sso unbind USER` removes the binding when an account
  was really replaced.

## Source offer (vote 8, AGPL-3.0 section 13)

The server is AGPL-3.0-only, so everyone who uses it over a network gets an offer of its source code.

| Setting | Where | Default | Meaning |
|---|---|---|---|
| `sourceServe` | `server.json` | `true` | `false` turns the offer off. Only the copyright holder may rely on this; anyone running a modified copy must still offer its source to network users, whatever this setting says. `serve` logs a warning when it is off |
| `sourceUrl` | `server.json` | unset | An absolute `https://` URL where you publish your copy's source. `/source` then redirects there. Use it if you change Keyway: the bundled archive is the unmodified source |

Where the offer appears:
- **What is served:**
  - `GET /source` serves the archive;
  - `GET /source.json` describes it (licence, version, file, size, sha256, commit, and whether the tree had local changes).
  - Both work on the console listener and the API listener, without signing in, limited to 20 downloads a minute per address.
- **Console:** a link on the sign-in panel and in the sidebar, and a "Source" row under Server on the Overview.
- **API and browser access:**
  - `openapi.json` has `info.license` (AGPL-3.0-only) and `info.x-source`;
  - Keyway's own pages on the API listener (SSO callback, `/b/` sign-in and error pages) have a footer link.
- **Devices:** `keyway status` prints `server source (AGPL-3.0): ...`. That line shows a URL only when `sourceUrl` is set. Otherwise it says where the source is served and that the address may not be reachable from the device, or, when the build has no archive, why there is none. Pages and console links never point at a missing archive: they show the reason instead.

How the archive is made:
- `tools/package.sh` builds `keyway-VERSION-source.tar.gz` from exactly the files git tracks, as they are on disk (the same tree it compiles). The build is reproducible: sorted, fixed times and owners, `gzip -n`.
- Each package gets the archive in `source/`, with a manifest of the commit. The archive is also in `dist/` and listed in `SHA256SUMS`.
- `package.sh` refuses to run without a git checkout, with untracked files, or when a tracked file looks like a key, a token or local data.
- The server offers only an archive whose version matches its own. A unit test keeps the client and server version constants equal, since `package.sh` names the archive from one and the server looks for the other. A development build (`bin/`) has none and says so at `/source`.
