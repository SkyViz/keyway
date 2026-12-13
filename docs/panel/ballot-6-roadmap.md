# Ballot 6: the roadmap after the final review. Pass = 4 of 5 per item.

Context:
- The code is now in the private repo SkyViz/keyway (`main`).
- Since round 5b, two real-system tests ran: the Ubuntu VM and Okta SSO. Their results and fixes are in
  [STATUS.md](../STATUS.md) under "Real-system test".
- The owner asked to continue "everything else" without asking. Every item below is something buildable on this
  machine. Each one lands with tests, and the labels change only when the tests pass.

Vote on each item:
- **a:** accept the design as written.
- **b:** change it. Say exactly what.
- **c:** drop it. Say why.

## R1. HA: self-fencing watchdog plus a visible lease (P2)

**Problem:** a server that hangs but keeps running holds the exclusive lock forever, so the standby never takes over.

**Design:**
1. The active server writes `data/active.lease` every 5 s, containing pid, host, start time and last beat. The
   monitor loop updates the beat.
2. A separate watchdog thread checks the beat. If the beat is more than 45 s old, the watchdog logs "self-fencing",
   writes the reason to stderr, and ends the process with `Environment.FailFast`. That releases the OS lock, and
   the standby takes over.
3. The standby shows the lease age in its logs and in `serve --standby` status.
4. **No cross-process killing:** fencing is always by the active process itself.

**Test:** stall the monitor loop with a test hook. The process exits within 60 s, and in e2e.sh the standby takes over.

**Label after:** F63 stays ◐, because a single host and machine loss are still not covered. The row will say "a hung
server fences itself within 60 s".

## R2. Runs: running-ids in `hello` and a heartbeat (P5)

**Design:**
1. The agent sends `running: [run ids]` in `hello`, and in a `runbook.progress` heartbeat every 60 s while a run is
   running.
2. On `hello`, the server marks lost only the `sent` runs that are not in that list.
3. A run is lost when no heartbeat has arrived for 10 minutes. This replaces the fixed 3 h, and the 2.5 h step cap
   goes.
4. Old agents that send no list keep today's behaviour.

**Tests:**
- A reconnect mid-run keeps the run.
- A silent agent's run is lost after 10 minutes (simulated clock).
- A 4-hour run with heartbeats is not lost.

## R3. Per-route scopes for API keys (P1)

**Design:** scopes are a list:
- `read` covers all GETs.
- Write routes each need their own scope: `sessions:write` (DELETE sessions), `nodes:write` (revoke),
  `policy:write`, `tokens:write`, `runs:write` (POST runs, approvals).
- The legacy scope `write` keeps meaning all of them.

`apikey create --scope read,sessions:write`. A 403 names the missing scope. MCP `--allow-writes` needs only
`sessions:write`.

**Tests:** route by route, a key without the scope gets 403, and with the scope gets 200.

## R4. RELP for TCP syslog (P2)

**Design:**
1. Add `siem.syslog: relp://HOST:PORT` and `relps://` (TLS).
2. The client does `open` with `relp_version=0` and `commands=syslog`, then sends each message as `syslog` with
   `txnr`. It waits for `rsp 200` per message, keeping up to 32 in flight.
3. The cursor advances only past acknowledged messages. On any `rsp` other than 200, or on a timeout, it reconnects
   and resends from the cursor.
4. The F56 row will say RELP is at-least-once.

**Test:** a fake RELP server that drops the connection after N messages. No message is lost, and duplicates are
allowed.

## R5. OIDC: exact e-mail allow-list (Okta test)

**Design:**
1. Add `identity.oidc.allowedEmails`, a list of lower-case addresses.
2. If it is set, the e-mail must match exactly, and `allowedDomains` becomes optional.
3. If both are set, either can admit.

**Tests:** unit and IdentityE2E.

## R6. Licence texts (P4)

**Design:**
1. Fetch the verbatim AGPL-3.0 text from https://www.gnu.org/licenses/agpl-3.0.txt and the Apache-2.0 text from
   https://www.apache.org/licenses/LICENSE-2.0.txt into `LICENSES/`.
2. Check each against its well-known first and last lines.
3. Update LICENSES/README.md, and change F65 to ✅ if nothing else is missing.

The owner has authorised continuing without asking.

## R7. CI on GitHub Actions

**Design:**
1. Add `.github/workflows/ci.yml`. It runs on push and pull request, with a matrix of ubuntu-latest and
   windows-latest.
2. It uses `actions/setup-dotnet` for .NET 10, then runs `tools/build.sh test`, then `tools/e2e.sh`.
3. Use no secrets, set permissions to `contents: read`, and pin actions by full commit SHA.
4. The repo is private, so this uses the owner's free Actions minutes, about 10 minutes per push.

## Order

R6 and R5 come first because they are small. Then R2, R3, R1 and R4, then R7. Code changes stay C# 5.

Reply ONLY with one line per item: `R1: a|b|c - one sentence` (R1 to R7), plus at most 2 extra requirements in
total.
