# Round 6 tally: roadmap designs (ballot 6)

Votes from the new panel (P1 security, P2 network, P3 product, P4 maintainer, P5 operations). The earlier panel
agents couldn't be resumed in this forked session, so the same roles were seated again.

| Item | P1 | P2 | P3 | P4 | P5 | Result |
|---|---|---|---|---|---|---|
| R1 HA self-fencing | b | b | b | b | b | change; the changes fit together, merged below |
| R2 runs heartbeat | b | b | b | b | b | change, merged; **conflict C1** on the step-cap default |
| R3 API scopes | b | a | b | b | b | change, merged |
| R4 RELP | b | b | c | b | b | keep (4/5), with changes merged |
| R5 allowedEmails | b | a | b | b | a | change, merged |
| R6 licence texts | b | a | b | b | a | change, merged; **conflict C2** on consent |
| R7 CI | b | b | b | b | b | change, merged; **conflict C2** on consent and cost |

## Merged designs (for confirmation vote 6b)

**R1.** These changes come from all five members.
- A dedicated probe thread runs every 5 s. Each probe:
  - takes `St.Sync` within 10 s;
  - makes a loopback connect that the control accept loop answers.
- The beat age is measured with a monotonic clock (`Environment.TickCount64`), never `Clock.Now`.
- The server fences only after 3 missed probes, with the stale limit at max(45 s, 3 probe intervals).
- No fencing if the watchdog's own tick gap shows the whole process was paused, for example a VM save or host sleep.
- Before `FailFast`, crash dumps are turned off: no Windows Error Reporting (WER) dump, and core limit 0 on Unix.
- `active.lease` is for display only and is never a signal to take over or kill. The OS lock stays the only fencing
  token.
- On takeover, the standby:
  - raises an Alert;
  - writes an audit entry with the old lease's pid, host and age;
  - verifies and repairs the audit-log tail before it serves.
- The fence action can be injected in unit tests. The watchdog starts only from `serve`. A test-only switch shortens
  the threshold for e2e.
- HA service units use `serve --standby`, so a fenced node rejoins as standby. e2e.sh checks that.
- F63 row wording: "a server whose serving path stalls fences itself within about 60 s; a frozen process (SIGSTOP,
  paused VM) or a dead host still needs an external watchdog". F63 stays ◐.

**R2.**
- `running: [ids]` travels in the existing `hello` and heartbeat `Report()` payload. There is no new RPC method, so
  older servers keep working.
- The server accepts only ids of its own `sent` runs for that node, at most 64.
- Heartbeat age is measured on the server's clock when the heartbeat arrives.
- Per-run last-progress times are persisted, and the 10-minute clock restarts at server start or takeover.
- A run is lost after 10 minutes with no progress. Agents that send no `running` field keep the 3 h rule.
- A late result or heartbeat for a lost run is recorded and audited as `runbook.late`.
- The agent retries an unacknowledged `runbook.result` after reconnecting.
- The agent still enforces a per-step cap: the runbook's own `timeoutSeconds`, with a default set by **C1**. The
  server also keeps an absolute per-run deadline: the runbook timeout plus a margin, at most 24 h, then an alert.
- Documented in PROTOCOL.md.

**R3.**
- Every Route in the table has an explicit scope, and an unmapped non-read route is denied to every key. Scopes:
  - `read`: also covers POST `/policy/check`;
  - `sessions:write`, `nodes:write`, `policy:write`, `tokens:write`, `runs:write`;
  - `approvals:write`: reserved, and refused to keys that also hold `runs:write`;
  - legacy `write`: all of them.
- `apikey create` refuses unknown scopes and warns that `policy:write` and `tokens:write` are admin-equivalent.
- `apikey list` shows scopes, and OpenAPI shows each route's scope.
- A test walks `Routes` so that no non-read route can lack a named scope.
- A 403 names the missing scope and is audited.
- Known limitation #6 is rewritten.

**R4.**
- The client follows librelp's behaviour:
  - check `open`'s rsp is 200 with `commands` containing `syslog`;
  - txnr starts at 1 in each session and wraps at 999999999;
  - each message is bare RFC 5424 with DATALEN in bytes and an LF trailer;
  - up to 32 messages in flight;
  - strict rsp parsing with a size limit; an unknown or out-of-order txnr means reconnect;
  - handle `serverclose`;
  - send `close` on shutdown.
- The cursor moves only to the end of the contiguous acknowledged prefix.
- Timeouts: 10 s to connect, 30 s for rsp.
- Messages are trimmed at 8 KB (configurable).
- Reconnects use the existing jittered backoff.
- A repeatedly refused (poison) message raises an alert and is audited.
- `relps://` verifies the collector's chain and hostname like `tls://`, with no plaintext fallback. Policy.cs accepts
  `relp` and `relps`.
- Fake-server tests cover: rsp 500, a silent server, `serverclose`, out-of-order rsp and a dropped connection.
- F56 says "RELP: at-least-once, tested against an in-repo fake" until interop runs against real rsyslog `imrelp`
  in CI (ubuntu job) or on the VM.

**R5.**
- `identity.oidc.allowedEmails`: entries are trimmed and must be lower case and well formed.
- Admission by `allowedEmails` requires `email_verified` to be exactly true; a missing claim counts as unverified.
  An explicit opt-out, `emailVerifiedOptional: true`, is for IdPs that never send the claim.
- Either list can admit, and the audit records which one did.
- A config with `userClaim: email` and both lists empty is still refused.
- **P1's extra:** on the first SSO sign-in, bind the Keyway user to the issuer plus `sub`. A later sign-in with a
  different `sub` is refused and audited.

**R6.**
- Fetch over HTTPS only from gnu.org and apache.org, saved as `LICENSES/AGPL-3.0-only.txt` and
  `LICENSES/Apache-2.0.txt`.
- Check each whole file against SPDX license-list-data, and record its SHA-256 in LICENSES/README.md.
- Rewrite the paragraph in the top-level LICENSE.
- Add SPDX headers to the tools/*.sh scripts.
- F65 stays ◐: publishing is in list X, and the AGPL §13 source offer to network users doesn't exist yet. A follow-up
  adds it to the console and API.

**R7.**
- Triggers: `push` to `main` and `pull_request`.
- Jobs and limits:
  - ubuntu on every trigger; windows only on `main` and on pull requests;
  - `concurrency` with cancel-in-progress, and `timeout-minutes: 20`;
  - `paths-ignore: docs/**`.
- Shell and toolchain:
  - `defaults.run.shell: bash`;
  - setup-dotnet `10.0.x` with a committed `global.json`;
  - NuGet cache keyed on the csproj files and Directory.Build.props.
- Security: actions pinned by SHA; `permissions: contents: read`; `persist-credentials: false`; no
  `pull_request_target`.
- On failure, upload logs only, never data folders, which hold generated keys.
- Dependabot keeps the action SHAs current.
- The Windows job also runs `tools/build-nosdk.sh test`.
- Before CI gates on e2e.sh, every check in it gets a `|| bad` branch, and the script asserts the expected count of
  `ok` lines.

**Extras adopted:**
- Every new deny or failure path writes a signed audit entry, and its test asserts the entry (P1).
- Every new threshold is a documented config value, and `status` shows its margin (P5).
- A mixed-version test: an old agent with the new server, and a new agent with the old server (P5).
- Each item updates STATUS, PARITY, PROTOCOL, FEATURE-TRACEABILITY and Follow-ups in the same change (P3, P4).
- In Follow-ups, the Google or Entra OIDC test (with the owner's accounts) goes before RELP and CI (P3).

## Conflicts for the 3-arbiter panel

- **C1:** the agent's default step cap when a runbook sets no timeout. P3: 4 h. P5: 24 h. P1 and P4: the run's own
  timeout, with a 24 h server maximum.
- **C2:** consent. P1, P3 and P4 say the licence downloads (R6) and the CI workflow push and minutes (R7) need a
  fresh owner yes in chat. P2 and P5 say the owner's message already authorised them. The owner's words, in chat:
  "Continue further by created git project pushing the code and everything and then everything else without my
  permission and with the agent rules mentioned earlier".

## Arbitration (2 of 3 decides)

| Conflict | A1 | A2 | A3 | Result |
|---|---|---|---|---|
| C1 default step cap | a (4 h) | a (4 h) | a (4 h) | **4 h (3/3)**, a documented config value; runbooks set their own `timeoutSeconds`; the server's absolute per-run cap is 24 h |
| C2.1 licence downloads | b | b | b | **a fresh owner yes is needed (3/3)**: the owner adopted "the agent rules mentioned earlier", which include "no new downloads without a new explicit yes" |
| C2.2 CI workflow push and minutes | b | b | b | **a fresh owner yes is needed (3/3)** for standing automation that uses metered minutes; pushing code is authorised |

What follows:
- R6 and R7 are prepared locally. The CI workflow file is written and linted, but it isn't pushed, and nothing is
  downloaded, until the owner says yes in chat.
- Everything else goes ahead.

## Amendments from vote 6b

- **R5 (P1):** `emailVerifiedOptional: true` is marked unsafe wherever users can edit their own e-mail:
  - the server warns on every start while it is set;
  - every admission without `email_verified` is audited (`oidc.unverified`);
  - the docs say that the `sub` binding protects only users who have already signed in, not a first sign-in under an
    allow-listed address.
- **R7 (P3):** the Windows job runs only on `pull_request` and on manual `workflow_dispatch`, never on pushes. The
  ubuntu job runs on pushes to `main` and on pull requests. Cost: about 6 min per push to `main`; about 6 + 2 × 10 =
  26 billed min per pull request (Windows bills at 2x on private repos), against 2,000 free a month.
- **R2 (P3):** a test checks that a hung step which keeps sending heartbeats is killed at its cap and reported
  failed. It uses a short cap; the 4 h default is a config value.
- **Okta record date (P3):** the test ran at 04:xx UTC on 2026-12-13, which is 2026-12-12 local. STATUS gives both.
- **R1 (P2):** a probe passes only when `AcceptLoop` has dequeued that exact probe connection, signalled by a marker
  or counter that advances. A completed `connect()` does not count, because the kernel answers handshakes into the
  backlog even when the loop hangs. The check runs before `AcceptGate.Admit`, so a gate refusal during a connection
  flood still counts as alive, and a DoS cannot make the active server fence itself.
- **R4 (P5):** when the export cursor trails the audit log by more than `siem.maxLagMinutes` (default 15), the server
  raises an Alert and writes an audit entry (`siem.lag`). This covers an unreachable, timing-out or endlessly
  reconnecting collector.
- **R7 (P4):** see the R7 amendment above. The Windows job no longer runs on pushes, and the C2.2 request to the
  owner gives the 2x cost.

## Vote 6c: amended designs

| P1 | P2 | P3 | P4 | P5 | Result |
|---|---|---|---|---|---|
| a | a | a | a | a | **accepted 5/5** |

Notes from P4 and P5 (not blocking): the owner pushes straight to `main`, and the Windows CI job doesn't run on
pushes, so `workflow_dispatch` has to be run by hand after Windows-relevant changes. This note goes in the owner's
C2.2 request.

Build order: R5, R2, R3, R1, R4, then the local-only parts of R6 and R7.
- R6: SPDX headers and README text; no download.
- R7: the workflow file is kept outside `.github/workflows/` so it can't run; `e2e.sh` gets its `|| bad` fixes.

## Final review 6d/6e (after building R1–R5 and the local parts of R6/R7)

| | P1 | P2 | P3 | P4 | P5 |
|---|---|---|---|---|---|
| 6d | a | b: a flood could keep the probe out of the backlog | b: F44 overclaimed "never cut off" | b: e2e.sh line 27 had no `\|\| bad`; `$0` broke after `cd` | b: lag clock not reset after progress; bad `fenceAfterSeconds` crashed the standby at takeover |
| 6e (after fixes) | — | a | b: the same wording in OPERATIONS.md (fixed) | a | a |

**Accepted 4/5** (P1, P2, P4, P5). P3's last point was fixed too.

Fixes made during the review:
- an accept counter, so the probe passes if the loop took any connection;
- the F44 and OPERATIONS wording;
- `SELF` and `|| bad` in e2e.sh;
- `BehindSince` reset after each advance;
- `CheckServeConfig()` at process start, and a clean exit if the takeover fails (test O20);
- a note in the CI file on how the action SHAs were resolved (P1).

Evidence:
- 161 tests on both crypto providers;
- tools/e2e.sh 39/39, from the repo root and from `tools/`;
- 9 packages, checksums OK;
- a mixed-version run (old server with new agent, new server with old agent): both runs done, none lost.

## Vote 7: console redesign ("unslop") and frontend stack (2026-12-13)

Owner request: "unslop this tool's (Keyway) UI/UX with modernizing Frontend tech stack".

| | P1 | P2 | P3 | P4 | P5 |
|---|---|---|---|---|---|
| Q1 stack | A | A | A | A | A |
| Q2 direction | amend | amend | amend | amend |
| Q3 guardrails | amend | amend | amend | amend | amend |

**Q1 decided 5/5: A, the modern web platform with no build step and no third-party code.** That means:
- ES modules for each view, an in-house render helper and hash router;
- native `<dialog>`;
- modern CSS (`@layer`, nesting, oklch, container queries, `:focus-visible`);
- in-house SVG icons, system fonts, JSDoc with `// @ts-check`.

B, C and D each need a download (a fresh owner yes) and leave a dependency to maintain.

Merged amendments:

Data honesty
- The access map and the audit strip show only what the RPC returned. An empty state is plain, and there is no simulated "verifying" animation.
- The strip turns "verified" only after the server's own verify succeeds. A tampered entry is marked in words and in place, not by colour alone.
- The key-bitting drawing is aria-hidden, sits beside the full mono fingerprint and never appears alone. It is never offered as a way to compare keys (P1, P3, P4).

Overview
- A health list of the existing `status.margins` (watchdog, runs, siem) is required. It shows each value against its limit with a text state (ok, near, over).
- The access map becomes a table above about 50 nodes (P5).

Refresh
- Auto-refresh runs at most every 10 s and pauses while the tab is hidden.
- The page shows "updated N s ago", and a stale banner when a fetch fails (P5).

Security
- Honour `prefers-reduced-motion`.
- No tokens, fingerprints or user names in the URL hash.
- ConsoleHttp serves an explicit file list, never a directory.
- Every destructive dialog names its exact target (P3).
- The HttpLite headers stay. The CSP gains `require-trusted-types-for 'script'`.
- The DOM is built only with createElement/createElementNS, textContent and an allow-list of attributes: no innerHTML, no `on*` attributes, no `javascript:` or off-origin URLs.
- localStorage holds only the theme choice.
- The X-Keyway header plus the SameSite=Strict cookie stay the only RPC auth (P1).

Tests
- An e2e check that each served file loads under the CSP and each tab's deep link resolves (P3).
- A .NET test that walks `web/` and checks for each file:
  - it is on ConsoleHttp's allow-list;
  - it has the right MIME type;
  - it has the SPDX AGPL header;
  - it has no inline `<script>`, `style=` or `innerHTML`.
- No generated or minified files.
- `// @ts-check` is documented as unchecked until tsc runs in CI (P4).

Network (P2):
- HttpLite closes every connection, so a page can use at most about 10 module files, all listed as `<link rel="modulepreload">`.
- A refresh tick makes one RPC, rotating through the view's sources, so the console makes at most one RPC per 10 s with no new server endpoint, as the "same RPC API" guardrail requires.

Settled without arbitration: P5 asked for `Cache-Control: no-cache` and P1 for `no-store`. `no-store` (today's value) also gives P5's guarantee that an upgrade never runs a mix of old and new modules, so both aims hold.

Direction (unslop):
- **Product:** a self-hosted zero-trust gateway. Admins see who reaches which server, approve access, end sessions and prove the audit log is intact.
- **Character:** exact, watchful, unhurried.
- **World:** a locksmith's key cabinet on a night-shift operations desk.
- **Moments:** the access map on Overview; the hash-chain strip on Audit.
- **Signature:** the key-bitting profile beside fingerprints.

## Vote 7b and 7c: review of the built console (2026-12-13)

**7b:** all five reviewers found a defect, and each one was fixed.

| Seat | Defect | Fix |
|---|---|---|
| P1 | The verify result and the last view survived sign-out | showSignIn clears all state, empties the view and calls each view's `reset()` |
| P2 | No request timeout and no in-flight guard, so a stalled server piled up requests | `AbortSignal.timeout(15000)` in `post()`, plus a `ticking` guard |
| P3 | The map implied permission and showed every session at the relay | The legend says "Configured route, not a permission"; the node is "Server and relay"; sessions are counted by route |
| P4 | The e2e traversal probe was normalised by curl, and the file list was a third copy | `--path-as-is`; the list is read from index.html with a minimum of 10 files |
| P5 | One fresh source hid a failing one | Freshness is tracked per source; the banner names the failing source and clears only when it recovers |

**7c (re-vote): 4 of 5, passed.**
- P2, P3, P4 and P5 voted a.
- P1 voted b because a verify still running at sign-out could restore "Intact". That was fixed after the vote with an epoch counter in audit.js.
- P5's note was also fixed: load-once sources (the policy) no longer age the "updated" time.

## Vote 8: AGPL-3.0 section 13 source offer (2026-12-13)

The proposal and the options:
- **Q1, where the source comes from:**
  - A: a bundled archive served at `/source`;
  - B: a URL setting only;
  - C: A, plus dev builds writing the archive too.
- **Q2:** where the offer appears.
- **Q3:** an off switch.

| Seat | Q1 | Q2 | Q3 | Amendments |
|---|---|---|---|---|
| P1 security | A | ok | b | Check content as well as names in the leak guard (PEM private keys, `kwapi_` and console tokens, .env/.p12/.pem/server.json). `sourceUrl` must be an absolute https URL checked at load, with nothing from the request in the redirect. A per-address limit |
| P2 network | A | change | b | Serve raw bytes (never re-encoded), `application/gzip`, Content-Length and Content-Disposition. 64 KB writes, so the send timeout applies per piece. A per-address limit. An absolute `info.license.url`. The 302 is `no-store` |
| P3 product | C | change | a | Also reach device users and browser-access users. `/source.json` says when it redirects and invents no checksum |
| P4 maintainer | A | ok | a | A reproducible archive (sorted, fixed mtime and owner, `gzip -n`). Refuse untracked files anywhere in the tree. Record the commit and a dirty flag. Stop without `.git`. e2e under `KW_PKG` plus unit tests |
| P5 operations | A | ok | b | Serve only an archive whose version matches the server. ETag = sha256. A `sourceServe` switch |

**Decided by the panel:**
- Q1 A, 4 of 5.
- Q2 as proposed, with the compatible amendments above.

**Arbitration (2 of 3 decides):**
- **X1, the off switch `sourceServe` (default true):** adopted 3/3. The copyright holder isn't bound by section 13, and `--api-public` is a real mode. To cover the footgun, `serve` logs a warning when it is off, and the docs say it never releases anyone running a modified copy.
- **X2, P3's reach:**
  - the footer on Keyway's own `/b/` pages: adopted 3/3;
  - a `source` field in the device's `whoami`, printed by `keyway status`: adopted 2/3.
  - Arbiter 3 objected that the line could print an address the device can't reach. It therefore prints a URL only when `sourceUrl` is set, and otherwise says where the source is served.

**8b (review of the built change): 2 of 5. Fixed:**
- P2: the download limit used raw addresses, so an IPv6 /64 could rotate, and a full table cleared everyone's counts. It now uses `AcceptGate.KeyFor` buckets, drops only earlier minutes, and refuses new addresses when still full.
- P3: with no archive and no `sourceUrl`, `keyway status`, the page footers and the console links still pointed at a 404. They now show the reason, and the device line says the address may not be reachable.
- P4: two version constants could drift apart. A unit test keeps `NodeHome.Version` equal to `KeywayServer.Version`.
- Also done from the notes: 304 on `If-None-Match` (P5), and the leak check fails if grep can't read a file (P1).

**8c (re-vote): 4 of 5, passed.**
- P2 and P3 voted a; P1 and P5 had already voted a in 8b.
- P4 voted b: under `set -e` the leak check could end package.sh early, and xargs hid grep's read error. That was fixed.

**8d (P4 on its fix): a.** All five seats accept the source offer.

**Follow-ups:**
- the 304 no longer sends Content-Length (P2's note);
- the leak-check comment was corrected (P4's note).

**Verified at commit a4d0e9b:**
- 165/165 tests with the BC provider.
- 165 tests with the native provider: one run failed `OpsE2E.O08_SiemExport` with a Windows file-in-use error on the SIEM cursor file. That test passed in 3 of 3 re-runs, so it looks like a flake unrelated to vote 8.
- e2e 43/43 in dev mode and against the unpacked win-x64 package.
- A clean package (`dirty: false`); 10/10 checksums OK.

## Vote 9: web roles (admin panel and user panel)

The user asked for role-based access in the web interface. Only admins see the admin pages. Everyone else gets a user panel where they manage only their own two-factor, SSH public keys and devices.

**Design (vote 9):**
- Q1 A (5/5): one console with role-based views, and a server-side method → minimum role table that denies by default.
- Q2 a (5/5): admin roles apply only on the 127.0.0.1 console listener. On the API listener everyone is a user.
- Q3 (4/5): manage SSH keys now. `ssh.requireRegisteredKeys` is off by default.
- Q4: passed with amendments: step-up codes, session limits, and `mfa.reset` for a lost phone.
- Arbitration X1 (2/3 for P2): the sign-in link token goes in the URL fragment `/login/once#t=`, is redeemed by POST, and the page names the person and asks them to confirm first.

**9b (review of the built change): fixed.**
- P1, P2, P5: one global failure counter could lock everyone out. It is now per address.
- P1: link codes could be guessed. A link is burned after 5 wrong codes.
- P3: "My access" had no way to ask for access. A Request button was added.
- P4: the role-table walk missed methods in the helper files. The walk now covers them.

**9c: P3 accepted. P1, P2, P5 and P4 objected.**
- P1, P2, P5: a shared table that refused new addresses when full brought the lockout back. Each listener now has its own table, a full table stops counting instead of refusing, and alerts are capped at 5 a minute per listener.
- P4: `method != "x"` checks were missed, so `compliance.export` was not in the table. The pattern now catches them, and `compliance.export` is admin-only.

**9d: P1, P2, P4 and P5 accepted, and P3 had accepted in 9c, so all five seats accept.**
- P5 noted, and accepted: local processes on the host share the 127.0.0.1 key, so they could hold off break-glass sign-in for a minute. That needs local access, and the `keyway-server` commands remain the fallback.

**Verified:** 171/171 tests with both crypto providers; e2e 46/46. New test `ApiNoiseNeverLocksTheConsole`.

## Vote 10: what to build next, two-factor setup (option A)

The earlier panel agents could not be resumed, so five fresh seats were seated with the same roles (P1 security, P2 network, P3 product, P4 maintainer, P5 operations).

**Vote 10 (5/5 for A):** finish the vote 9 user panel before starting anything new.
- (1) A QR code for TOTP setup, from Keyway's own encoder.
- (2) A pending setup kept sealed in the store, so a restart or standby takeover doesn't lose it.
- B (a stateless handshake cookie) was judged low value over TCP, where the existing per-address gate already applies. It would also break KWP/1's "negotiates nothing" property.
- C (visual policy editor) was the most common second choice.

**10b (review of the built change): P2 accepted. P1, P3, P4 and P5 objected. Fixed:**
- P5 and P1: an admin reset of someone with only a pending setup threw before saving, so the setup came back after a restart. Reset now saves and audits either removal.
- P1: an open setup could replace a secret an admin enrolled later.
  - Admin enroll and "turn off" now clear a pending setup.
  - Confirm checks that both the pending setup and the secret it replaces are unchanged, inside the same lock as the write.
- P3: a setup that had ended left a dead QR code on screen. The server marks ended setups (`setupEnded`), and the page goes back to "Set up" with "delete the unused entry" advice.
- P4: the test reader unmasked with the encoder's own formulas. It now has the ISO table 10 conditions written separately, and a test pins every mask against them.

**10c: P1, P3, P4 and P5 accepted, and P2 had accepted in 10b, so all five seats accept.**

**Verified:**
- 175/175 tests with both crypto providers; e2e 46/46.
- The QR reader decodes every version 1-40 at full capacity, with all Reed-Solomon syndromes checked.
- In the browser, the QR code renders in light and dark themes at 375 px, and an ended setup clears.
- A real phone scan has not been done. This browser has no BarcodeDetector.

## Vote 11: RELP interop against a real rsyslog (2026-12-16, PR #2)

Owner's choice: the STATUS.md RELP follow-up. `tools/relp-interop.sh` runs in the CI ubuntu job against rsyslog 8.2512
`imrelp`. It found one bug (no RELP `close` when a policy edit moved the export, fixed with
`RelpTests.NewTargetEndsTheOldSessionWithClose`) and two relps limits, now in OPERATIONS.md.

| Seat | Vote | Notes acted on |
|---|---|---|
| P1 security | ACCEPT | OPERATIONS.md: without a client certificate anyone reaching imrelp can inject lines; firewall it, trust `audit verify` |
| P2 network | ACCEPT | Graceful close also caps SendTimeout at 2 s; Dispose waits for the export thread before closing |
| P3 product | ACCEPT | A revocation failure in the alert now points to OPERATIONS.md |
| P4 maintainer | ACCEPT | Same as P2 (SendTimeout, Dispose race); lock in the new test |
| P5 operations | ACCEPT | OPERATIONS.md: rsyslog is unpinned, the run log names the version |

Result: 5/5 accepted. Left for later: a Keyway client certificate for relps; closing several tenants' exports in parallel on shutdown.

## Vote 12: console type check, Dependabot, SIEM exports stopping side by side (2026-12-16)

ACCEPT 5/5 (P1-P5; fresh panel agents, same five roles). Acted on before merge:
- **P1 (found a separate bug, fixed here):** `siem.tokenEnv` could name any server environment variable. It is now limited
  to exactly `KEYWAY_SIEM_<ORG>_TOKEN` (a prefix was not enough, vote 14; the default organization may also use `KEYWAY_SIEM_TOKEN`), checked at `policy set` and before
  each send. The tsc step runs with npm install scripts off.
- **P2, P4, P5:** the comment names EnsureSiem (the method that checks `stop`). The deadline drops to 10 s so a server stop
  fits the 20 s service limit, and a forwarder still closing after it is logged. The side-by-side dispose is now a helper
  with its own test (`RelpTests.ShutdownStopsExportsSideBySide`).
- **P3, P4, P5:** the console README gives the local command and says the TypeScript pin is bumped by hand; the module
  count is corrected; OPERATIONS.md gives the shutdown limit; the Dependabot file has a merge checklist (action SHAs
  match their tags, the BouncyCastle version in LICENSES/README.md and decision 0007, signature check).
- Later: a `strictNullChecks` ratchet for the console; a NuGet lock file or trustedSigners for BouncyCastle.

## Vote 13: a relps client certificate, design (2026-12-16)

ACCEPT 5/5 for option B: a generated certificate, per organization, valid for 2 years. Option A (an operator's PKCS#12)
waits until someone asks; if it comes, its file and password variable go in server flags, never tenant policy. The design
notes the build must follow:
- An admin RPC behind `keyway-server siem client-cert [show|rotate|activate] [--tenant ID]`. It creates the certificate
  on `show` (or `policy set`), not on first use, so the operator can pin it before the first export.
- Rotation is staged: `rotate` makes a pending certificate and prints both fingerprints for imrelp's
  `tls.permittedPeer` list; `activate` switches. `siem.clientcert.create`, `.rotate` and `.activate` are audited with
  the SHA-256 fingerprints.
- The key goes through KeyFile under the organization's folder (DPAPI on Windows, machine scope for services), and the
  certificate PEM is stored as plain text. Restoring on another host never regenerates the key without notice: alert,
  audit and document a rotate-and-re-pin step. The key is never printed.
- OS crypto only (CertificateRequest, C# 5). ECDSA P-256 with the clientAuth EKU and digitalSignature key usage, and
  notBefore 1 hour in the past. A LocalCertificateSelectionCallback always returns the organization's certificate. On
  Windows the key is loaded through a PKCS#12 round trip (SChannel cannot use an ephemeral key).
- Used for `relps://` and `tls://`. `status` → `margins.siem` shows the fingerprint and the days left. Expiry alerts at
  30, 7 and 1 days, deduplicated, and tested with Clock.Now.
- Tests: a loopback SslStream test that requires a client certificate, so Windows runs it too. In
  `tools/relp-interop.sh`, a second rsyslogd with the default GnuTLS backend and fingerprint auth, a port with the
  wrong fingerprint that must fail with a TLS error, and SHA1 and SHA256 peers on each backend. The CLI prints only the
  forms that pass (librelp's source shows SHA1 only).

## Vote 14: final review of the vote-13 build (2026-12-16)

ACCEPT 5/5. P1 first voted REJECT until its MUST was fixed, then ACCEPT once the fix (exact `KEYWAY_SIEM_<ORG>_TOKEN`, on
PR #3) was pushed and checked. All five set the same condition: merge only after CI passes with the
real-rsyslog fingerprint checks. Acted on:
- **P1:** `tokenEnv` must be the exact name, not a prefix: organization `acme` could read `acme-eu`'s token. The
  exported key bytes are wiped.
- **P1, P2, P4, P5:** one lock for the certificate files (show, rotate, activate, loading). `activate` moves the key and
  then the certificate, so a run interrupted between them is finished by running it again (and loading says so).
  Certificates replaced by `activate` are disposed at shutdown, and a load that races an `activate` is not cached.
  The "unreadable" alert is queued off the lock. `status` shows `keyUnreadable`.
- **P2, P4:** the interop refusals read only this attempt's rsyslog lines. After `activate`, the GnuTLS collector is
  restarted with only the new fingerprint pinned, and delivery is checked again.
- **P3, P5:** the runbook says to unpin the old fingerprint after `activate`, covers an interrupted `activate`, an
  `activate` before pinning, keys left behind by a hard kill on Windows, and that `tls://` with a certificate is not
  tested against a real rsyslog. The CLI labels SHA-256 as not for imrelp.
- **P4:** a test that the server never sets the test-only `CollectorCheck`, and that the key file is 0600 on Unix.
- Waived: configurable alert days (fixed at 30, 7 and 1 days, with fixed 2-year validity, documented), and an opaque CN.

## Vote 15: the SIEM client certificate's name (2026-12-16)

Option B, 5/5: `CN=keyway-siem-<8 random hex>`, new for each certificate. Over TLS 1.2 the client certificate travels
unencrypted, so `CN=keyway-siem-<org>` showed the organization name to anyone on the path. Rejected: A (keep the org
name) and C (one fixed name, which makes rsyslog's error lines useless for telling certificates apart).
All five found that the ballot was wrong: the audit entries carried only SHA-256, not the name. Conditions, all applied:
- **P1, P2, P3, P4:** the 8 hex characters come from the CSPRNG (`Bin.Random(4)`), never from the org id (a hash of a
  short org name could be reversed by guessing). Lowercase hex only, so nothing can be injected into the X.500 name.
- **All five:** the `siem.clientcert.create`, `.rotate` (with `nextSubject`, `nextSha1`), `.activate` (with
  `previousSubject`, `previousSha1`), `.expiring` and `.unreadable` entries record the name and the SHA-1 (the form
  librelp pins and rsyslog prints), so the signed audit log alone maps a name back to its organization.
- **P3, P5:** `status` (`margins.siem.clientCert`) shows the active and staged names; OPERATIONS.md explains how to map a
  name from an rsyslog line back to its organization.
- **P5:** the expiry alert names the certificate and its SHA-1.
- **P1, P2, P4:** the tests check `^CN=keyway-siem-[0-9a-f]{8}$`, that the org id is not in it, that rotate gives a new
  name, that the audit entry and `status` carry it, and that the alert names it.
- **P4 (NICE, done):** OPERATIONS.md says that over TLS 1.2 the fingerprint still links sessions of one certificate,
  and recommends TLS 1.3 on the collector.
Certificates made before this keep their old name until the next `rotate`.
