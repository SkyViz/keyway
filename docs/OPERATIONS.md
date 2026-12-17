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
| `siem.https` | policy | | An `https://` URL that takes POSTed JSON arrays (plain `http://` only to localhost) |
| `siem.clientCert` | policy | | `"generated"`: show the organization's own client certificate on `tls://` and `relps://` (vote 13) |
| `siem.tokenEnv` | policy | | NAME of the server environment variable that holds the HTTPS bearer token. It must be exactly `KEYWAY_SIEM_<ORG>_TOKEN` (the organization id upper-cased, `-` as `_`, e.g. `KEYWAY_SIEM_ACME_EU_TOKEN`; the default organization may also use `KEYWAY_SIEM_TOKEN`), so one organization cannot send another one's secret, or any other server variable, to its collector (vote 12) |

- RELP runs one session with up to 32 messages in flight. The cursor moves only past messages the collector
  acknowledged with 200. A refusal, a timeout (connect 10 s, answer 30 s), `serverclose` or an answer out of order
  ends the session. The export then resends from the first unacknowledged entry after a jittered backoff.
- One entry that the collector refuses 3 times in a row is alerted and audited (`siem.poison`). Later entries wait
  behind it, and none is skipped.
- `relps://` verifies the collector like `tls://` (system trust store and host name), with no plaintext fallback.
  Keyway also checks that the collector's certificate is not revoked, and refuses it when it cannot find out
  (`RevocationStatusUnknown`). A certificate from a private CA therefore needs a CRL distribution point (or OCSP) that
  the server can reach. This applies to `tls://` too.
- **Client certificate (vote 13).** With `"clientCert": "generated"` (tls:// or relps:// only), the organization shows
  its own certificate: ECDSA P-256, `CN=keyway-siem-<8 random hex>` (a new name for each certificate, vote 15), valid 2 years, made at `policy set` or by
  `keyway-server siem client-cert [--tenant ID]`, which prints the line to pin. Its key is in the organization's folder
  (`siem-client.key`: DPAPI on Windows, 0600 elsewhere) and is never printed. On rsyslog, use imrelp's default
  GnuTLS backend:
  ```
  module(load="imrelp")
  input(type="imrelp" port="2514" tls="on" tls.cacert="/etc/rsyslog.d/ca.pem" tls.mycert="/etc/rsyslog.d/collector.pem"
        tls.myprivkey="/etc/rsyslog.d/collector.key" tls.authmode="fingerprint"
        tls.permittedPeer=["SHA1:..."])   # the line `siem client-cert` prints
  ```
  With the OpenSSL backend (`tls.tlslib="openssl"`), librelp also checks the certificate chain in fingerprint mode and
  refuses a self-signed client ("err 18: self-signed certificate"): append `keyway-server siem client-cert --pem` (only
  the PEM; after `rotate` it prints both) to the `tls.cacert` file as well. Both setups are tested in CI.
  librelp compares SHA-1 fingerprints only, so that is the form to pin (the CLI shows SHA-256 too). The collector then
  refuses any other sender, so you no longer depend on the firewall alone; `audit verify` (F55) stays the record of truth.
- **Which organization is `keyway-siem-1a2b3c4d`?** The name says nothing about the organization, because TLS 1.2 sends
  the client certificate unencrypted. To map a name (or the SHA-1 in an rsyslog error line) back: `siem client-cert
  --tenant ID` or `status` (`margins.siem.clientCert.subject`) for the current certificates, or search the signed audit
  log, whose `siem.clientcert.create`, `.rotate`, `.activate`, `.expiring` and `.unreadable` entries record each
  certificate's name and SHA-1. Over TLS 1.2 an observer can still link the sessions that use the same certificate,
  by its fingerprint: the name is hidden, the link is not. Prefer TLS 1.3 on the collector where it is available. A
  certificate made before vote 15 keeps its `keyway-siem-ORG` name until the next `rotate` and `activate`.
- **Rotation is staged.** `siem client-cert rotate` makes a second certificate and prints both fingerprints; put both in
  `tls.permittedPeer` and reload rsyslog, then `siem client-cert activate`. The export closes its session and reconnects
  with the new one, with no gap. Then remove the old fingerprint from `tls.permittedPeer` and reload rsyslog again, so the
  old certificate (and the old key in older backups) is no longer accepted. Each step is audited (`siem.clientcert.create`,
  `.rotate`, `.activate`, with SHA-256). If `activate` was interrupted, the export stops with "does not belong to its
  certificate": run `activate` again. If you activated before pinning, pin the line `siem client-cert` prints now and
  reload; RELP resends what waited, so nothing is lost.
  Alerts and `siem.clientcert.expiring` audit entries come at 30, 7 and 1 days before expiry; there is no automatic
  rotation, because a new fingerprint the collector does not know would stop the export.
- **Restore on another host:** a Windows data folder restored elsewhere cannot unlock the DPAPI-protected key. The export
  stops with an alert and a `siem.clientcert.unreadable` audit entry; Keyway never makes a new key by itself. Run
  `rotate`, pin the new fingerprint, `activate`. On Windows the key is imported into the service account's key store
  only while it is in use and removed at a clean stop. After a hard kill (the HA fence, a stop timeout) a DPAPI-protected
  copy stays there: list such keys with `certutil -key` (machine scope) or `certutil -user -key`, and remove them with `-delkey`.
- `tls://` syslog can show the certificate too. For `tls://`, `siem client-cert` prints the imtcp line instead:
  ```
  input(type="imtcp" port="6514" streamDriver.name="gtls" streamDriver.mode="1" streamDriver.authMode="x509/fingerprint"
        streamDriver.CAFile="/etc/rsyslog.d/ca.pem" streamDriver.CertFile="/etc/rsyslog.d/collector.pem"
        streamDriver.KeyFile="/etc/rsyslog.d/collector.key" permittedPeer=["SHA1:..."])   # the line `siem client-cert` prints
  ```
  Use the GnuTLS driver (`gtls`, as above). **rsyslog's OpenSSL driver for imtcp (`ossl`) checks the certificate
  chain but does not reliably check `permittedPeer`:** in CI (rsyslog 8.2512) it accepted client certificates that were
  not pinned (Keyway's in every run; a test certificate over TLS 1.2 or 1.3 in some runs and not others), and logged
  nothing. With `ossl`, any certificate its CA file trusts may be able to send. `x509/name` with
  `permittedPeer=["keyway-siem-..."]` (the certificate's name) also works on `gtls`. Both are tested in CI, with refusals.
- **What `tcp://` and `tls://` can still lose.** Syslog over TCP has no acknowledgement. Keyway keeps one read open on
  the connection (collectors send nothing), so it sees a collector that refused the client certificate or closed the
  connection before it writes, and the entries wait in the audit log. Under TLS 1.3 a collector refuses the certificate
  only after the handshake, so each new connection waits up to four connect times (0.3 s to 3 s) before the first
  write; that pause is expected, not a stall. A refusal slower than that, or a collector that dies after a write has
  started, can still lose that one batch. When every entry must arrive, use `relps://`. A collector that closes an idle
  connection costs nothing: Keyway reconnects quietly and counts it in `status` (`margins.siem.reconnects`); a count
  that climbs with every batch means the collector drops each connection.
- Without `clientCert`, Keyway sends no client certificate: then use imrelp's OpenSSL backend without `tls.authmode`
  (`module(load="imrelp" tls.tlslib="openssl")`); the default GnuTLS backend with a certificate asks for a client
  certificate and refuses Keyway ("peer did not provide a certificate"). Anything that reaches the port can then add
  lines that look like Keyway's: firewall it to the Keyway server's address.
- When a policy edit moves the export to another collector, or the server stops, Keyway ends the idle session with
  RELP `close` (and a TLS close_notify for `relps://`). At shutdown every organization's export closes at the same
  time, within 10 s in total, so the server stop fits the 20 s service limit; one still closing after that is logged.
- Tested against rsyslog `imrelp` in the CI ubuntu job (`tools/relp-interop.sh`): `relp://` and `relps://`,
  a collector outage and restart with nothing lost, refused certificates (another name, an untrusted CA), and the client
  certificate against fingerprint auth on both backends (refused without it or with another pin; a staged rotation).
  Since vote 16 the same job tests plain syslog against `imudp` and `imtcp`: `udp://` trimming, `tcp://` octet counting
  and a restart, and `tls://` on `gtls` and `ossl` (the collector's name and CA checked; the client certificate with
  `x509/fingerprint` and `x509/name`, refused with no certificate, another pin or another name on `gtls`; a staged
  rotation). CI installs whatever rsyslog Ubuntu ships (8.2512 on 2026-12-17); the run log names the version each time.
- `status` → `margins.siem` shows `behindSeconds`, `sent` and `failures`, and with a client certificate its SHA-1, days left
  and any staged one (`clientCert`).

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

## Web access and roles (vote 9)

The web app has an admin panel and a user panel. The server decides who sees what, and checks every call; the pages only hide
what a role can't use.

| Role | Who | Where it applies | What they see |
|---|---|---|---|
| Admin | `keyway-server admins set NAME,...` or the policy group `admins` | Console listener (127.0.0.1) only | All admin pages, plus My account and My access |
| Site admin | A `policy.roles` entry (F60) | Console listener only | Only the pages for their abilities, rows for their sites, and a "Your role" line. Never the policy editor, tokens or audit verify |
| User | Everyone else, and **everyone on the API listener** | Both listeners | My account (two-factor, SSH keys, devices) and My access (what they can reach and why, requests, live sessions, own activity) |

How people sign in (no passwords are stored):
- **`keyway account`** on an enrolled device prints and opens a one-time link, valid once for 60 seconds. The token is in the
  link's `#` part, so it never reaches a server, proxy or access log. The page names the person and the device and signs in only
  after they confirm (and type a code, if they have two-factor). `--console` makes a link for the server's own console;
  otherwise the link uses `webUrl` from `server.json` (the https address of the API listener).
- **Single sign-on** on the API listener, where the tenant has `identity.oidc`.
- **Break-glass:** the console token still works on the console listener only, for when no admin can sign in with a device.
  Every use raises an alert. Rotate it with `keyway-server console-token`.

Sessions:
- Each listener has its own cookie (`kw_console`, `kw_user` or `__Host-kw_user` on HTTPS), because browsers share cookies
  between ports.
- Sessions are stored as hashes in the shared store, so a standby takeover keeps people signed in.
- A session ends after 30 minutes idle or 12 hours, or at once when its device is revoked or its person is deactivated.
- Every action is audited under the person's name (`maya@web`); break-glass actions as `console-token`.
- Failed sign-ins count per listener and per address (IPv6 /64): 30 bad links or 10 bad console tokens a minute block that
  address on that listener for the rest of the minute and raise an alert (at most 5 a minute per listener). Each listener
  counts in its own table, so junk sent to a public API listener never blocks the console; a full table stops counting new
  addresses rather than refusing them. A link is burned after 5 wrong two-factor codes.

Remote administration: admin roles never apply on the API listener, even for admins, so no admin surface is ever public.
To administer from elsewhere, SSH to the server host and use the console there (for example `ssh -L 7480:127.0.0.1:7480`),
or use the CLI. Anyone who can reach the console port through such a tunnel still has to sign in as a person.

Two-factor and keys:
- People set up, replace and remove their own authenticator. Removing is refused when a rule uses `require.mfaWithinMinutes`.
  Adding a device, an SSH key or a new authenticator needs a current code once two-factor is on.
- Setup (vote 10): My account shows a QR code to scan, plus the secret for typing by hand. From a device, `keyway me mfa setup`
  draws the QR code in the terminal (`--light` for a light background), then `keyway me mfa confirm CODE`. A pending setup is
  sealed in the store, so a restart or standby takeover keeps it. It ends after 10 minutes or 5 wrong codes, when an admin
  enrolls or resets the person, or when the person turns two-factor off; a setup can never replace a secret that changed
  after it began. The page then drops the QR code and asks the person to delete the unused entry from their app.
- **Lost phone:** `keyway-server mfa reset USER` (works with the web and the IdP down) or `mfa.reset` from an admin. It raises
  an alert; the person then sets up a new authenticator in My account.
- SSH keys: public keys only, ed25519, ECDSA or RSA of 3072 bits or more, up to 10 per person. With
  `"ssh": { "requireRegisteredKeys": true }` in the policy, `keyway ssh-cert` signs only registered keys. It is off by default.

| Setting | Where | Default | Meaning |
|---|---|---|---|
| `webUrl` | `server.json` | unset | The `https://` address people use for the API listener; `keyway account` builds links with it |
| `ssh.requireRegisteredKeys` | policy | `false` | Sign only SSH keys the person registered in My account |
