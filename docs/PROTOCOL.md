# KWP/1: the Keyway wire protocol (draft, EXPERIMENTAL, UNAUDITED)

Code: [`src/Keyway.Core/Wire.cs`](../src/Keyway.Core/Wire.cs), [`Crypto.cs`](../src/Keyway.Core/Crypto.cs),
[`Mux.cs`](../src/Keyway.Core/Mux.cs), [`Tickets.cs`](../src/Keyway.Core/Tickets.cs). Decisions: 0005, 0006.

## Suite `kw-pq-hybrid-v1`

There is exactly one suite. Nothing is negotiated, so a downgrade isn't possible. A peer that offers anything else is
refused with a readable reason.

| Purpose | Algorithm | Notes |
|---|---|---|
| Key exchange | ML-KEM-1024 **and** ECDH P-384 | Both shared secrets go into the key schedule. Breaking it needs both broken |
| Signatures (devices, server) | ML-DSA-65 **and** ECDSA P-384 (SHA-384) | Both must verify. Each signature is bound to a context label `keyway/<use>` |
| Signatures (org root) | ML-DSA-87 **and** ECDSA P-384 | Certifies the server key and signs break-glass grants |
| Key schedule | HKDF-SHA384 | |
| Records | AES-256-GCM, separate key and IV per direction | Nonce = IV XOR 64-bit sequence number; the sequence number is also the AAD |
| Rekey | Every 2^16 records per direction | `key' = HKDF(key, salt = seq, "kwp1 rekey")` |
| Data at rest | ML-KEM-1024 + ECDH P-384 → HKDF-SHA384 → AES-256-GCM ("kws1" envelope) | Label-bound (e.g. `recording/<sid>`) |

All primitives come from Windows CNG through .NET 10.

Public keys are `kwpk1.<alg>.<b64url ML-DSA public key>.<b64url P-384 point>`. A fingerprint is
`kw1:` + b64url(first 24 bytes of SHA-384(Lp(alg, mldsa, ec))).

`Lp(a, b, …)` = for each field: 4-byte big-endian length, then the bytes. Frames are a 4-byte big-endian length plus
a payload. Handshake messages are capped at 64 KiB and records at 1 MiB + 64 bytes. Every length is checked before
anything is allocated.

## Handshake (I = initiator, R = responder)

```
M1  I→R  clear   "KWP1" | Lp(suite, purpose, Lp(ML-KEM ek_I, P-384 pub_I), nonce_I[32])
M2  R→I  clear   Lp(Lp(ML-KEM ct, P-384 pub_R), nonce_R[32], pubkey_R, sig_R("kwp1-server-hs", T1))
                 T1 = SHA-384(Lp(M1, kemResponse, nonce_R, pubkey_R))
                 I checks sig_R, then checks pubkey_R against its pin (enrollment token or control-plane statement)
     both        prk = HKDF-Extract(salt = T1, ikm = ss_MLKEM || ss_ECDH)
                 i2r key/iv, r2i key/iv, exporter = HKDF-Expand(prk, "kwp1 i2r key" | "kwp1 i2r iv" | … | "kwp1 exporter")
M3  I→R  sealed  Lp(pubkey_I, sig_I("kwp1-client-hs", T2))        T2 = SHA-384(Lp(T1, pubkey_I))
                 R checks sig_I, then runs its authorization (enrolled? revoked? right kind?)
M4  R→I  sealed  "OK"  or  "ERR" + human-readable reason
```

Properties this aims for, all **pending review**:
- Forward secrecy: the KEM and ECDH keys are ephemeral.
- Mutual authentication before any application data. The responder's identity is visible to an eavesdropper;
  the initiator's is encrypted.
- Transcript binding: the signatures cover everything both sides sent, so tampering or substitution fails.
- Hybrid security: an attacker has to break ML-KEM **and** ECDH to read traffic, and ML-DSA **and** ECDSA to
  impersonate a peer.

Purposes: `enroll` (any key; only the `enroll` call), `device`, `connector`, `agent`, `admin` (root key or an admin
user's device), `session` (client to connector).

## Multiplexing (on a channel)

`type(1) | id(u32) | payload`. Types: OPEN, OPEN_OK, OPEN_ERR, DATA, CLOSE for byte streams; REQ `{"m","p"}`,
RESP `{"ok","r"}` or `{"ok":false,"err","hint"}`, and EVT `{"e","p"}` for control messages. Initiator IDs are odd
and responder IDs even.

## A connection, end to end

1. The client sends `open {resource}` on its `device` channel. The control plane evaluates the policy (deny by
   default) and picks an online connector for the resource's site.
2. The control plane issues a **session ticket**, `kwt1.<b64url json>.<b64url hybrid signature>` signed with context
   `ticket/session`, valid 60 s. It contains the session id, the client's fingerprint, the connector's node id, the
   resource, the address inside the site, the account and the recording flag.
3. Next it picks a path:
   - **Direct:** the connector offered a direct address and the policy has `preferDirect`. The client dials it, and
     falls back to (b) if that fails.
   - **Relay:** the control plane issues a relay ticket (`ticket/relay`: session id and relay name) to both ends and
     sends the connector a `dial` event. Both ends send `"KWRL" | Lp(sid, role, relayTicket)`; the relay verifies
     the ticket with the control plane's public key, pairs one client with one connector, answers `OK` and splices
     bytes. The relay never holds session keys.
4. The client runs KWP/1 (purpose `session`) with the connector, pinned to the connector key the control plane
   named, and sends the ticket as its first record. The connector checks:
   - the signature (control key, or root key for kind `breakglass`)
   - the expiry
   - that `client` equals the authenticated peer
   - that `connector` is itself
   - that the session id matches the dial and hasn't been used before
   - that the address is on its allow list.

   If all pass, it answers `GO` and dials the target.
   For a subnet resource (ticket `skind` = `cidr`; `kind` always names the ticket type, so the session kind lives in `skind` since decision 0009) the address is the IP:port the client asked for (`open {resource,
   target}`, IP literals only, checked against the resource's `cidr` and `ports`). The connector ignores `*` for
   these and checks its OWN `--allow cidr:NET/LEN:PORTS` entries; loopback, link-local and its own addresses need
   an exact /32 or /128 entry.
5. When the session ends, the connector reports bytes, duration and the recording file name, and the control plane
   audits it.

## Session control (A10)

- After `GO` the connector sends `session.start {sid, user, resource, client, route, started, maxUntil, breakGlass}`;
  the answer `{kill: true}` ends the session at once (it was killed meanwhile).
- Admins call `sessions.list` and `sessions.kill {sid | user | device, reason}`. The control plane sends the
  connector a `kill {sid, reason}` event; the connector closes the channel and the target socket, and an in-process
  relay drops the pair. `nodes.revoke` kills every session of that device. Every kill is audited (`session.kill`).
- The session ticket carries `maxUntil` (unix seconds; policy `routing.maxSessionMinutes`, default 720). The
  connector ends the session at that time. Break-glass grants carry no `maxUntil` and are logged as such.
- Reconcile: the connector's `hello` lists its live sessions; the answer's `kill` array names the ones to end (killed
  while it was away, client device revoked, or past `maxUntil`).
- A revoked connector or agent exits with code 3 and writes `REVOKED` in its folder; later starts exit at once.

## Agent runs (F41–F47; R2, round 6)

- The control plane sends a run as the event `runbook {id, name}`. The agent answers with
  `runbook.result {id, status, exit, output}` when it ends; statuses are `done`, `failed`, `timeout`, `refused`
  and `error`.
- `hello` and `heartbeat` carry `running: [id, ...]`: the runs the agent is still working on, plus finished ones
  whose result the server hasn't acknowledged yet. At most 64 ids are listed. The server counts only ids of its own
  `sent` runs for that agent, and times them by its own clock when the message arrives.
- After a `hello` with `running`, a `sent` run that the agent doesn't list is `lost`: the agent restarted, or never
  got the request. An agent that lists a run but then stops reporting it for `alerts.runSilentMinutes` (default 10)
  loses it too. No run stays `sent` longer than `alerts.runDeadlineHours` (default 24). At a server start or a
  standby takeover, every run's silence clock starts again.
- Agents from before R2 send no `running` field. For them the old rules stay: a new `hello` without the result means
  `lost`, and so do 3 h without a result. An old server ignores the field, so mixed versions work both ways.
- The agent keeps a result until the server answers it, and sends it again after it reconnects. A result for a run
  already marked `lost` is recorded, marked late and audited (`runbook.late`); it doesn't restart a stopped rollout.
- Each step stops at the runbook's `timeoutSeconds`, or else at agent.json `stepTimeoutSeconds` (default 4 h). No
  step runs longer than 24 h.

## Admission gate (A19)

Before reading M1 (control, connector direct path) or the relay hello, each accepted socket passes a gate:
- a per-address token bucket (10/s, burst 20; IPv6 keyed by /64)
- at most 16 handshakes in progress per address and 64 in all
- a 10 s deadline from accept to "authenticated" (M4 verified, or relay ticket verified)

Refused sockets are closed before any read. Established sessions are never counted. Tune it with
`KEYWAY_GATE_RATE`, `_BURST`, `_PER_IP`, `_GLOBAL`, `_HANDSHAKE_MS` and `_EXEMPT` (CIDRs that skip the per-address
limits but still count against the global cap and the deadline).

## Other device requests

`open` may carry `purpose: "ping"` (`keyway ping`; audited like any connect). `netinfo` returns the relay names and
addresses this device may be routed through (`keyway netcheck`), never tickets.

## Session kinds (`skind`), offline tickets and live view

- `skind` in a session ticket: `resource` (default), `cidr` (subnet, checked against the connector's own allow list),
  `share` (a device's own service, target must be loopback on that device), `exit` (internet egress; the exit
  resolves the name itself, refuses private, loopback, link-local and its own addresses unless allow-listed, and
  applies its domain blocklist). `exit` and `share` are only issued for rules that name them (`exit:NAME`,
  `share:USER/NAME`); `*` never covers them.
- **Offline tickets** (F64): `device offline.grants` returns tickets of type `offline` for rules with no
  conditions (no MFA, JIT, hours, expiry, posture, signed device or recording), only for connectors with a direct
  address, valid up to `devices.offlineHours` and never past the device key's expiry. Connectors accept them on
  the direct path only, give each use a fresh session id suffix and report route `direct+offline`.
- **Purposes:** `device` (users), `connector`, `agent`, `share` (a user device that also serves its shares; it
  sends `hello {shares}`), `site` (a connector acting as a client for site-to-site forwarding; only `open` and
  `whoami`).
- **Live view** (F31): for recorded sessions the control plane asks the connector `peek {sid, offset}` and returns
  the recording frames written since `offset` (`KWREC1`: 8-byte ms, 1-byte direction, 4-byte length, data), over the
  encrypted control channels, to an admin calling `sessions.watch`; audited once per admin and session.
- **Assertions** (A15, F29): browser access adds `X-Keyway-Assertion`, a 60 s ticket of type `assertion` signed by
  the control key (`user`, `groups`, `resource`, `tenant`) that applications can verify with the server's public key.

## Transports (F4)

KWP/1 runs unchanged over: TCP; TCP through an HTTP CONNECT proxy (`KEYWAY_PROXY`, else `HTTPS_PROXY`; `none` turns
it off); and WebSocket (`ws://` or `wss://`, subprotocol `kwp1`, binary messages) to `keyway-server serve --ws`,
which bridges `/control` and `/relay` into the same process and keeps the client's real address for the admission
gate. Address lists are comma-separated and tried in order (used for HA: `HOST1:7443,HOST2:7443`).

## Not in v1 (yet)

Resumption, 0-RTT, UDP transports, NAT traversal, suite negotiation (a new suite would be `KWP2`), and stateless DoS
cookies (the admission gate above limits, but does not remove, pre-auth CPU cost).
