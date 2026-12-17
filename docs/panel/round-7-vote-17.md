# Round 7, vote 17: the tcp:// and tls:// close watch (2026-12-17)

Found by the rsyslog interop of vote 16 item C (PR #7). Under TLS 1.3 a collector checks Keyway's client certificate
after Keyway's side of the handshake is done, so a refusal only arrives as an alert to read. `tcp://` and `tls://`
never read, so the batch was written into the refused connection, counted as sent, and lost. The same happened to the
first batch after a collector closed an idle connection.

Fix: one read stays open on each `tcp://` and `tls://` connection. A new connection waits up to four connect times
(0.3 s to 3 s) for a refusal or close before the first write. A refusal or close on a new connection is a failure, so
nothing is written and the entries wait in the audit log. A close between batches reconnects quietly, and `status` counts
it as `margins.siem.reconnects`.

APPROVE 5/5. Conditions acted on:
- **All:** merge only after CI passes with the interop checks that failed before the fix. STATUS F56 and OPERATIONS.md
  must name the window that remains, and recommend `relps://` when every entry must arrive.
- **P4:** the refusing test collector speaks TLS 1.3 only. Under 1.2 a refused certificate fails the handshake itself,
  so the old code passed too.
- **P1, P2, P5:** quiet reconnects counted in `status`. **P2:** the wait applies to new plain `tcp://` connections too,
  because imtcp over `MaxSessions` accepts and then closes. **P2, P4:** `watch` is read through a local.
  **P3:** the alert for a connection that ends at once, when a client certificate is in use, says to check
  `permittedPeer`. **P1, P5:** comments say the wait is deliberate and stray bytes are discarded unread.
- **P1, P2, P4:** tests for stray bytes, and for a connection idle past a shortened socket timeout (one connection,
  no failure, no reconnect). The `tcp://` part waits for the collector's close, not a fixed sleep.

## Vote 16 item C: what CI showed about rsyslog's OpenSSL imtcp driver

With the fix in place every GnuTLS check passed, but the OpenSSL imtcp input with another pin still accepted Keyway and
wrote the entry, in every run. On a rsyslogd with only that input, `openssl s_client` showed the same: across three
runs an unpinned client certificate was accepted in some and refused in others, over TLS 1.2 and over TLS 1.3 alike,
so it depends on timing, not the TLS version. Nothing was logged when it was accepted. A
certificate from another CA was refused. So rsyslog 8.2512's `ossl` driver checks the chain but not reliably
`permittedPeer` (its source checks the pin when the handshake completes, which is deferred when it cannot finish at
accept). The final run passed 47/47 against rsyslogd 8.2512.0; the interop step went from about 47 s to about
1 min 57 s, and the ubuntu job took 6 min 16 s of its 20. Keyway cannot make a collector check its own pin, so:
- the CLI prints the imtcp line with `streamDriver.name="gtls"`, and says why on the next line;
- OPERATIONS.md and STATUS F56 warn against `ossl` for pinning;
- the interop records the OpenSSL result as information (with the `s_client` evidence) instead of claiming a refusal,
  and checks that the chain is still enforced. If a later rsyslog refuses, the step says so and the docs should change.
