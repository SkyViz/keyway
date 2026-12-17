# Panel round 7 (from 2026-12-16): Keyway only

The owner asked for work on Keyway only from 2026-12-16. Same rules as before: five seats (P1 security, P2 network,
P3 product, P4 maintainer, P5 operations), 4 of 5 to pass, three arbiters (2 of 3) on conflicts.

## Vote 16: what comes next (2026-12-16)

Ranked choice over A (console `noImplicitAny`), B (test isolation), C (real-collector tests for plain syslog and
`tls://`) and D (cheaper refusal of pre-auth handshakes, KWP/1).

| Seat | Order |
|---|---|
| P1 | C, B, D, A |
| P2 | C, B, D, A |
| P3 | C, B, D, A |
| P4 | B, C, A, D |
| P5 | C, B, D, A |

Result: **C, then B**, both built next. D needs its own KWP/1 design vote; A is contributor hygiene.

### B: every OpsE2E test runs alone (built first, as it is smaller)
- **P4 MUST:** one idempotent fixture, `EnsureServer()`, called first by every O-test; no copied setup; `O99_Shutdown`
  stays the teardown. Done. Running each of the 22 tests alone found one more order dependence: O19 needed audit
  entries left by earlier tests to have something to export; it now makes its own.
- **P1 check:** the NullReference in O21 alone was in the test (`srv` was null before `O01_Setup`), not in the server:
  with the fixture, `policy.set` refuses `clientCert` on `relp://` with the expected UserFacingException.
- **P4 MUST:** a CI step in the ubuntu job only runs O19, O21 and `RelpTests.ClientCertificateGoesToTheCollector`, each
  in its own process, and fails unless exactly one test ran and passed.
- P4 NICE (a weekly run in reversed or shuffled order) is left for later.

### C: real-collector tests (conditions, to be built)
- P1: `tls://` gets the same refusals as `relps://` (wrong name, untrusted CA, no plaintext fallback), plus imtcp
  `x509/fingerprint` with the generated certificate: accepted when pinned, refused with no certificate or another pin.
  Through the real server path (no `CollectorCheck`), trust from `SSL_CERT_FILE`.
- P2: check framing (an entry with an embedded LF, one over 2 KB; each lands as one record; UDP trimmed without cutting
  UTF-8); both gtls and ossl drivers, one rsyslogd per backend; `x509/name` right and wrong name.
- P3: refusals proven by Keyway's failure count plus rsyslog's line for that port and attempt; the CLI prints the input
  line for the scheme in use (imtcp for `tls://`, imrelp for `relps://`), in the shape the test proves.
- P5, P2: a collector kill and restart on TCP and TLS shows the loss window STATUS F56 describes (at most the batch in
  flight), not a stronger claim; UDP stays best effort.
- P5: stays in the ubuntu job inside its 20-minute limit; the PR reports the added time.
- P1, P2, P3: docs updated only for what passes (STATUS.md line 25 and F56, OPERATIONS.md's "only imrelp is tested").
