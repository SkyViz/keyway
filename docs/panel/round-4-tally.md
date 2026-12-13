# Round 4 tally (ballot-4, "complete the whole project"). Pass = 4 of 5.

| | P1 security | P2 network | P3 product | P4 maintainer | P5 operations | Result |
|---|---|---|---|---|---|---|
| Q1 scope | a | a | a | a | a | **a, 5/5** build all of B1-B4, write X with blockers |
| Q2 order | a | a | a | a | b | **a, 4/5** B1 -> B2 -> B3 -> B4, tests after each |

## Binding conditions (merged; no two conflict, so no arbiter round was needed)
C1. Each item ships whole with its tests, or is reverted/left off and marked "— not built yet (session ended)"
    with what is missing. Never ◐ for half-built code; an earlier green item is never reworked to make room. (P3, P4, P5)
C2. Every new listener (wss, publish, exit, SCIM, OIDC callback, ui, browser proxy, REST, MCP, DNS, per-resource
    loopback) is off by default, binds 127.0.0.1 unless configured, goes through AcceptGate, is audited, and has a
    test that an unauthenticated/denied request is refused. Classical-only outer layers (JWT, TLS, syslog TLS) are
    D5 exceptions in STATUS.md. No new dependency (BCL only). (P1, P2, P4, P5)
C3. A11: the lock public key is pinned locally on the connector (token or local config, never from control); turning
    it off or rotating needs a lock-key signature. OIDC: no alg=none/HS*, exact iss/aud, single-use nonce, JWKS only
    from the configured issuer. SCIM/REST/MCP tokens hashed, scoped, fixed-time compared; none bypass MFA or JIT. (P1)
C4. Exit node and publish: names resolved at the exit; loopback, link-local, private and Keyway's own addresses refused
    unless allow-listed; one audit entry per destination host. Tests never leave loopback. (P1, P2)
C5. A23 DNS answers only *.keyway, REFUSED otherwise, never forwards, configurable high port. (P2)
C6. F2: flag off, relay stays default, tested against an in-test NAT emulator (endpoint-dependent mapping and
    filtering) on repeated runs; otherwise moved to X. (P1, P2, P3, P4)
C7. Honest labels: F53 "new network prefix", not country; posture facts are self-reported; F41/F44/F47/F43 run only
    against a fake command runner and are marked untested on real systems; HA "tested with two local processes, not
    shared storage"; anything tested only in-process or only on Windows is marked so. (P4, P5)
C8. Store schema changes are optional with defaults, plus a timestamped backup before the first save. (P5)
C9. T3 autostart: owner check only where tested (Windows); secret mode on Linux/macOS; never --no-local-auth; prints
    the mode. Every new refusal says which check failed and what to do. (P3)
