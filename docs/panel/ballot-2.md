# Round 2 ballot. Pass = 4 of 5 for the same option. Round 1 results: round-1-tally.md.

R1  A5 (CIDR/subnet resources), narrowed as P2 proposed: CIDR + port-list resources reached through ONE site's
    connector, IP literals only, longest-prefix match, /0 rejected, the control plane writes the concrete
    address into the ticket (connector checks unchanged + connector re-checks the CIDR), connector-to-connector
    site-to-site forwarding DEFERRED.  Options: (a) NOW as narrowed  (b) DEFER
R2  D3 SSO: (a) defer this session; roadmap target = built-in OIDC relying party (auth code + PKCE, state/nonce,
    JWKS, iss/aud/exp checks, mock-IdP test suite), listed as a D5 exception  (b) build built-in OIDC now
R3  A1 local-caller authentication on a multi-user host (P1/P5 require it; P4 proposed documenting instead;
    note: browsers support neither SOCKS5 username/password nor silent HTTP proxy auth):
    (a) OS socket-owner check: map the client's TCP connection to its process/user (Windows GetExtendedTcpTable
        owner PID -> process token user; Linux /proc/net/tcp uid; macOS/BSD: no cheap API -> require (b));
        anything not provably the same user is refused (fail closed)
    (b) per-user random secret: SOCKS5 username/password (RFC 1929) and HTTP Proxy-Authorization required;
        secret in a user-only file; PAC served only at a secret path
    (c) (a) where the OS supports it, otherwise (b); `--no-local-auth` switch for single-user machines prints a
        warning; known limitation listed in STATUS.md
    (d) no local auth, document the limitation
R4  A1 scope: (a) resource names only (NAME.keyway, bare names) now; IPs only if A5 passes, then IPs inside
    allowed CIDR resources too   (b) names only regardless of A5
R5  A10 definition (union of round-1 amendments). Approve as a whole? (a) yes (b) no, say what to drop
    - server live-session registry (sid, client fp, user, device, connector, resource, route, start, bytes),
      fed by connector session.start/session.end; `sessions list|kill` admin RPC + CLI + console table
    - revoke device / user -> `kill` event to every connector of the tenant holding those sessions -> connector
      closes the SecureChannel and the target socket; relay drops the pair (defence in depth); audited
    - reconcile: after control reconnect the connector re-lists live sids; the server kills orphans/revoked
    - enforced maximum session lifetime carried in the ticket (policy routing.maxSessionMinutes, default 720),
      enforced by the connector, bounds a lost kill event; break-glass exempt but logged
    - revoked nodes exit with a distinct code (3) and service units don't restart on it
      (systemd RestartPreventExitStatus=3, launchd/rc.d/SCM equivalents where they exist)
    - done = E2E test: open tunnel, revoke device, client stream hits EOF within 5 s, audit entry present
R6  A19 definition (union). Approve as a whole? (a) yes (b) no, say what to drop
    - shared AcceptGate in Keyway.Core used by control listener, relay and connector direct listener, before
      any read or crypto: per-IP token bucket (10/s, burst 20; IPv6 keyed by /64), per-IP concurrent cap 16,
      global in-flight handshake cap 64 (excess closed at once), one 10 s deadline from accept to handshake
      done; relay: cap on unpaired waiting sockets per IP; all limits configurable + exemption list
      (relays/connectors/office CGNAT); refusals logged as a once-a-minute summary; counters in `status`
    - no KWP/1 wire change; stateless cookie/puzzle recorded under PROTOCOL.md "Not in v1"
R7  Small add-ons this session, each (a) NOW (b) DEFER:
    R7.1 full-jitter reconnect backoff for connector/agent/client (P5)
    R7.2 `keyway ping NAME` (route + handshake latency) and `keyway netcheck` (server/relay reachability) (P3)
    R7.3 `keyway up` as a per-user login item (systemd --user, LaunchAgent, Windows Run key; no admin) (P3)
    R7.4 doc honesty fixes: stale ML-KEM-768/X25519/WireGuard/SLH-DSA claims in SECURITY-MODEL.md/0005,
         BUILDING.md "no third-party code", STATUS header (P1, P4)
R8  A22 grant start time when a rule was never used: (a) the time the user first became eligible under the rule
    (first evaluation that matched, recorded in the store)  (b) the time the policy containing the rule was set
