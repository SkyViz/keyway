# Final ballot (finalization). Pass = 4 of 5. READ-ONLY review.

Everything approved in rounds 1-3 and conflict-1 is now built and tested (90 in-process tests pass with Windows CNG;
31 process-level checks in tools/e2e.sh pass). Review the code against the conditions YOU set, then vote.

Files:
- A19: src/Keyway.Core/AcceptGate.cs; wired in src/Keyway.Server/ControlServer.cs (AcceptLoop/HandleConn),
  src/Keyway.Server/Relay.cs, src/Keyway.Node/Connector.cs (DirectLoop/Serve); tests/GateTests.cs, E2E.E18
- A10: src/Keyway.Server/Sessions.cs; ControlServer.cs (KillSession, Open maxUntil, ConnectorRpc hello/session.*,
  sessions.list/kill, nodes.revoke); Connector.cs (Track/Kill/EnforceLifetime/LiveReport); Relay.Kill;
  src/Keyway.Node/NodeCli.cs (SignalRevoked, RunLoop, exit 3); Service.cs; tests/SessionTests.cs, E2E.E19-E21, e2e.sh
- A1: src/Keyway.Node/LocalProxy.cs; src/keyway/Program.cs (Up, UpStatus); tests/LocalProxyTests.cs, E2E.E22-E24, e2e.sh
- A22: src/Keyway.Server/Eligibility.cs; ControlServer.cs (RecordEligibility + triggers, access.renew, SubjectFor);
  src/Keyway.Core/Policy.cs (Check, EligibleKeys); tests/EligibilityTests.cs, E2E.E25; docs/panel/conflict-1.md
- T1: src/Keyway.Core/Cidr.cs; Policy.cs validation; ControlServer.Open; Connector.CidrRefusal; LocalProxy.ResolveIp;
  tests/CidrTests.cs, E2E.E26
- T2: src/keyway/Program.cs (Ping, NetCheck); ControlServer "netinfo"; E2E.E27, e2e.sh
- Docs: docs/STATUS.md, docs/PARITY.md, docs/PROTOCOL.md, docs/PLATFORMS.md

F1 Finalize: ship this set as 0.1.0-dev (experimental, unaudited)?  (a) yes  (b) no, blocking defects listed
Reply ONLY:
F1: a|b - one sentence
BLOCKERS (only real defects that violate a condition you set, each with file:line and a one-line fix; max 3; "none" if none)
