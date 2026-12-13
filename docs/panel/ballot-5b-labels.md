# Ballot 5b: Q2 again, after fixes. Pass = 4 of 5.

In round 5, Q1 passed 5/5 and Q2 failed 2/5. Every requested change is listed in
[round-5-tally.md](round-5-tally.md) under "Q2 label changes asked for" and "Conditions (merged)".

**Label changes:**
- F8, F12, F41 and F63 are now ◐.
- F1 stays ✅: it now has a failover test, DataPlaneE2E.D98.
- Totals are 38 ✅ · 22 ◐ · 6 X, in [STATUS.md](../STATUS.md) and [PARITY.md](../PARITY.md).

**Code fixes:**
- Runs that never report back become `lost`.
- Failed API and SCIM sign-ins are summarized once a minute.
- A public plain-HTTP API is refused unless `--api-insecure-http` is given.
- `keyway-server mcp` uses a REST API key, so root.key can stay offline.
- The exit node checks NAT64 and 6to4 addresses and tries each address it vetted.
- Syslog has a send timeout, and UDP datagrams are capped at 2 KB.
- The apt preset is non-interactive.
- An address list shares its dial timeout across addresses.
- LICENSE is now a pointer to LICENSES/README.md. The Directory.Build.props comment and the CLI usage text are fixed.

New tests:
- DataPlaneE2E.D98: failover.
- OpsE2E.O13: lost runs.
- OpsE2E.O14: plain-HTTP API refused.
- Auth-failure summaries and MCP over REST, added to O07 and O10.

Results:
- `tools/build.sh test`: 146 of 146 on CNG and on BouncyCastle.
- `tools/e2e.sh`: 33 of 33.
- 9 packages, all OK against SHA256SUMS.

**Q2. Are the STATUS ✅ / ◐ / X labels and in-row wording now honest, under D4 and C7?**
- (a) Yes.
- (b) No. Name each row that is still wrong and its correct label.

Reply ONLY with:
- `Q2: a|b`, with one sentence.
- Up to 2 follow-ups, each one line. Only real requirements.
