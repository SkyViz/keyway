# Ballot 5: final review of round 4 ("complete the whole project"). Pass = 4 of 5.

What changed is recorded in [decision 0009](../decisions/0009-complete-the-project.md),
[STATUS.md](../STATUS.md) (42 ✅ · 18 ◐ · 6 X) and [PARITY.md](../PARITY.md).
Verification on WORKSTATION:
- `tools/build.sh test`: 143 of 143 pass, with Windows CNG and with `KEYWAY_CRYPTO=bc`.
- `tools/e2e.sh`: 33 of 33 checks pass, including a two-process HA takeover after a hard kill.
- `tools/package.sh`: 9 packages, `sha256sum -c` OK.

New code to spot-check (all under `D:\workstation-setup\keyway`):
- **Operations (node and server):**
  - `src/Keyway.Node/Ops.cs`: hypervisors, backups, patch presets, NUT, UPS.
  - `src/Keyway.Server/Ops.cs`: four-eyes approval and rollouts.
- **API, SIEM and MCP:**
  - `src/Keyway.Server/Rest.cs`: API keys and OpenAPI.
  - `src/Keyway.Server/Siem.cs`: cursor-based, at-least-once delivery.
  - `src/Keyway.Core/Mcp.cs`, `src/Keyway.Server/Mcp.cs` and `src/Keyway.Node/ClientMcp.cs`.
- **Signing, evidence and secrets:**
  - `src/Keyway.Core/Release.cs`.
  - `src/Keyway.Server/Compliance.cs`: evidence, `access explain`, and sealed secrets for `injectHeaders`.
- **HA:** `ControlServer.cs`, in `TryLock` and `StartStandby`.
- **Exit-node domain filter:** `src/Keyway.Node/Connector.cs`, in `ExitBlocked` and `LoadBlocklist`.
- **Deployment files (untested):** `deploy/container/*` and `deploy/helm/keyway-server/*`.
- **Tests:** `tests/OpsE2E.cs`, and the `ClientsE2E.C04`/`C05`/`C07` and `DataPlaneE2E.D05` changes.

**Q1. Accept round 4 as finished, with the 6 deviations listed in decision 0009?**
- (a) Yes.
- (b) No. Name each blocking defect: file, what is wrong, and why it blocks.

**Q2. Are the STATUS ✅ / ◐ / X labels honest, under decision D4 and condition C7?**
- (a) Yes.
- (b) No. Name each row that is wrong and give the correct label.

Reply ONLY with:
- `Q1: a|b`, with one sentence (for b, list the defects).
- `Q2: a|b`, with one sentence (for b, list the rows).
- Up to 3 follow-up conditions, each one line. Only real requirements.
