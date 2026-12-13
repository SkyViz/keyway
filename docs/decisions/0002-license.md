# 0002. License

Status: **superseded by [0006](0006-panel-2026-12-11.md)** (2026-12-11): the panel chose the AGPL-3.0 (server parts) + Apache-2.0 (everything else) split. Still your decision before the first outside contribution.

Proposed: **Apache License 2.0 for every component**, including the hosted console's code.
- Fully open source, as requested; patent grant; easy for companies to adopt and contribute to.
- Trade-off: anyone may run a closed, competing hosted service built on Keyway.

Alternative: **AGPL-3.0 for `control/`, `console/` and `relay/`, Apache-2.0 for clients, agent, connector and SDKs.**
Still fully open source; a competitor hosting a modified console must publish its changes. Some companies avoid AGPL.

Changing later needs the agreement of every contributor (or a CLA), so decide early.
Before publishing: put the full Apache-2.0 text from https://www.apache.org/licenses/LICENSE-2.0.txt in `LICENSE`.
