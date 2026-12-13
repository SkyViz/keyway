# 0003. Three deployment modes from one codebase

Status: accepted (2026-12-11, your requirement)

Self-hosted, hosted (`<console-domain>`), and hosted console with the organization's own routing. No feature is
limited to one mode. Routing policy (`relays: own-only | own-preferred | any`) is set per organization and per site.
Organizations can export and import between modes. Details: [../DEPLOYMENT-MODES.md](../DEPLOYMENT-MODES.md).

Consequences: the hosted service must be multi-tenant from M5; the self-hosted build must never require it;
credentials and recordings never need to leave the organization's own machines in any mode.
