# control

Control plane, served by the `keyway` server binary. Identity (OIDC, SAML, GitHub, SCIM), policy evaluation,
device and key registry, SSH/RDP certificate authority, coordination (who is reachable where), audit log, API,
and the backend of the web console. Multi-tenant when run as the hosted service; single-tenant when self-hosted.

Features: F12–F21, F24, F28, F49, F55–F60, F63–F64 (see ../docs/FEATURE-TRACEABILITY.md). Milestone: M1 onward.
