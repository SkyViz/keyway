# Roadmap

Feature lists per milestone are in [FEATURE-TRACEABILITY.md](FEATURE-TRACEABILITY.md). Each milestone ends with
something a person can use, first on WORKSTATION itself (dogfooding).

| Milestone | Goal | Features | Done when |
|---|---|---|---|
| **M0 Foundations** | Decisions, schemas, threat model, repo and CI | — | Policy schema v0, threat model reviewed, CI builds empty binaries for all OSes |
| **M1 Self-hosted core** | One org, many sites, no router ports at the sites, RDP and SSH | F1, F4–F6, F11, F12, F19, F22, F25, F26, F28, F36, F38, F51, F52, F63, F65 | WORKSTATION and a second machine on another network are reached from a phone and a laptop through one self-hosted console, with no port-forward at either site |
| **M2 Mesh, mobile, devices** | Direct paths, own relays, phones as first-class clients | F2, F3, F10, F15, F17, F34, F37, F39, F50 | Most sessions go peer-to-peer; a site behind CGNAT works; phones need no VPN profile |
| **M3 Privileged access** | No shared passwords, everything recorded and approvable | F21, F23, F24, F27, F29–F33, F55–F57 | Team accounts rotate after every session; RDP opens in a browser; audit answers "who reached what" |
| **M4 Server management** | Manage the servers, not just reach them | F14, F35, F40–F48 | One screen shows every server's health; backups restore-tested; alerts reach a phone |
| **M5 Hosted console + your routing** | Run the public console on `<console-domain>`; orgs can keep traffic on their own relays | F13, F16, F18, F49, F53, F59, F60, F64, F66 | An organization on the hosted console routes only through its own relay on its own domain; node signing on |
| **M6 Ecosystem and enterprise** | Breadth and trust for companies | F7–F9, F20, F54, F58, F61, F62 | Signed reproducible releases, external audit done, Kubernetes operator, first outside customer |

## First steps (M0)

1. Confirm the name and license (decisions 0002, 0004), then publish the repository.
2. Write the policy schema (`policy/`) from the example and the rules in `FEATURES.md` Part 2.
3. Crypto profile `pq-hybrid-v1` implemented as one shared library with test vectors ([decision 0005](decisions/0005-post-quantum-cryptography.md)); no component may use crypto outside it.
4. Threat model for all three modes ([SECURITY-MODEL.md](SECURITY-MODEL.md)), reviewed before code.
5. Skeleton Go module and CI that cross-compiles `keyway` (server), `keyway-connector`, `keyway-agent`, `keyway` CLI.
6. Port the WORKSTATION pieces listed in [ARCHITECTURE.md](ARCHITECTURE.md#reuse-from-the-workstation-project).
