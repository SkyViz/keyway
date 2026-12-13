# Security model (draft for M0 review)

## Goals
1. A stolen device, password or console account must not be enough on its own to reach a server.
2. The operator of the console (you, in self-hosted mode; Keyway, in hosted mode) can't read traffic, and in
   "your routing" mode doesn't carry it.
3. A compromised console can't silently add devices or grant itself access.
4. Removing a person removes their access everywhere, fast, and access fails closed if sync breaks for too long.
5. Every privileged session is attributable, and optionally recorded to storage the organization controls.
6. **Quantum-safe by default:** every channel, signature and stored secret uses post-quantum or hybrid cryptography
   (profile `pq-hybrid-v1`, [decision 0005](decisions/0005-post-quantum-cryptography.md)); classical-only peers are refused.

## Threats and answers

| Threat | Answer |
|---|---|
| Stolen laptop or phone | Hardware-bound device keys (F15), MFA freshness (F17), one-tap revoke, short-lived grants |
| Phished identity-provider account | Device registration + node signing: a new device needs an admin-signed key (F49) |
| Compromised console / control plane | Node signing (F49); end-to-end encryption (F50); site credentials never leave the site (F26); offline break-glass (F52) |
| Malicious or compromised relay | Sees only KWP/1 ciphertext (end to end between client and connector); clients pin peer keys (F51); "own relays only" routing (mode 3) |
| DNS hijack of any Keyway name | Pinned identities: a hijack causes an outage, not interception (E22, F51) |
| Insider with a team account | Per-account fences (F22), per-session password rotation (F27), recording (F30), JIT approvals (F21) |
| Lateral movement between sites | Name-based, per-resource grants; no flat network unless subnet routing is explicitly allowed (F7) |
| Identity sync outage | Last good state kept for a limited time, then fail closed (E2, F13, F64) |
| Supply-chain attack on releases | Reproducible builds, signed releases, pinned dependencies (F54) |
| "Harvest now, decrypt later" (recording traffic for a future quantum computer) | Hybrid ML-KEM-1024 + ECDH P-384 key exchange on every channel (KWP/1, transcript-bound HKDF-SHA384), hybrid ML-DSA + ECDSA P-384 signatures, ML-KEM-sealed recordings; a single fixed profile, so there is nothing to downgrade (decisions 0005, 0006). Experimental, unaudited |
| Command injection at the gateway | Fixed verbs and structured protocols only (lesson from E12) |
| Recording or audit tampering | Append-only, hash-chained logs; optional write-once storage (F55, F56) |

## Lessons carried over from WORKSTATION
- `restrict` in an SSH key does not stop command execution; any key that should only tunnel must also have a fixed
  command (see `../../ANALYSIS.md`, H1). Keyway's connectors never grant shells implicitly.
- Silent failures are the real risk (ANALYSIS.md M1): every scheduled job reports health (F48).
- Don't schedule backups at the same time as update restarts (M2): maintenance windows are coordinated (F44).
- Don't make reachability depend on one VM (M3): connectors are HA and need no DNS updater (F1).
