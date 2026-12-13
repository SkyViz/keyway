# Final ballot tally (finalization, 2026-12-12). Pass = 4 of 5.

## Round 1: 3/5 (a), not passed
| Panelist | Vote | Blocker |
|---|---|---|
| P1 security | a | none (noted: a locked tombstone survived rule deletion; fail-closed) |
| P2 network | a | none (suggested longest-prefix subnet choice and a per-address relay waiting cap) |
| P3 product | b | PARITY.md roadmap left out A4, A5 site-to-site, A12, A15, A21, A23 |
| P4 maintainer | b | deleting a rule didn't drop its A22 records (conflict-1); PARITY counted connector HA as done without a test |
| P5 operations | a | none (noted: FreeBSD `daemon -r` restarts a revoked node every 5 s; a failed A22 backup stops the server) |

## Fixes
- PARITY.md roadmap lists every unbuilt ballot-1 item by number.
- Eligibility.Apply drops a deleted rule's records, locked ones included (EligibilityTests.DeletingTheRuleDropsItsRecordsEvenWhenLocked).
- PARITY connector HA row → ◐.
- `keyway up` subnet choice: longest prefix wins, ties refused (LocalProxyTests.SubnetChoiceIsLongestPrefixAndRefusesTies).
- Relay: at most 16 unpaired sockets per address (IPv6 /64).
- 92/92 tests on Windows CNG and on BouncyCastle; tools/e2e.sh passed.

## Round 2: 5/5 (a), PASSED
P3 and P4 re-checked their blockers and changed to (a). P1, P2 and P5 votes stand.
Result: ship as 0.1.0-dev, experimental and unaudited.
