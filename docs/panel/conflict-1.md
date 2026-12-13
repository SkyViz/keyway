# Conflict 1: A22 when eligibility is lost and regained (3-arbiter panel, pass = 2 of 3)

Conflict: P1 (round 3) said removing and re-adding a user never resets the clock; P4 said losing eligibility clears
the record so a re-added user starts fresh. Both were attached to the same 5/5 vote (T4).

| Round | Arbiter 1 (security) | Arbiter 2 (user experience) | Arbiter 3 (auditability) | Result |
|---|---|---|---|---|
| 1 | d (c + locked stays locked) | c (tombstone window) | b (write-once) | no majority |
| 2 | d | d | d | **d, 3/3** |

Ruling (d):
- Losing eligibility keeps a tombstone for the rule's expireUnusedDays. Regaining it inside that window restores the
  OLD clock, so flapping, a sync glitch or remove-and-re-add cannot extend access.
- Regaining it after the window starts a new clock (an active user re-added after a real gap is not locked at once).
- A grant that was already expired (locked) when eligibility was lost keeps its tombstone for good: only the audited
  `access renew` unlocks it, whatever happens to group membership.
- Deleting the rule itself (an audited policy.set) drops its records; re-creating the rule starts new clocks.

Required tests (one per arbiter): flapping inside the window keeps the old clock; remove at day 25, re-add at day 56
starts a new clock; a locked user removed and re-added after the window stays locked until `access renew`, which is
audited once; restart and re-sync never move a clock.
