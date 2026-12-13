# Round 3 tally: every question passed 5/5 (a). The panel's decisions are complete.
T1 A5 CIDR resources: NOW, built LAST, only if finished; otherwise not built at all, listed first for next session.
   Conditions: the connector re-checks against its OWN --allow list; IPv4 and IPv6 loopback, link-local and its own
   addresses refused; with the flag off a CIDR resource is rejected by the policy check.
T2 ping/netcheck: NOW after T1, same rule; ping goes through policy/open and is audited.
T3 login autostart: DEFER until local auth is tested on each OS; never enables --no-local-auth.
T4 A22: eligible-since is insert-if-absent; written by the server on policy set, group change and server start, in
   one batched save with a timestamped state backup first; cleared when eligibility ends; deploy time on upgrade.
   Fake-clock tests: never-evaluated user, edit/restart/re-sync don't move the clock, remove-then-re-add.

## Build order (agreed)
1 A19 gate (control listener wired; relay + connector direct still to do), 2 A10 kill switch, 3 A1 `keyway up`
with R3(c) local auth, 4 A22, 5 R7.1 jitter, 6 R7.4 doc fixes, 7 PARITY.md (D4), then T1, then T2.
