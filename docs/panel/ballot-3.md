# Round 3 ballot. Pass = 4 of 5. Results so far: round-1-tally.md, round-2-tally.md.

T1 A5 CIDR resources (narrowed as in R1, plus P1/P2 conditions: the connector re-checks the concrete IP:port
   against its OWN local --allow CIDR/port list, never against ticket data; hostnames never accepted for CIDR
   resources; loopback, link-local and the connector's own addresses refused unless listed explicitly).
   P4/P5 objected to session budget, not design. Options:
   (a) NOW, sequenced AFTER every other NOW item is built and tested; if the session ends first it becomes the
       first item of the next session, and nothing half-built ships (feature flag off / not merged)
   (b) DEFER to next session
T2 R7.2 `keyway ping` / `netcheck` (ping goes through the normal policy/open path and is audited; netcheck only
   checks server/relay reachability): (a) NOW, sequenced after T1 under the same "only if finished" rule
   (b) DEFER
T3 R7.3 login autostart of `keyway up`: (a) DEFER until A1 local auth is tested on each OS (never enables
   --no-local-auth)  (b) NOW
T4 A22 refined definition (meets P1 condition and P4/P5 conditions). Approve? (a) yes (b) no
   - "eligible since" per tenant|user|rule is recorded by the SERVER when it sees the user eligible: when a policy
     is set, when group membership changes (GitHub sync, admins set, tenant changes) and once at server start;
     never at the user's own first use or evaluation attempt; later policy edits never reset it
   - on upgrade, existing never-used grants start at the deploy time (no mass expiry), noted in STATUS.md
   - expireUnusedDays counts from last use if used, else from eligible-since; fake-clock tests cover a
     never-evaluated user and an edit that must not reset the clock
