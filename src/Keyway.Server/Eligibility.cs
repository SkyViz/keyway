// SPDX-License-Identifier: AGPL-3.0-only
// A22 usage-based auto-lock: when did the server first see a user eligible under a rule with expireUnusedDays?
// Panel round 3 (T4) plus the 3-arbiter ruling on losing and regaining eligibility (docs/panel/conflict-1.md).
//   - recorded by the SERVER on policy set, group-membership change, admins set, enrollment, server start and the
//     periodic monitor; never at the user's own first use or evaluation attempt
//   - insert-if-absent: restarts, re-syncs and policy edits never move an existing clock
//   - losing eligibility keeps a tombstone for the rule's expireUnusedDays; regaining it inside that window restores
//     the OLD clock (flapping or remove-and-re-add cannot extend access); after the window a new clock starts
//   - a grant that was already expired (locked) when eligibility was lost keeps its tombstone for good: only
//     `access renew` unlocks it, whatever happens to group membership
//   - the only manual reset is `access renew` (audited)
//   - one store save per observation batch (never per user or rule); expiry counts from max(lastUse, eligibleSince)
using System;
using System.Collections.Generic;
using System.Linq;

namespace Keyway.Server
{
    public sealed class LostGrant { public long Since, LostAt; public bool Locked; }

    public static class Eligibility
    {
        /// Applies one observation for a tenant. since: "tenant|user|rule" -> first seen eligible. lost: tombstones.
        /// eligibleNow: every key eligible right now. windowDays: expireUnusedDays of a key's rule (0 if the rule is gone).
        /// Returns the number of records changed (the caller saves once if it is not 0).
        public static int Apply(Dictionary<string, long> since, Dictionary<string, LostGrant> lost, string tenant,
                                HashSet<string> eligibleNow, Func<string, int> windowDays, Func<string, long> lastUsed, long now)
        {
            int changed = 0;
            string prefix = tenant + "|";
            foreach (string k in eligibleNow)
            {
                if (since.ContainsKey(k)) continue;                       // insert-if-absent
                LostGrant g;
                if (lost.TryGetValue(k, out g))
                {
                    lost.Remove(k);
                    // locked when lost: stays locked (only `access renew` unlocks); inside the window: the old clock
                    since[k] = g.Locked || now - g.LostAt <= windowDays(k) * 86400L ? g.Since : now;
                }
                else since[k] = now;
                changed++;
            }
            foreach (string k in since.Keys.Where(x => x.StartsWith(prefix) && !eligibleNow.Contains(x)).ToList())
            {
                if (windowDays(k) <= 0) { since.Remove(k); changed++; continue; }   // rule deleted (or expiry removed): drop, no tombstone
                LostGrant g = new LostGrant(); g.Since = since[k]; g.LostAt = now;
                int w = windowDays(k);
                g.Locked = w > 0 && now - Math.Max(since[k], lastUsed(k)) > w * 86400L;   // already expired: kept for good
                lost[k] = g;
                since.Remove(k);
                changed++;
            }
            foreach (KeyValuePair<string, LostGrant> kv in lost.Where(x => x.Key.StartsWith(prefix)).ToList())
                if (windowDays(kv.Key) <= 0 || (!kv.Value.Locked && now - kv.Value.LostAt > windowDays(kv.Key) * 86400L)) { lost.Remove(kv.Key); changed++; }
            return changed;
        }

        /// The rule name of a "tenant|user|rule" key.
        public static string RuleOf(string key) { int i = key.LastIndexOf('|'); return i < 0 ? key : key.Substring(i + 1); }
    }
}
