// SPDX-License-Identifier: Apache-2.0
// A22 usage-based auto-lock: the server-side "eligible since" clock (round 3 T4 + conflict-1 ruling d), fake clock.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using Keyway.Core;
using Keyway.Server;

namespace Keyway.Tests
{
    public static class EligibilityTests
    {
        const long Day = 86400;
        const long T0 = 1800000000;   // a real date; unix time 0 means "not recorded"
        const string K = "t|u|r";

        sealed class World
        {
            public Dictionary<string, long> Since = new Dictionary<string, long>();
            public Dictionary<string, LostGrant> Lost = new Dictionary<string, LostGrant>();
            public Dictionary<string, long> Used = new Dictionary<string, long>();
            public int Window = 30;
            public int Observe(bool eligible, long now)
            {
                HashSet<string> e = new HashSet<string>(); if (eligible) e.Add(K);
                return Eligibility.Apply(Since, Lost, "t", e, delegate (string k) { return Window; },
                    delegate (string k) { long l; return Used.TryGetValue(k, out l) ? l : 0; }, now);
            }
            public bool Expired(long now)
            {
                long s, l; Since.TryGetValue(K, out s); Used.TryGetValue(K, out l);
                long from = Math.Max(s, l);
                return from > 0 && now - from > Window * Day;
            }
        }

        [Test]
        public static void InsertIfAbsentRestartsAndResyncsNeverMoveTheClock()
        {
            World w = new World();
            Assert.Equal(1, w.Observe(true, T0), "first sighting recorded");
            Assert.Equal(0, w.Observe(true, T0 + 5 * Day), "server restart: nothing changes");
            Assert.Equal(0, w.Observe(true, T0 + 9 * Day), "re-sync: nothing changes (no save)");
            Assert.Equal(T0, w.Since[K], "clock still day 0");
            Assert.False(w.Expired(T0 + 30 * Day), "not expired at day 30");
            Assert.True(w.Expired(T0 + 31 * Day), "a never-used grant expires 30 days after the server saw it, without the user ever connecting");
        }

        [Test]
        public static void FlappingInsideTheWindowKeepsTheOldClock()
        {
            World w = new World();
            w.Observe(true, T0);
            w.Observe(false, T0 + 10 * Day);
            Assert.True(w.Lost.ContainsKey(K) && !w.Since.ContainsKey(K), "tombstoned");
            w.Observe(true, T0 + 20 * Day);
            Assert.Equal(T0, w.Since[K], "re-added at day 20: old clock (day 0)");
            Assert.True(w.Expired(T0 + 31 * Day), "so it still expires at day 30");
        }

        [Test]
        public static void ActiveUserReaddedAfterTheWindowGetsANewClock()
        {
            World w = new World();
            w.Observe(true, T0);
            w.Used[K] = T0 + 20 * Day;
            w.Observe(false, T0 + 25 * Day);
            Assert.False(w.Lost[K].Locked, "active when removed");
            w.Observe(true, T0 + 56 * Day);   // 31 days after the loss
            Assert.Equal(T0 + 56 * Day, w.Since[K], "new clock at day 56");
            Assert.False(w.Expired(T0 + 57 * Day), "not instantly expired");
        }

        [Test]
        public static void LockedUserStaysLockedUntilRenewWhateverHappensToMembership()
        {
            World w = new World();
            w.Observe(true, T0);
            Assert.True(w.Expired(T0 + 31 * Day), "locked at day 31");
            w.Observe(false, T0 + 31 * Day);
            Assert.True(w.Lost[K].Locked, "tombstone marked locked");
            w.Observe(false, T0 + 200 * Day);
            Assert.True(w.Lost.ContainsKey(K), "a locked tombstone is never pruned");
            w.Observe(true, T0 + 275 * Day);
            Assert.Equal(T0, w.Since[K], "re-added long after: no new clock");
            Assert.True(w.Expired(T0 + 276 * Day), "still locked");
        }

        [Test]
        public static void DeletingTheRuleDropsItsRecordsEvenWhenLocked()
        {
            World w = new World();
            w.Observe(true, T0);
            w.Observe(false, T0 + 31 * Day);
            Assert.True(w.Lost[K].Locked, "locked");
            w.Window = 0;   // the rule is deleted from the policy (an audited policy.set)
            w.Observe(false, T0 + 32 * Day);
            Assert.False(w.Lost.ContainsKey(K) || w.Since.ContainsKey(K), "records dropped with the rule");
            w.Window = 30;  // re-created later
            w.Observe(true, T0 + 33 * Day);
            Assert.Equal(T0 + 33 * Day, w.Since[K], "a re-created rule starts a new clock");
            World v = new World();
            v.Observe(true, T0);
            v.Window = 0;
            v.Observe(false, T0 + 1 * Day);
            Assert.False(v.Lost.ContainsKey(K) || v.Since.ContainsKey(K), "an active grant of a deleted rule leaves no tombstone");
        }

        [Test]
        public static void PolicyCountsFromLaterOfLastUseAndEligibleSince()
        {
            Policy p = Policy.Parse(PolicyTests.Sample.Replace("\"name\": \"staff-windows\",", "\"name\": \"staff-windows\", \"expireUnusedDays\": 30,"));
            Func<DateTime> saved = Clock.Now;
            try
            {
                DateTime t0 = new DateTime(2026, 12, 1, 12, 0, 0, DateTimeKind.Utc);
                long u0 = new DateTimeOffset(t0).ToUnixTimeSeconds();
                Subject s = new Subject("alice", p.GroupsOf("alice", null));
                s.LastUsed = new Dictionary<string, long>();
                s.EligibleSince = new Dictionary<string, long>();
                s.EligibleSince["staff-windows"] = u0;
                Clock.Now = delegate { return t0.AddDays(29); };
                Assert.True(p.Evaluate(s, "rdp-office").Allowed, "day 29 ok");
                Clock.Now = delegate { return t0.AddDays(31); };
                Decision d = p.Evaluate(s, "rdp-office");
                Assert.False(d.Allowed, "never used, day 31: expired");
                Assert.True(d.Hint.Contains("access renew"), d.Hint);
                s.LastUsed["staff-windows"] = u0 + 20 * Day;
                Assert.True(p.Evaluate(s, "rdp-office").Allowed, "used at day 20: counts from the use");
                s.EligibleSince.Clear(); s.LastUsed.Clear();
                Assert.True(p.Evaluate(s, "rdp-office").Allowed, "not recorded by the server yet: no expiry (and no clock started by this evaluation)");
                Assert.Equal(0, s.EligibleSince.Count, "evaluation never writes a clock");
            }
            finally { Clock.Now = saved; }
        }

        [Test]
        public static void EligibleKeysCoverGroupMembersWhoNeverEnrolled()
        {
            Policy p = Policy.Parse(PolicyTests.Sample.Replace("\"name\": \"staff-windows\",", "\"name\": \"staff-windows\", \"expireUnusedDays\": 30,"));
            HashSet<string> k = p.EligibleKeys("t", new string[] { "alice", "ann", "nina" }, delegate (string u) { return new string[0]; });
            Assert.Equal(1, k.Count, "only rules with expireUnusedDays: " + string.Join(",", k));
            Assert.True(k.Contains("t|alice|staff-windows"), "alice via group staff");
        }
    }
}
