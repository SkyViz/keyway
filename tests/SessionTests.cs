// SPDX-License-Identifier: Apache-2.0
// A10 kill switch: reconcile after reconnect (fake clock), revoked exit code, service definitions that do not
// restart a revoked node.
using System;
using System.IO;
using System.Text.Json.Nodes;
using Keyway.Core;
using Keyway.Node;
using Keyway.Server;

namespace Keyway.Tests
{
    public static class SessionTests
    {
        static JsonObject Rep(string sid, string client, long maxUntil)
        {
            JsonObject o = new JsonObject(); o["sid"] = sid; o["client"] = client; o["user"] = "u"; o["resource"] = "r"; o["maxUntil"] = maxUntil;
            return o;
        }

        [Test]
        public static void ReconcileKillsOrphansAndKeepsTheRest()
        {
            SessionRegistry r = new SessionRegistry();
            long now = 1000000;
            LiveSession a = new LiveSession(); a.Sid = "s-killed"; a.Tenant = "t"; a.ConnectorId = "c1"; a.Started = now - 50;
            r.Issued(a);
            r.MarkKilled("s-killed", now - 10);   // killed while the connector was offline
            JsonArray rep = new JsonArray();
            rep.Add(Rep("s-killed", "good", now + 100));
            rep.Add(Rep("s-revoked", "bad", now + 100));
            rep.Add(Rep("s-old", "good", now - 1));
            rep.Add(Rep("s-ok", "good", now + 100));
            rep.Add(Rep("s-glass", "good", 0));
            var kill = r.Reconcile("c1", "t", rep, delegate (string fp) { return fp == "good"; }, now);
            Assert.Equal(3, kill.Count, "three to kill");
            Assert.True(kill["s-killed"].Contains("while the connector was away"), kill["s-killed"]);
            Assert.True(kill["s-revoked"].Contains("revoked"), kill["s-revoked"]);
            Assert.True(kill["s-old"].Contains("maximum session time"), kill["s-old"]);
            var live = r.List("t", now);
            Assert.Equal(2, live.Count, "s-ok and s-glass re-registered after a server restart or reconnect");
            Assert.True(r.IsKilled("s-revoked"), "reconcile kills are remembered");
            LiveSession s;
            Assert.False(r.Started("c1", "t", Rep("s-revoked", "good", now + 100), now, out s), "a killed sid can't be restarted");
        }

        [Test]
        public static void ConnectorCanOnlyConfirmOrEndItsOwnSessions()
        {
            SessionRegistry r = new SessionRegistry();
            LiveSession a = new LiveSession(); a.Sid = "s1"; a.Tenant = "t"; a.ConnectorId = "c1"; a.Started = 10;
            r.Issued(a);
            LiveSession s;
            Assert.False(r.Started("c2", "t", Rep("s1", "x", 0), 11, out s), "another connector can't claim it");
            r.Ended("s1", "c2");
            Assert.Equal(1, r.List("t", 11).Count, "another connector can't end it");
            Assert.True(r.Started("c1", "t", Rep("s1", "x", 0), 11, out s) && s.Confirmed, "its own connector confirms it");
            r.Ended("s1", "c1");
            Assert.Equal(0, r.List("t", 11).Count, "ended");
            LiveSession b = new LiveSession(); b.Sid = "s2"; b.Tenant = "t"; b.ConnectorId = "c1"; b.Started = 0;
            r.Issued(b);
            Assert.Equal(0, r.List("t", SessionRegistry.IssuedTtlSeconds + 1).Count, "issued but never started: dropped after the TTL");
        }

        [Test]
        public static void RevokedNodeExitsWithCode3AndDoesNotStart()
        {
            string home = TestDir.New("revoked");
            File.WriteAllText(NodeCli.RevokedMarker(home), "test");
            bool started = false;
            int code = NodeCli.RunLoop("keyway-test", new Args(new string[] { "run" }), home, delegate { started = true; }, delegate { });
            Assert.Equal(3, code, "exit code 3");
            Assert.False(started, "a revoked node never connects again");
            Environment.SetEnvironmentVariable("KEYWAY_REVOKED_EXIT", "0");
            try { Assert.Equal(0, NodeCli.RunLoop("keyway-test", new Args(new string[] { "run" }), home, delegate { started = true; }, delegate { }), "launchd variant exits 0"); }
            finally { Environment.SetEnvironmentVariable("KEYWAY_REVOKED_EXIT", null); }
        }

        [Test]
        public static void ServiceDefinitionsDoNotRestartARevokedNode()
        {
            ServiceSpec s = new ServiceSpec();
            s.Name = "keyway-connector"; s.Description = "d"; s.Command = "/opt/keyway/keyway-connector"; s.Args = "run"; s.Home = "/var/lib/keyway/connector";
            Assert.True(Service.Render("systemd", s).Contains("RestartPreventExitStatus=3"), "systemd");
            Assert.True(Service.Render("openrc", s).Contains("respawn_max=3"), "openrc gives up");
            string plist = Service.Render("launchd", s);
            Assert.True(plist.Contains("<key>SuccessfulExit</key><false/>") && plist.Contains("KEYWAY_REVOKED_EXIT"), "launchd");
        }
    }
}
