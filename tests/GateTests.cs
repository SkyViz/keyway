// SPDX-License-Identifier: Apache-2.0
// A19 admission gate: fake-clock unit tests and real-socket tests (slow-loris deadline, per-address cap).
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using Keyway.Core;

namespace Keyway.Tests
{
    public static class GateTests
    {
        static AcceptGate Gate(GateSettings s, long[] clock)
        {
            AcceptGate g = new AcceptGate("test", s);
            g.NowMs = delegate { return clock[0]; };
            return g;
        }

        [Test]
        public static void TokenBucketRefillsWithTime()
        {
            GateSettings s = new GateSettings(); s.RatePerSecond = 2; s.Burst = 3; s.PerIpHandshakes = 100;
            long[] now = { 1000 };
            AcceptGate g = Gate(s, now);
            IPAddress a = IPAddress.Parse("198.51.100.7");
            string why;
            for (int i = 0; i < 3; i++) { AcceptGate.Lease l = g.TryEnter(a, out why); Assert.True(l != null, "burst " + i); l.Done(); }
            Assert.True(g.TryEnter(a, out why) == null, "4th in the same instant is refused");
            Assert.True(why.Contains("too many new connections"), why);
            Assert.True(g.TryEnter(IPAddress.Parse("198.51.100.8"), out why) != null, "another address is unaffected");
            now[0] += 500;   // 2/s for 0.5 s = 1 token
            AcceptGate.Lease ok = g.TryEnter(a, out why);
            Assert.True(ok != null, "one token after 500 ms");
            ok.Done();
            Assert.Equal(1L, g.RefusedRate, "rate refusals counted");
        }

        [Test]
        public static void InFlightCapsCountHandshakesNotSessions()
        {
            GateSettings s = new GateSettings(); s.RatePerSecond = 1000; s.Burst = 1000; s.PerIpHandshakes = 2; s.GlobalHandshakes = 3;
            long[] now = { 0 };
            AcceptGate g = Gate(s, now);
            IPAddress a = IPAddress.Parse("203.0.113.1"), b = IPAddress.Parse("203.0.113.2");
            string why;
            AcceptGate.Lease a1 = g.TryEnter(a, out why), a2 = g.TryEnter(a, out why);
            Assert.True(a1 != null && a2 != null, "two in flight from a");
            Assert.True(g.TryEnter(a, out why) == null && why.Contains("handshakes from your address"), "per-address cap");
            a1.Done();   // authenticated: becomes a session, no longer counted
            AcceptGate.Lease a3 = g.TryEnter(a, out why);
            Assert.True(a3 != null, "a slot frees when a handshake completes");
            AcceptGate.Lease b1 = g.TryEnter(b, out why);
            Assert.True(b1 != null, "global 3 = a2, a3, b1");
            Assert.True(g.TryEnter(IPAddress.Parse("203.0.113.3"), out why) == null && why == "server busy", "global cap");
            a2.Dispose(); a3.Done(); b1.Done();
            a2.Done();   // double release is harmless
            Assert.Equal(0, g.InFlight, "all released exactly once");
        }

        [Test]
        public static void ExemptSkipsPerAddressLimitsButNotGlobalCap()
        {
            GateSettings s = new GateSettings(); s.RatePerSecond = 0.001; s.Burst = 1; s.PerIpHandshakes = 1; s.GlobalHandshakes = 4;
            s.Exempt.Add("10.0.0.0/8");
            long[] now = { 0 };
            AcceptGate g = Gate(s, now);
            string why;
            List<AcceptGate.Lease> held = new List<AcceptGate.Lease>();
            for (int i = 0; i < 4; i++) { AcceptGate.Lease l = g.TryEnter(IPAddress.Parse("10.1.2.3"), out why); Assert.True(l != null, "exempt " + i); held.Add(l); }
            Assert.True(g.TryEnter(IPAddress.Parse("10.1.2.3"), out why) == null && why == "server busy", "exempt still counts against the global cap");
            foreach (AcceptGate.Lease l in held) l.Done();
            Assert.True(g.TryEnter(IPAddress.Parse("::ffff:10.9.9.9"), out why) != null, "IPv4-mapped exempt address matches");
        }

        [Test]
        public static void Ipv6IsKeyedBySlash64()
        {
            Assert.Equal(AcceptGate.KeyFor(IPAddress.Parse("2001:db8:1:2:aaaa::1")), AcceptGate.KeyFor(IPAddress.Parse("2001:db8:1:2:bbbb::9")), "same /64");
            Assert.False(AcceptGate.KeyFor(IPAddress.Parse("2001:db8:1:2::1")) == AcceptGate.KeyFor(IPAddress.Parse("2001:db8:1:3::1")), "different /64");
            Assert.Equal("192.0.2.1", AcceptGate.KeyFor(IPAddress.Parse("::ffff:192.0.2.1")), "mapped IPv4 keyed as IPv4");
            Assert.Throws<UserFacingException>(delegate { GateSettings s = new GateSettings(); s.Exempt.Add("not-an-ip"); new AcceptGate("x", s); }, "bad exemption refused");
        }

        [Test]
        public static void ReconnectBackoffIsJittered()
        {
            HashSet<int> seen = new HashSet<int>();
            for (int i = 0; i < 200; i++)
            {
                int ms = Backoff.JitterMs(8);
                Assert.True(ms >= 4000 && ms <= 8000, "within [backoff/2, backoff]: " + ms);
                seen.Add(ms);
            }
            Assert.True(seen.Count > 50, "values spread out");
        }

        static bool ClosedSoon(TcpClient c, int ms)
        {
            c.ReceiveTimeout = ms;
            try { return c.GetStream().Read(new byte[1], 0, 1) <= 0; }
            catch (System.IO.IOException e) { SocketException se = e.InnerException as SocketException; return se == null || se.SocketErrorCode != SocketError.TimedOut; }
        }

        [Test]
        public static void SlowLorisIsClosedAtTheDeadlineAndExcessAtOnce()
        {
            GateSettings s = new GateSettings(); s.PerIpHandshakes = 2; s.HandshakeMs = 600;
            AcceptGate g = new AcceptGate("test", s);
            TcpListener l = new TcpListener(IPAddress.Loopback, 0); l.Start();
            int port = ((IPEndPoint)l.LocalEndpoint).Port;
            List<TcpClient> server = new List<TcpClient>();
            Thread t = new Thread(delegate ()
            {
                for (int i = 0; i < 3; i++) { TcpClient c = l.AcceptTcpClient(); if (g.Admit(c) != null) lock (server) server.Add(c); }
            });
            t.IsBackground = true; t.Start();
            TcpClient c1 = new TcpClient(), c2 = new TcpClient(), c3 = new TcpClient();
            c1.Connect(IPAddress.Loopback, port); c2.Connect(IPAddress.Loopback, port);
            Thread.Sleep(200);
            // The gate may reset the third connection before Connect returns (seen on the Linux CI runner): that is the
            // same refusal, only earlier, so it counts as closed at once.
            bool resetDuringConnect = false;
            try { c3.Connect(IPAddress.Loopback, port); } catch (SocketException) { resetDuringConnect = true; }
            Assert.True(resetDuringConnect || ClosedSoon(c3, 1000), "third handshake from the same address closed at once");
            DateTime start = DateTime.UtcNow;
            Assert.True(ClosedSoon(c1, 3000), "idle (slow-loris) connection closed by the deadline");
            Assert.True((DateTime.UtcNow - start).TotalMilliseconds < 2500, "closed near the 600 ms deadline");
            Thread.Sleep(100);
            Assert.Equal(2L, g.TimedOut, "both idle handshakes timed out");
            Assert.Equal(0, g.InFlight, "slots released");
            l.Stop(); c1.Close(); c2.Close(); c3.Close();
        }
    }
}
