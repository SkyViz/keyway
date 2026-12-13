// SPDX-License-Identifier: Apache-2.0
// A1 `keyway up`: local-auth owner checks (both paths through the interface), the Linux /proc parser with recorded
// text, the PAC file. The proxy itself is exercised end to end in EndToEndTests (E22-E24).
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using Keyway.Core;
using Keyway.Node;

namespace Keyway.Tests
{
    public sealed class FakeOwner : ILocalOwnerCheck
    {
        public OwnerResult Result;
        public int Calls;
        public FakeOwner(OwnerResult r) { Result = r; }
        public string Name { get { return "fake owner check"; } }
        public OwnerResult Check(IPEndPoint client, IPEndPoint server, out string detail)
        {
            Calls++;
            detail = Result == OwnerResult.SameUser ? null : "fake " + Result;
            return Result;
        }
    }

    public static class LocalProxyTests
    {
        // Recorded from a Linux 6.x box: uid 1000 owns 127.0.0.1:41234 -> 127.0.0.1:1080 (row 1); row 2 is the
        // server side of the same connection (owned by uid 1000 too); row 3 is uid 1001 on another port.
        const string ProcTcp =
"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
"   0: 0100007F:0438 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 51001 1 0000000000000000 100 0 0 10 0\n" +
"   1: 0100007F:A112 0100007F:0438 01 00000000:00000000 00:00000000 00000000  1000        0 51002 1 0000000000000000 20 4 30 10 -1\n" +
"   2: 0100007F:0438 0100007F:A112 01 00000000:00000000 00:00000000 00000000  1000        0 51003 1 0000000000000000 20 4 30 10 -1\n" +
"   3: 0100007F:B000 0100007F:0438 01 00000000:00000000 00:00000000 00000000  1001        0 51004 1 0000000000000000 20 4 30 10 -1\n";
        const string ProcTcp6 =
"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
"   0: 00000000000000000000000001000000:C350 00000000000000000000000001000000:0438 01 00000000:00000000 00:00000000 00000000  1002        0 6001 1\n";

        [Test]
        public static void LinuxParserMatchesTheExactFourTuple()
        {
            IPEndPoint server = new IPEndPoint(IPAddress.Loopback, 1080);
            Assert.Equal(1000L, LinuxOwnerCheck.FindUid(ProcTcp, new IPEndPoint(IPAddress.Loopback, 0xA112), server), "client row, not the listener or server row");
            Assert.Equal(1001L, LinuxOwnerCheck.FindUid(ProcTcp, new IPEndPoint(IPAddress.Loopback, 0xB000), server), "other user");
            Assert.Equal(-1L, LinuxOwnerCheck.FindUid(ProcTcp, new IPEndPoint(IPAddress.Loopback, 0xC000), server), "unknown port");
            Assert.Equal(1002L, LinuxOwnerCheck.FindUid(ProcTcp6, new IPEndPoint(IPAddress.IPv6Loopback, 0xC350), new IPEndPoint(IPAddress.IPv6Loopback, 1080)), "::1 row");
            Assert.Equal(1000L, LinuxOwnerCheck.EffectiveUid("Name:\tbash\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n"), "effective uid");
        }

        [Test]
        public static void LinuxCheckFailsClosed()
        {
            LinuxOwnerCheck c = new LinuxOwnerCheck();
            c.ReadFile = delegate (string p) { if (p == "/proc/self/status") return "Uid:\t1000\t1000\t1000\t1000\n"; return ProcTcp; };
            IPEndPoint server = new IPEndPoint(IPAddress.Loopback, 1080);
            string d;
            Assert.Equal(OwnerResult.SameUser, c.Check(new IPEndPoint(IPAddress.Loopback, 0xA112), server, out d), "same uid");
            Assert.Equal(OwnerResult.OtherUser, c.Check(new IPEndPoint(IPAddress.Loopback, 0xB000), server, out d), "other uid");
            Assert.Equal(OwnerResult.Unknown, c.Check(new IPEndPoint(IPAddress.Loopback, 0xC000), server, out d), "not found = unknown");
            c.ReadFile = delegate (string p) { throw new UnauthorizedAccessException("denied"); };
            Assert.Equal(OwnerResult.Unknown, c.Check(new IPEndPoint(IPAddress.Loopback, 0xA112), server, out d), "read error = unknown");
            Assert.True(d.Contains("denied"), d);
        }

        [Test]
        public static void WindowsOwnerCheckSeesOurOwnSocket()
        {
            if (!OperatingSystem.IsWindows()) { Console.WriteLine("    (skipped: not Windows)"); return; }
            TcpListener l = new TcpListener(IPAddress.Loopback, 0); l.Start();
            TcpClient c = new TcpClient(); c.Connect(IPAddress.Loopback, ((IPEndPoint)l.LocalEndpoint).Port);
            TcpClient s = l.AcceptTcpClient();
            string d;
            OwnerResult r = new WindowsOwnerCheck().Check((IPEndPoint)s.Client.RemoteEndPoint, (IPEndPoint)s.Client.LocalEndPoint, out d);
            Assert.Equal(OwnerResult.SameUser, r, "our own connection: " + d);
            r = new WindowsOwnerCheck().Check(new IPEndPoint(IPAddress.Loopback, 1), (IPEndPoint)s.Client.LocalEndPoint, out d);
            Assert.Equal(OwnerResult.Unknown, r, "no such socket = unknown (refused)");
            c.Close(); s.Close(); l.Stop();
        }

        [Test]
        public static void PacSendsOnlyKeywayNamesToTheProxy()
        {
            string pac = LocalProxy.Pac(new string[] { "echo", "wiki" }, 1080);
            Assert.True(pac.Contains("\"echo\":1") && pac.Contains("\"wiki\":1"), "bare names listed");
            Assert.True(pac.Contains("dnsDomainIs(host, \".keyway\")"), ".keyway names");
            Assert.True(pac.Contains("return \"DIRECT\""), "everything else direct");
            Assert.True(pac.Contains("PROXY 127.0.0.1:1080") && pac.Contains("SOCKS5 127.0.0.1:1080"), "https via CONNECT, rest via SOCKS5");
            Assert.False(LocalProxy.Pac(new string[] { "a\"b" }, 1).Contains("a\"b"), "quotes cannot break out of the PAC string");
        }

        [Test]
        public static void SubnetChoiceIsLongestPrefixAndRefusesTies()
        {
            List<string[]> nets = new List<string[]> {
                new string[] { "office", "10.0.0.0/16", "22,443" },
                new string[] { "lab", "10.0.4.0/24", "22" },
                new string[] { "lab2", "10.0.4.0/24", "443" },
                new string[] { "branch-a", "192.168.1.0/24", "22" },
                new string[] { "branch-b", "192.168.1.0/24", "22" } };
            bool amb;
            Assert.Equal("lab", LocalProxy.PickSubnet(nets, IPAddress.Parse("10.0.4.9"), 22, out amb), "longest prefix wins");
            Assert.Equal("lab2", LocalProxy.PickSubnet(nets, IPAddress.Parse("10.0.4.9"), 443, out amb), "ports decide between equal prefixes");
            Assert.Equal("office", LocalProxy.PickSubnet(nets, IPAddress.Parse("::ffff:10.0.9.9"), 22, out amb), "mapped address, wider net");
            Assert.True(LocalProxy.PickSubnet(nets, IPAddress.Parse("192.168.1.5"), 22, out amb) == null && amb, "a tie between two sites is refused");
            Assert.True(LocalProxy.PickSubnet(nets, IPAddress.Parse("172.16.0.1"), 22, out amb) == null && !amb, "no match");
        }

        [Test]
        public static void NoAuthModeIsNeverImplicit()
        {
            Assert.Throws<UserFacingException>(delegate { new LocalProxy(null, 0, null, null, false, null); }, "no owner check and no secret: refuses to start");
        }
    }
}
