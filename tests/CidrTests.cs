// SPDX-License-Identifier: Apache-2.0
// T1 subnet resources: strict IP:port parsing, port lists, and the connector's own allow-list decision.
using System;
using System.Collections.Generic;
using System.Net;
using Keyway.Core;

namespace Keyway.Tests
{
    public static class CidrTests
    {
        [Test]
        public static void TargetsAreIpLiteralsOnly()
        {
            IPAddress ip; int port;
            Assert.True(Cidr.TryTarget("10.0.4.7:22", out ip, out port) && port == 22, "v4");
            Assert.True(Cidr.TryTarget("[fd00:1::5]:443", out ip, out port) && ip.ToString() == "fd00:1::5", "bracketed v6");
            Assert.True(Cidr.TryTarget("[::ffff:10.0.4.7]:22", out ip, out port) && ip.ToString() == "10.0.4.7", "mapped v4 normalised");
            Assert.False(Cidr.TryTarget("db.internal:5432", out ip, out port), "hostname refused");
            Assert.False(Cidr.TryTarget("fd00::5:443", out ip, out port), "unbracketed v6 refused");
            Assert.False(Cidr.TryTarget("[fe80::1%eth0]:22", out ip, out port), "zone id refused");
            Assert.False(Cidr.TryTarget("10.0.4.7:0", out ip, out port) || Cidr.TryTarget("10.0.4.7:70000", out ip, out port), "bad ports");
        }

        [Test]
        public static void PortLists()
        {
            Assert.True(Cidr.ValidPorts("22,443,8000-8100") && Cidr.ValidPorts("22+443"), "valid");
            Assert.False(Cidr.ValidPorts("") || Cidr.ValidPorts("0") || Cidr.ValidPorts("90-80") || Cidr.ValidPorts("ssh"), "invalid");
            Assert.True(Cidr.PortIn("22,8000-8100", 8050) && !Cidr.PortIn("22,8000-8100", 8101), "ranges");
        }

        [Test]
        public static void ConnectorDecidesFromItsOwnAllowList()
        {
            string why;
            List<string> allow = new List<string> { "*", "10.0.0.5:22", "cidr:10.0.4.0/24:22+443", "cidr:fd00:1::/64:443" };
            IPAddress[] own = { IPAddress.Parse("10.0.4.1") };
            Assert.True(Cidr.ConnectorAllows(allow, IPAddress.Parse("10.0.4.7"), 22, own, out why), "inside");
            Assert.False(Cidr.ConnectorAllows(allow, IPAddress.Parse("10.0.4.7"), 80, own, out why), "port not listed");
            Assert.False(Cidr.ConnectorAllows(allow, IPAddress.Parse("10.0.5.7"), 22, own, out why), "outside: \"*\" never covers a subnet session");
            Assert.False(Cidr.ConnectorAllows(allow, IPAddress.Parse("10.0.4.1"), 22, own, out why), "its own address refused");
            Assert.True(why.Contains("own address"), why);
            Assert.True(Cidr.ConnectorAllows(allow, IPAddress.Parse("::ffff:10.0.4.7"), 443, own, out why), "IPv4-mapped normalised");
            Assert.True(Cidr.ConnectorAllows(allow, IPAddress.Parse("fd00:1::9"), 443, own, out why), "v6");
            List<string> wide = new List<string> { "cidr:0.0.0.0/0:1-65535", "cidr:::/0:1-65535" };
            foreach (string s in new string[] { "127.0.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "::ffff:127.0.0.1" })
                Assert.False(Cidr.ConnectorAllows(wide, IPAddress.Parse(s), 22, null, out why), s + " refused even under a /0");
            wide.Add("cidr:127.0.0.1/32:8080");
            Assert.True(Cidr.ConnectorAllows(wide, IPAddress.Parse("127.0.0.1"), 8080, null, out why), "loopback allowed when named exactly");
            Assert.False(Cidr.ConnectorAllows(wide, IPAddress.Parse("127.0.0.1"), 8081, null, out why), "only that port");
        }

        [Test]
        public static void PolicyValidatesSubnetResources()
        {
            string ok = PolicyTests.Sample.Replace("\"db\":         { \"site\": \"cloud\", \"address\": \"10.1.0.9:5432\", \"protocol\": \"db\" },",
                                                   "\"db\":         { \"site\": \"cloud\", \"cidr\": \"10.1.0.0/24\", \"ports\": \"5432\", \"protocol\": \"db\" },");
            Assert.True(Policy.Parse(ok).Resources["db"].Cidr == "10.1.0.0/24", "cidr resource accepted");
            Assert.Throws<UserFacingException>(delegate { Policy.Parse(ok.Replace("\"ports\": \"5432\", ", "")); }, "cidr needs ports");
            Assert.Throws<UserFacingException>(delegate { Policy.Parse(ok.Replace("10.1.0.0/24", "10.1.0.0")); }, "cidr needs a prefix length");
            Assert.Throws<UserFacingException>(delegate { Policy.Parse(ok.Replace("\"cidr\": \"10.1.0.0/24\"", "\"cidr\": \"10.1.0.0/24\", \"address\": \"10.1.0.9:5432\"")); }, "not both");
        }
    }
}
