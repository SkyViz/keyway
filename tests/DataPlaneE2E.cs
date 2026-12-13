// SPDX-License-Identifier: Apache-2.0
// B2 end-to-end on 127.0.0.1 with its own server: WebSocket and HTTP-proxy transports (F4), device sharing (A4),
// site-to-site (A5), exit nodes (A6), publishing (A13), split DNS (A23), offline grants (F64), and the connector-side
// subnet check (the ticket "kind" bug). Tests run in name order and share one environment.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;
using Keyway.Node;
using Keyway.Server;

namespace Keyway.Tests
{
    public static class DataPlaneE2E
    {
        static KeywayServer srv;
        static int echoPort, wsPort;
        static string server, echoAddr;
        static NodeHome officeHome, parisHome, alice, bob, carol;
        static Connector office, paris;
        static Client ac;

        static JsonNode Admin(string m, JsonObject p) { return srv.AdminRpc("default", "test-admin", true, m, p ?? new JsonObject()); }
        static string Token(string kind, string who)
        {
            JsonObject p = new JsonObject(); p["kind"] = kind;
            if (kind == "user") p["user"] = who; else p["site"] = who;
            return (string)Admin("token.create", p)["token"];
        }
        static int FreePort() { TcpListener l = new TcpListener(IPAddress.Loopback, 0); l.Start(); int p = ((IPEndPoint)l.LocalEndpoint).Port; l.Stop(); return p; }

        static string RoundTrip(Stream s, string msg)
        {
            byte[] m = Bin.Utf8(msg);
            s.Write(m, 0, m.Length); s.Flush();
            byte[] buf = new byte[m.Length]; int got = 0;
            while (got < m.Length) { int n = s.Read(buf, got, buf.Length - got); if (n <= 0) break; got += n; }
            return Bin.Str(Bin.Slice(buf, 0, got));
        }

        static string Echo(Client c, string resource, string target, out string route)
        {
            JsonObject info;
            using (Stream s = c.Connect(resource, target, out route, out info)) return RoundTrip(s, "ping-" + resource);
        }

        static string Echo(Client c, string resource) { string r; return Echo(c, resource, null, out r); }

        static void WaitFor(Func<bool> c, string what) { for (int i = 0; i < 200; i++) { if (c()) return; Thread.Sleep(50); } throw new Exception("timed out waiting for " + what); }

        static bool Audited(string action, Func<JsonObject, bool> match)
        {
            return Admin("audit.list", null).AsArray().Any(x => (string)x["action"] == action && match((JsonObject)x));
        }

        [Test]
        public static void D01_Setup()
        {
            TcpListener l = new TcpListener(IPAddress.Loopback, 0); l.Start(); echoPort = ((IPEndPoint)l.LocalEndpoint).Port;
            echoAddr = "127.0.0.1:" + echoPort;
            Thread et = new Thread(delegate () { while (true) { TcpClient c = l.AcceptTcpClient(); ThreadPool.QueueUserWorkItem(delegate { using (c) { NetworkStream s = c.GetStream(); byte[] b = new byte[4096]; int n; try { while ((n = s.Read(b, 0, b.Length)) > 0) s.Write(b, 0, n); } catch (Exception) { } } }); } });
            et.IsBackground = true; et.Start();
            string data = TestDir.New("dpsrv");
            wsPort = FreePort();
            ServerConfig cfg = new ServerConfig();
            cfg.Listen = "127.0.0.1:0"; cfg.RelayListen = "127.0.0.1:0"; cfg.ConsoleListen = "127.0.0.1:0"; cfg.MonitorSeconds = 3600;
            cfg.WsListen = "127.0.0.1:" + wsPort;
            cfg.PublicRelay = "ws://127.0.0.1:" + wsPort + "/relay";   // relay traffic goes through the WebSocket front door
            KeywayServer.Init(data, cfg);
            srv = new KeywayServer(data);
            srv.Start();
            Assert.Equal(wsPort, srv.WsPort, "WebSocket front door on loopback");
            server = "127.0.0.1:" + srv.ControlPort;
            string pol = @"{
  ""version"": 1,
  ""groups"": { ""staff"": { ""users"": [""alice""] }, ""others"": { ""users"": [""bob"", ""carol""] } },
  ""sites"": { ""office"": {}, ""paris"": {} },
  ""resources"": {
    ""echo"":       { ""site"": ""office"", ""address"": """ + echoAddr + @""", ""protocol"": ""tcp"" },
    ""mfa-echo"":   { ""site"": ""office"", ""address"": """ + echoAddr + @""", ""protocol"": ""tcp"" },
    ""lan"":        { ""site"": ""office"", ""cidr"": ""127.0.0.0/8"", ""ports"": """ + echoPort + @""", ""protocol"": ""tcp"" },
    ""paris-echo"": { ""site"": ""paris"", ""address"": """ + echoAddr + @""", ""protocol"": ""tcp"" },
    ""web"":        { ""site"": ""office"", ""address"": """ + echoAddr + @""", ""protocol"": ""https"", ""public"": true },
    ""web2"":       { ""site"": ""office"", ""address"": """ + echoAddr + @""", ""protocol"": ""https"", ""public"": true }
  },
  ""rules"": [
    { ""name"": ""staff-echo"", ""who"": [""group:staff""], ""to"": [""resource:echo"", ""resource:lan"", ""resource:paris-echo""] },
    { ""name"": ""staff-mfa"", ""who"": [""group:staff""], ""to"": [""resource:mfa-echo""], ""require"": { ""mfaWithinMinutes"": 60 } },
    { ""name"": ""others-star"", ""who"": [""group:others""], ""to"": [""*""] },
    { ""name"": ""bob-share"", ""who"": [""group:staff""], ""to"": [""share:bob/dev""] },
    { ""name"": ""exit"", ""who"": [""group:staff""], ""to"": [""exit:office-gw""] },
    { ""name"": ""office-to-paris"", ""who"": [""site:office""], ""to"": [""resource:paris-echo""] }
  ],
  ""routing"": { ""preferDirect"": true },
  ""devices"": { ""offlineHours"": 2 }
}";
            JsonObject p = new JsonObject(); p["json"] = pol; Admin("policy.set", p);
            officeHome = NodeHome.Enroll(TestDir.New("dpoffice"), server, Token("connector", "office"), "connector", "office-gw");
            parisHome = NodeHome.Enroll(TestDir.New("dpparis"), server, Token("connector", "paris"), "connector", "paris-gw");
            office = new Connector(officeHome);
            office.DirectListen = "127.0.0.1:0";
            office.AllowTargets = new List<string> { echoAddr, "cidr:127.0.0.1/32:" + echoPort, "*" };
            office.Exit = true;
            office.Publish["web"] = "127.0.0.1:0";
            office.Publish["web2"] = "0.0.0.0:0";   // not without PublishPublic (C2)
            office.Publish["echo"] = "127.0.0.1:0"; // not a public resource: the control plane refuses
            using (RSA k = RSA.Create(2048))
            {
                CertificateRequest cr = new CertificateRequest("CN=web.example.test", k, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                using (X509Certificate2 c = cr.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1)))
                    office.PublishCert = X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pkcs12), null);
            }
            office.Start();
            paris = new Connector(parisHome);   // no direct path: sessions to paris use the relay, i.e. the WebSocket front door
            paris.Start();
            alice = NodeHome.Enroll(TestDir.New("dpalice"), server, Token("user", "alice"), "user", "alice-pc");
            bob = NodeHome.Enroll(TestDir.New("dpbob"), server, Token("user", "bob"), "user", "bob-pc");
            carol = NodeHome.Enroll(TestDir.New("dpcarol"), server, Token("user", "carol"), "user", "carol-pc");
            ac = new Client(alice);
            WaitFor(delegate { return ((JsonArray)Admin("nodes.list", null)).Count(x => (bool)x["online"] && (string)x["kind"] == "connector") == 2; }, "connectors online");
            Assert.Equal("ping-echo", Echo(ac, "echo"), "baseline");
        }

        [Test]
        public static void D02_WebSocketTransport()
        {
            string ws = "ws://127.0.0.1:" + wsPort + "/control";
            NodeHome h = NodeHome.Enroll(TestDir.New("dpws"), "127.0.0.1:1," + ws, Token("user", "alice"), "user", "alice-ws");   // first address is dead: falls back
            using (Client c = new Client(h))
            {
                string route;
                Assert.Equal("ping-paris-echo", Echo(c, "paris-echo", null, out route), "session through ws control and ws relay");
                Assert.True(route.StartsWith("relay"), "relay route: " + route);
            }
            Assert.True(Audited("enroll", x => true), "enrollment over WebSocket is a normal enrollment");
            // The front door only bridges /control and /relay.
            using (TcpClient t = new TcpClient()) { t.Connect(IPAddress.Loopback, wsPort); NetworkStream s = t.GetStream(); byte[] req = Bin.Utf8("GET /other HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"); s.Write(req, 0, req.Length); s.ReadTimeout = 5000; int b; try { b = s.ReadByte(); } catch (IOException) { b = -1; } Assert.True(b <= 0 || b == 'H', "unknown path: no bridge"); }
            Assert.Throws<UserFacingException>(delegate { new WsBridge("0.0.0.0:0", false, null, delegate (string x) { return null; }); }, "C2: no public bind without --ws-public");
        }

        [Test]
        public static void D03_HttpConnectProxy()
        {
            int seen = 0; bool refuse = false;
            TcpListener pl = new TcpListener(IPAddress.Loopback, 0); pl.Start();
            Thread pt = new Thread(delegate ()
            {
                while (true)
                {
                    TcpClient c; try { c = pl.AcceptTcpClient(); } catch (Exception) { return; }
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        try
                        {
                            NetworkStream s = c.GetStream(); StreamReader r = new StreamReader(s);
                            string line = r.ReadLine(); while (r.ReadLine().Length > 0) { }
                            Interlocked.Increment(ref seen);
                            string target = line.Split(' ')[1];
                            if (refuse) { byte[] no = Bin.Utf8("HTTP/1.1 403 Forbidden\r\n\r\n"); s.Write(no, 0, no.Length); c.Close(); return; }
                            string th; int tp; Wire.SplitHostPort(target, out th, out tp);
                            TcpClient up = new TcpClient(); up.Connect(th, tp);
                            byte[] ok = Bin.Utf8("HTTP/1.1 200 Connection established\r\n\r\n"); s.Write(ok, 0, ok.Length);
                            Pipe.Run(s, up.GetStream(), null);
                        }
                        catch (Exception) { c.Close(); }
                    });
                }
            });
            pt.IsBackground = true; pt.Start();
            string saved = Environment.GetEnvironmentVariable("KEYWAY_PROXY");
            try
            {
                Environment.SetEnvironmentVariable("KEYWAY_PROXY", "http://127.0.0.1:" + ((IPEndPoint)pl.LocalEndpoint).Port);
                using (Client c = new Client(alice)) Assert.Equal("alice", (string)c.Call("whoami", null)["user"], "control through the HTTP CONNECT proxy");
                Assert.True(seen >= 1, "the proxy carried it");
                refuse = true;
                using (Client c = new Client(alice))
                {
                    UserFacingException e = Assert.Throws<UserFacingException>(delegate { c.Call("whoami", null); }, "proxy refusal");
                    Assert.True(e.Message.Contains("proxy"), "says the proxy refused: " + e.Message);
                }
            }
            finally { Environment.SetEnvironmentVariable("KEYWAY_PROXY", saved); pl.Stop(); }
        }

        [Test]
        public static void D04_DeviceSharing()
        {
            Connector share = new Connector(bob);
            share.Shares = new Dictionary<string, string>(); share.Shares["dev"] = echoAddr;
            share.Start();
            try
            {
                WaitFor(delegate { return Audited("share.online", x => (string)x["target"] == "bob"); }, "share online");
                Assert.Equal("ping-share:bob/dev", Echo(ac, "share:bob/dev"), "alice reaches bob's share (rule share:bob/dev)");
                using (Client cc = new Client(carol))
                {
                    UserFacingException e = Assert.Throws<UserFacingException>(delegate { Echo(cc, "share:bob/dev"); }, "a '*' rule never covers shares");
                    Assert.True(e.Message.Contains("share"), e.Message);
                    Assert.Equal("ping-echo", Echo(cc, "echo"), "but '*' still covers resources");
                }
                using (Client bc = new Client(bob)) Assert.Equal("ping-share:bob/dev", Echo(bc, "share:bob/dev"), "the owner always reaches their own share");
                Assert.Throws<UserFacingException>(delegate { Echo(ac, "share:bob/other"); }, "unknown share");
                LocalProxy lp = new LocalProxy(ac, 0, null, null, true, delegate (string m) { });
                string why;
                Assert.Equal("share:bob/dev", lp.Resolve("dev.bob.share.keyway", out why), "NAME.USER.share.keyway");
                lp.Dispose();
            }
            finally { share.Dispose(); }
            Connector bad = new Connector(bob);
            bad.Shares = new Dictionary<string, string>(); bad.Shares["lan"] = "10.1.2.3:80";
            bad.Start();
            try
            {
                Thread.Sleep(1500);
                Assert.Throws<UserFacingException>(delegate { Echo(ac, "share:bob/lan"); }, "shares must point at the device itself");
            }
            finally { bad.Dispose(); }
        }

        static void SocksConnect(Stream s, IPAddress ip, int port)
        {
            s.Write(new byte[] { 5, 1, 0 }, 0, 3);
            byte[] r = new byte[2]; s.ReadExactly(r, 0, 2);
            byte[] req = new byte[10]; req[0] = 5; req[1] = 1; req[3] = 1; Buffer.BlockCopy(ip.GetAddressBytes(), 0, req, 4, 4); req[8] = (byte)(port >> 8); req[9] = (byte)port;
            s.Write(req, 0, req.Length);
            byte[] rep = new byte[10]; s.ReadExactly(rep, 0, 10);
            if (rep[1] != 0) throw new IOException("SOCKS reply " + rep[1]);
        }

        [Test]
        public static void D05_ExitNode()
        {
            string route;
            UserFacingException e = Assert.Throws<UserFacingException>(delegate { Echo(ac, "exit:office-gw", echoAddr, out route); }, "C4: loopback refused at the exit");
            Assert.True(e.Message.Contains("private or local"), e.Message);
            e = Assert.Throws<UserFacingException>(delegate { Echo(ac, "exit:office-gw", "localhost:" + echoPort, out route); }, "names are resolved at the exit and refused too");
            Assert.True(e.Message.Contains("localhost"), e.Message);
            Thread.Sleep(300);
            Assert.True(Audited("session.end", x => (string)x["result"] == "denied" && x["details"] != null && (string)x["details"]["exitTo"] == "localhost:" + echoPort),
                "VM test: a refusal at the exit is in the signed audit log with its destination");
            using (Client cc = new Client(carol)) Assert.Throws<UserFacingException>(delegate { Echo(cc, "exit:office-gw", "203.0.113.9:80", out route); }, "'*' never covers exit nodes");
            Assert.Throws<UserFacingException>(delegate { Echo(ac, "exit:office-gw", "bad target", out route); }, "HOST:PORT required");
            office.ExitAllowPrivate.Add("127.0.0.1/32");
            try
            {
                Assert.Equal("ping-exit:office-gw", Echo(ac, "exit:office-gw", echoAddr, out route), "allow-listed private range works");
                Assert.True(Audited("connect", x => x["details"] != null && (string)x["details"]["exitTo"] == echoAddr), "one audit entry naming the destination");
                using (LocalProxy lp = new LocalProxy(ac, 0, null, null, true, delegate (string m) { }))
                {
                    lp.ExitNode = "office-gw";
                    using (TcpClient t = new TcpClient())
                    {
                        t.Connect(IPAddress.Loopback, lp.Port);
                        NetworkStream s = t.GetStream();
                        SocksConnect(s, IPAddress.Loopback, echoPort);
                        Assert.Equal("via-socks", RoundTrip(s, "via-socks"), "keyway up --exit-node sends other destinations through the exit");
                    }
                }
            }
            finally { office.ExitAllowPrivate.Clear(); }
            office.ExitBlock.Add("example.org");
            try
            {
                e = Assert.Throws<UserFacingException>(delegate { Echo(ac, "exit:office-gw", "ads.Example.org:80", out route); }, "F8: blocked domain refused at the exit");
                Assert.True(e.Message.Contains("domain filter"), e.Message);
                Assert.False(Connector.ExitBlocked(new string[] { "example.org" }, "notexample.org"), "suffix match is on a label boundary");
                string bl = Path.Combine(TestDir.New("block"), "hosts"); File.WriteAllText(bl, "# list\n0.0.0.0 tracker.example.net\nads.example.com # inline\n127.0.0.1 localhost\n");
                List<string> l = Connector.LoadBlocklist(bl);
                Assert.True(l.Count == 2 && l.Contains("tracker.example.net") && l.Contains("ads.example.com"), "hosts-file and plain formats");
            }
            finally { office.ExitBlock.Clear(); }
        }

        [Test]
        public static void D06_SiteToSite()
        {
            Client site = new Client(officeHome); site.ControlPurpose = "site";
            try
            {
                Assert.Equal("ping-paris-echo", Echo(site, "paris-echo"), "office connector reaches the paris resource (who: site:office)");
                Assert.Throws<UserFacingException>(delegate { Echo(site, "echo"); }, "a site only gets what site: rules give it");
                AcceptGate g = new AcceptGate("forward", GateSettings.FromEnvironment());
                TcpListener f = site.Forward("paris-echo", IPAddress.Loopback, 0, g, delegate (string m) { });
                try
                {
                    using (TcpClient t = new TcpClient())
                    {
                        t.Connect(IPAddress.Loopback, ((IPEndPoint)f.LocalEndpoint).Port);
                        Assert.Equal("lan-host", RoundTrip(t.GetStream(), "lan-host"), "a host at the office uses the forward");
                    }
                }
                finally { f.Stop(); }
                Assert.True(Audited("connect", x => (string)x["actor"] == "?@office-gw" || ((string)x["target"] == "paris-echo" && ((string)x["actor"]).Contains("office-gw"))), "site-to-site sessions are audited");
            }
            finally { site.Dispose(); }
            using (Client c = new Client(officeHome))
                Assert.Throws<UserFacingException>(delegate { c.Call("whoami", null); }, "a connector key is not a device");
        }

        [Test]
        public static void D07_SplitDns()
        {
            ILocalOwnerCheck oc = OwnerChecks.ForThisOs();
            if (oc == null) { Assert.Throws<UserFacingException>(delegate { new SplitDns(ac, "127.0.0.1:0", null, null); }, "no owner check: refuses to start"); return; }
            Assert.Throws<UserFacingException>(delegate { new SplitDns(ac, "0.0.0.0:0", oc, null); }, "C5: loopback only");
            using (SplitDns d = new SplitDns(ac, "127.0.0.1:0", oc, delegate (string m) { }))
            using (UdpClient u = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
            {
                u.Client.ReceiveTimeout = 5000;
                IPEndPoint to = new IPEndPoint(IPAddress.Loopback, d.Port), from = new IPEndPoint(IPAddress.Any, 0);
                Func<string, int, byte[]> ask = delegate (string name, int type) { byte[] q = DnsLite.Query(0x1234, name, type); u.Send(q, q.Length, to); return u.Receive(ref from); };
                byte[] r = ask("ECHO.keyway", 1);
                Assert.Equal(0, r[3] & 0xF, "NOERROR");
                Assert.Equal(1, (int)r[7], "one answer");
                IPAddress ip = new IPAddress(Bin.Slice(r, r.Length - 4, 4));
                Assert.True(ip.ToString().StartsWith("127.77."), "loopback address for the resource: " + ip);
                Assert.Equal(DnsLite.Refused, ask("example.com", 1)[3] & 0xF, "REFUSED outside .keyway; never forwarded");
                Assert.Equal(DnsLite.NxDomain, ask("nope.keyway", 1)[3] & 0xF, "NXDOMAIN for names you don't have");
                Assert.Equal(DnsLite.NxDomain, ask("mfa-echo.keyway", 1)[3] & 0xF, "only resources you can use now get an address");
                Assert.Equal(0, (int)ask("echo.keyway", 28)[7], "AAAA: no data");
                using (TcpClient t = new TcpClient())
                {
                    t.Connect(ip, echoPort);
                    Assert.Equal("by-name", RoundTrip(t.GetStream(), "by-name"), "echo.keyway:PORT reaches the resource");
                }
            }
        }

        [Test]
        public static void D08_OfflineGrants()
        {
            JsonObject g = ac.RefreshOffline();
            JsonArray grants = (JsonArray)g["grants"];
            Assert.True(grants.Any(x => (string)x["resource"] == "echo"), "unconditional rule with a direct path: granted");
            Assert.False(grants.Any(x => (string)x["resource"] == "mfa-echo"), "MFA rule: never offline");
            Assert.False(grants.Any(x => (string)x["resource"] == "paris-echo"), "no direct path: no grant");
            string dir = TestDir.New("dpoffline");
            foreach (string f in Directory.GetFiles(alice.Dir)) File.Copy(f, Path.Combine(dir, Path.GetFileName(f)));
            NodeHome cut = NodeHome.Open(dir);
            cut.Cfg["server"] = "127.0.0.1:1";   // the control plane is unreachable
            cut.SaveCfg();
            using (Client c = new Client(cut))
            {
                string route;
                Assert.Equal("ping-echo", Echo(c, "echo", null, out route), "works offline");
                Assert.Equal("direct+offline", route, "route");
                Assert.Equal("ping-echo", Echo(c, "echo", null, out route), "the grant is reusable until it expires");
                Assert.Throws<UserFacingException>(delegate { Echo(c, "mfa-echo"); }, "no grant: the connection error stands");
                Func<DateTime> saved = Clock.Now;
                try { Clock.Now = delegate { return DateTime.UtcNow.AddHours(3); }; Assert.Throws<UserFacingException>(delegate { Echo(c, "echo"); }, "expired grant not used"); }
                finally { Clock.Now = saved; }
            }
            Assert.True(Audited("offline.grants", x => true), "grants are audited");
            JsonObject p = new JsonObject(); p["json"] = ((string)Admin("policy.get", null)["json"]).Replace("\"offlineHours\": 2", "\"offlineHours\": 0"); Admin("policy.set", p);
            Assert.Throws<UserFacingException>(delegate { ac.RefreshOffline(); }, "off when the policy says 0");
            p["json"] = ((string)p["json"]).Replace("\"offlineHours\": 0", "\"offlineHours\": 2"); Admin("policy.set", p);
        }

        [Test]
        public static void D09_Publish()
        {
            WaitFor(delegate { lock (office.PublishedPorts) return office.PublishedPorts.ContainsKey("web"); }, "web published");
            lock (office.PublishedPorts)
            {
                Assert.False(office.PublishedPorts.ContainsKey("web2"), "C2: 0.0.0.0 needs --public");
                Assert.False(office.PublishedPorts.ContainsKey("echo"), "only resources marked public");
            }
            Assert.True(Audited("publish.start", x => (string)x["target"] == "echo" && (string)x["result"] == "denied"), "refusal audited");
            using (TcpClient t = new TcpClient())
            {
                t.Connect(IPAddress.Loopback, office.PublishedPorts["web"]);
                using (SslStream ssl = new SslStream(t.GetStream(), false, delegate { return true; }))
                {
                    ssl.AuthenticateAsClient("web.example.test");
                    Assert.Equal("over-tls", RoundTrip(ssl, "over-tls"), "TLS terminated at the connector, forwarded to the resource");
                }
            }
            WaitFor(delegate { return Audited("publish.visit", x => (string)x["target"] == "web"); }, "visit audited");
        }

        [Test]
        public static void D10_ConnectorChecksSubnetSessions()
        {
            string route;
            Assert.Equal("ping-lan", Echo(ac, "lan", echoAddr, out route), "subnet session with the exact cidr: entry");
            List<string> saved = office.AllowTargets;
            office.AllowTargets = new List<string> { "*", echoAddr };
            try
            {
                UserFacingException e = Assert.Throws<UserFacingException>(delegate { Echo(ac, "lan", echoAddr, out route); }, "'*' never covers a subnet session (T1, checked at the connector)");
                Assert.True(e.Message.Contains("refused"), e.Message);
            }
            finally { office.AllowTargets = saved; }
        }

        [Test]
        public static void D98_ConnectorFailoverWithinASite()
        {
            // F1 HA: a second connector for the same site; when the first stops, new sessions go through the second.
            NodeHome h2 = NodeHome.Enroll(TestDir.New("dpoffice2"), server, Token("connector", "office"), "connector", "office-gw2");
            using (Connector second = new Connector(h2))
            {
                second.AllowTargets = new List<string> { echoAddr };
                second.Start();
                WaitFor(delegate { return ((JsonArray)Admin("nodes.list", null)).Count(x => (bool)x["online"] && (string)x["kind"] == "connector" && (string)x["site"] == "office") == 2; }, "two office connectors online");
                office.Dispose();
                WaitFor(delegate { return ((JsonArray)Admin("nodes.list", null)).Count(x => (bool)x["online"] && (string)x["kind"] == "connector" && (string)x["site"] == "office") == 1; }, "first connector seen offline");
                for (int i = 0; i < 5; i++) Assert.Equal("ping-echo", Echo(ac, "echo"), "session " + i + " opens through the remaining connector");
            }
        }

        [Test]
        public static void D99_Shutdown()
        {
            ac.Dispose(); office.Dispose(); paris.Dispose(); srv.Dispose();
        }
    }
}
