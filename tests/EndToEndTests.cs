// SPDX-License-Identifier: Apache-2.0
// End-to-end on 127.0.0.1: real server (control + relay + console), connector, agent and clients, all speaking KWP/1.
// Tests run in name order (E01, E02, ...) and share one environment.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;
using Keyway.Node;
using Keyway.Server;

namespace Keyway.Tests
{
    public static class E2E
    {
        static KeywayServer srv;
        static string data, consoleToken;
        static int echoPort;
        static NodeHome connHome, aliceHome, bobHome, agentHome;
        static Connector connector;
        static Agent agent;
        static Client alice, bob;
        static readonly List<string> hooks = new List<string>();

        static JsonNode Admin(string m, JsonObject p) { return srv.AdminRpc("default", "test-admin", true, m, p ?? new JsonObject()); }
        static JsonObject J(string json) { return (JsonObject)JsonNode.Parse(json); }

        static void WaitFor(Func<bool> c, string what)
        {
            for (int i = 0; i < 200; i++) { if (c()) return; Thread.Sleep(50); }
            throw new Exception("timed out waiting for " + what);
        }

        static void StartEcho()
        {
            TcpListener l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            echoPort = ((IPEndPoint)l.LocalEndpoint).Port;
            Thread t = new Thread(delegate ()
            {
                while (true)
                {
                    TcpClient c = l.AcceptTcpClient();
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        using (c)
                        {
                            NetworkStream s = c.GetStream(); byte[] b = new byte[65536]; int n;
                            try { while ((n = s.Read(b, 0, b.Length)) > 0) s.Write(b, 0, n); } catch (Exception) { }
                        }
                    });
                }
            });
            t.IsBackground = true; t.Start();
        }

        static string PolicyJson(bool preferDirect, string relays)
        {
            string ep = "127.0.0.1:" + echoPort;
            return @"{
  ""version"": 1,
  ""groups"": { ""admins"": { ""users"": [] }, ""staff"": { ""users"": [""alice""] }, ""devs"": { ""githubTeam"": ""acme/devs"" } },
  ""sites"": { ""office"": { ""description"": ""test site"" } },
  ""resources"": {
    ""echo"":    { ""site"": ""office"", ""address"": """ + ep + @""", ""protocol"": ""tcp"", ""tags"": [""lab""] },
    ""jit-res"": { ""site"": ""office"", ""address"": """ + ep + @""", ""protocol"": ""tcp"" },
    ""mfa-res"": { ""site"": ""office"", ""address"": """ + ep + @""", ""protocol"": ""tcp"" },
    ""ssh-box"": { ""site"": ""office"", ""address"": """ + ep + @""", ""protocol"": ""ssh"", ""mac"": ""00:11:22:33:44:55"" },
    ""lan"":     { ""site"": ""office"", ""cidr"": ""127.0.0.0/8"", ""ports"": """ + echoPort + @""", ""protocol"": ""tcp"" }
  },
  ""rules"": [
    { ""name"": ""staff-echo"", ""who"": [""group:staff""], ""to"": [""resource:echo""], ""record"": true },
    { ""name"": ""staff-jit"", ""who"": [""group:staff""], ""to"": [""resource:jit-res""], ""jit"": { ""maxMinutes"": 30, ""approval"": true } },
    { ""name"": ""staff-mfa"", ""who"": [""group:staff""], ""to"": [""resource:mfa-res""], ""require"": { ""mfaWithinMinutes"": 10 } },
    { ""name"": ""staff-ssh"", ""who"": [""group:staff""], ""to"": [""resource:ssh-box""], ""as"": ""ops"" },
    { ""name"": ""staff-lan"", ""who"": [""group:staff""], ""to"": [""resource:lan""] },
    { ""name"": ""devs-lab"", ""who"": [""group:devs""], ""to"": [""tag:lab""] }
  ],
  ""crypto"": { ""requirePq"": true, ""profile"": ""kw-pq-hybrid-v1"" },
  ""routing"": { ""relays"": """ + relays + @""", ""ownRelays"": [""org-relay""], ""preferDirect"": " + (preferDirect ? "true" : "false") + @" },
  ""alerts"": { ""webhook"": ""http://127.0.0.1:9/hook"", ""offlineAfterMinutes"": 1 }
}";
        }

        static void SetPolicy(bool preferDirect, string relays)
        {
            JsonObject p = new JsonObject(); p["json"] = PolicyJson(preferDirect, relays);
            Admin("policy.set", p);
        }

        static string Token(string kind, string user, string site)
        {
            JsonObject p = new JsonObject(); p["kind"] = kind; p["user"] = user; p["site"] = site;
            return (string)Admin("token.create", p)["token"];
        }

        static string RoundTrip(Client c, string resource, string msg, out string route)
        {
            JsonObject info;
            using (Stream s = c.Connect(resource, out route, out info))
            {
                byte[] m = Bin.Utf8(msg);
                s.Write(m, 0, m.Length);
                byte[] buf = new byte[m.Length]; int got = 0;
                while (got < m.Length) { int n = s.Read(buf, got, buf.Length - got); if (n <= 0) break; got += n; }
                return Bin.Str(Bin.Slice(buf, 0, got));
            }
        }

        // Every client in this suite connects from 127.0.0.1. On the Linux CI runner the tests open relay and control
        // connections faster than the gate's default of 10 new connections/s per address (burst 20), and the relay
        // refused one mid-test (run 49839954914: E26, E27). Only the rate is raised for this suite's server and
        // connector; the per-address cap on handshakes in progress stays at its default, so E18 still tests the gate
        // on the real control listener. The rate itself is tested in GateTests.
        static void WithFastGate(Action a)
        {
            string savedRate = Environment.GetEnvironmentVariable("KEYWAY_GATE_RATE");
            string savedBurst = Environment.GetEnvironmentVariable("KEYWAY_GATE_BURST");
            Environment.SetEnvironmentVariable("KEYWAY_GATE_RATE", "1000");
            Environment.SetEnvironmentVariable("KEYWAY_GATE_BURST", "1000");
            try { a(); }
            finally
            {
                Environment.SetEnvironmentVariable("KEYWAY_GATE_RATE", savedRate);
                Environment.SetEnvironmentVariable("KEYWAY_GATE_BURST", savedBurst);
            }
        }

        [Test]
        public static void E01_ServerInitAndStart()
        {
            StartEcho();
            Webhook.Override = delegate (string url, string json) { lock (hooks) hooks.Add(json); };
            data = TestDir.New("server");
            ServerConfig cfg = new ServerConfig();
            cfg.Listen = "127.0.0.1:0"; cfg.RelayListen = "127.0.0.1:0"; cfg.ConsoleListen = "127.0.0.1:0"; cfg.MonitorSeconds = 3600;
            consoleToken = KeywayServer.Init(data, cfg);
            Assert.True(consoleToken.StartsWith("kwc1."), "console token issued");
            Assert.False(File.ReadAllText(Path.Combine(data, "store.json")).Contains(consoleToken), "console token not stored in clear");
            Environment.SetEnvironmentVariable("KEYWAY_WEB", Path.Combine(PolicyTests.Root(), "web"));
            WithFastGate(delegate { srv = new KeywayServer(data); srv.Start(); });
            // ports were 0: rewrite the config the clients see
            Assert.True(srv.ControlPort > 0 && srv.RelayPort > 0 && srv.ConsolePort > 0, "listening on loopback");
            SetPolicy(false, "any");
        }

        [Test]
        public static void E02_EnrollConnectorUsersAgent()
        {
            string server = "127.0.0.1:" + srv.ControlPort;
            connHome = NodeHome.Enroll(TestDir.New("conn"), server, Token("connector", null, "office"), "connector", "office-gw");
            WithFastGate(delegate { connector = new Connector(connHome); });
            connector.DirectListen = "127.0.0.1:0";
            connector.AllowTargets = new List<string> { "*", "cidr:127.0.0.1/32:" + echoPort };   // T1: loopback only when named exactly
            connector.HeartbeatSeconds = 2;
            connector.Start();
            aliceHome = NodeHome.Enroll(TestDir.New("alice"), server, Token("user", "alice", null), "user", "alice-laptop");
            bobHome = NodeHome.Enroll(TestDir.New("bob"), server, Token("user", "bob", null), "user", "bob-phone");
            alice = new Client(aliceHome); bob = new Client(bobHome);
            string used = Token("user", "eve", null);
            NodeHome.Enroll(TestDir.New("eve1"), server, used, "user", "eve").Dispose();
            UserFacingException e = Assert.Throws<UserFacingException>(delegate { NodeHome.Enroll(TestDir.New("eve2"), server, used, "user", "eve2"); }, "token is single use");
            Assert.True(e.Message.Contains("invalid, used up or expired"), e.Message);
            string forged = used.Substring(0, used.LastIndexOf('.')) + ".kw1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
            Assert.Throws<UserFacingException>(delegate { NodeHome.Enroll(TestDir.New("eve3"), server, forged, "user", "x"); }, "pinned server fingerprint enforced");
            WaitFor(delegate { return connector.Connected; }, "connector online");
            Assert.Equal("alice", (string)alice.Call("whoami", null)["user"], "alice identity");
        }

        [Test]
        public static void E03_AllowedUserTunnelsThroughRelayWithPq()
        {
            string route;
            Assert.Equal("hello through keyway", RoundTrip(alice, "echo", "hello through keyway", out route), "echo through tunnel");
            Assert.True(route.StartsWith("relay:"), "used relay: " + route);
            WaitFor(delegate { return srv.Relay.Sessions >= 1; }, "relay counted the session");
            byte[] big = Bin.Random(300000);
            string b64 = Convert.ToBase64String(big);
            Assert.Equal(b64, RoundTrip(alice, "echo", b64, out route), "300 KB round trip");
        }

        [Test]
        public static void E04_DeniedUserGetsClearErrorAndAuditEntry()
        {
            string route;
            UserFacingException e = Assert.Throws<UserFacingException>(delegate { RoundTrip(bob, "echo", "x", out route); }, "bob denied");
            Assert.True(e.Message.Contains("No rule gives you access to 'echo'"), e.Message);
            JsonArray audit = (JsonArray)Admin("audit.list", J("{\"limit\":50}"));
            Assert.True(audit.Any(x => (string)x["action"] == "connect" && (string)x["result"] == "denied" && ((string)x["actor"]).StartsWith("bob")), "denial audited");
            JsonArray ls = (JsonArray)bob.Call("ls", null);
            Assert.Equal(0, ls.Count, "bob sees nothing (capability discovery hides what you can't get)");
            JsonArray als = (JsonArray)alice.Call("ls", null);
            Assert.Equal(5, als.Count, "alice sees echo, jit-res, mfa-res, ssh-box, lan");
            Assert.True(als.Any(x => (string)x["resource"] == "jit-res" && (bool)x["needsApproval"]), "jit shown as needing approval");
        }

        [Test]
        public static void E05_JustInTimeApproval()
        {
            string route;
            Assert.Throws<UserFacingException>(delegate { RoundTrip(alice, "jit-res", "x", out route); }, "jit before approval");
            hooks.Clear();
            JsonObject r = (JsonObject)alice.Call("request", J("{\"resource\":\"jit-res\",\"minutes\":15,\"reason\":\"restore backup\"}"));
            Assert.Equal("pending", (string)r["status"], "pending approval");
            Assert.True(hooks.Any(h => h.Contains("asks for 15 min on jit-res")), "admin alerted by webhook");
            Admin("approvals.decide", J("{\"id\":\"" + r["id"] + "\",\"approve\":true}"));
            Assert.Equal("jit ok", RoundTrip(alice, "jit-res", "jit ok", out route), "after approval");
        }

        [Test]
        public static void E06_StepUpMfa()
        {
            string route;
            UserFacingException e = Assert.Throws<UserFacingException>(delegate { RoundTrip(alice, "mfa-res", "x", out route); }, "mfa needed");
            Assert.True(e.Message.Contains("fresh MFA"), e.Message);
            JsonObject en = (JsonObject)Admin("mfa.enroll", J("{\"user\":\"alice\"}"));
            byte[] secret = Totp.FromBase32((string)en["secret"]);
            string code = Totp.Code(secret, Totp.Counter(Clock.Unix()), 6);
            alice.Call("mfa.verify", J("{\"code\":\"" + code + "\"}"));
            Assert.Throws<UserFacingException>(delegate { alice.Call("mfa.verify", J("{\"code\":\"" + code + "\"}")); }, "code replay refused");
            Assert.Equal("mfa ok", RoundTrip(alice, "mfa-res", "mfa ok", out route), "after MFA");
        }

        [Test]
        public static void E07_ShortestPathDirect()
        {
            SetPolicy(true, "any");
            string route;
            Assert.Equal("direct!", RoundTrip(alice, "echo", "direct!", out route), "direct path works");
            Assert.Equal("direct", route, "route");
            SetPolicy(false, "any");
        }

        [Test]
        public static void E08_BringYourOwnRelay()
        {
            SetPolicy(false, "own-only");
            string route;
            UserFacingException e = Assert.Throws<UserFacingException>(delegate { RoundTrip(alice, "echo", "x", out route); }, "own-only without a relay");
            Assert.True(e.Message.Contains("only through its own relays"), e.Message);
            // The org runs its own relay with nothing but the control plane's public key.
            RelayHub own = new RelayHub("127.0.0.1:0", "org-relay", delegate { return new[] { srv.Key.Public }; });
            Admin("relays.add", J("{\"name\":\"org-relay\",\"address\":\"127.0.0.1:" + own.Port + "\"}"));
            Assert.Equal("via org relay", RoundTrip(alice, "echo", "via org relay", out route), "through own relay");
            Assert.Equal("relay:org-relay", route, "route is the org relay");
            Assert.True(own.Sessions >= 1, "org relay carried it");
            SetPolicy(false, "any");
        }

        [Test]
        public static void E09_SessionRecordingSealedToOrgKey()
        {
            string dir = Path.Combine(connHome.Dir, "recordings");
            WaitFor(delegate { return Directory.Exists(dir) && Directory.GetFiles(dir, "*.kwrec").Length > 0; }, "recording written");
            string[] files = Directory.GetFiles(dir, "*.kwrec");
            Assert.True(files.Length >= 3, "one recording per recorded session (" + files.Length + ")");
            bool found = false;
            using (SealKey k = SealKey.ImportPrivate(KeyFile.Read(Path.Combine(data, "tenants", "default", "recording.key"))))
            {
                foreach (string f in files)
                {
                    byte[] env = File.ReadAllBytes(f);
                    Assert.False(Encoding.UTF8.GetString(env).Contains("hello through keyway"), "recording is encrypted at rest");
                    string text = Recorder.Describe(k.Open(env, "recording/" + Path.GetFileNameWithoutExtension(f)), 200);
                    if (text.Contains(">>") && text.Contains("<<") && text.Contains("hello through keyway")) found = true;
                }
                Assert.Throws<ProtocolException>(delegate { k.Open(File.ReadAllBytes(files[0]), "recording/another-session"); }, "recording bound to its session id");
            }
            Assert.True(found, "the 'hello through keyway' session was recorded in both directions");
        }

        [Test]
        public static void E10_BreakGlassWithControlPlaneBypassed()
        {
            using (SigningKey root = KeyFile.LoadSigning(Path.Combine(data, "root.key")))
            {
                JsonObject b = new JsonObject();
                b["sid"] = "bg_test"; b["client"] = aliceHome.Key.Public.Fingerprint; b["connector"] = connHome.NodeId;
                b["resource"] = "echo"; b["address"] = "127.0.0.1:" + echoPort; b["user"] = "breakglass";
                string grant = Ticket.Issue(root, "breakglass", b, 3600);
                TcpClient t = Wire.Dial(connector.DirectAddress, 3000);
                using (Stream s = Client.Present(aliceHome.Key, t.GetStream(), connHome.Key.Public, grant))
                {
                    byte[] m = Bin.Utf8("glass"); s.Write(m, 0, m.Length);
                    byte[] r = new byte[5]; Bin.ReadExactly(s, r, 0, 5);
                    Assert.Equal("glass", Bin.Str(r), "break-glass session works");
                }
                TcpClient t2 = Wire.Dial(connector.DirectAddress, 3000);
                UserFacingException e = Assert.Throws<UserFacingException>(delegate { Client.Present(aliceHome.Key, t2.GetStream(), connHome.Key.Public, grant); }, "grant is single use");
                Assert.True(e.Message.Contains("already used"), e.Message);
                TcpClient t3 = Wire.Dial(connector.DirectAddress, 3000);
                e = Assert.Throws<UserFacingException>(delegate { Client.Present(bobHome.Key, t3.GetStream(), connHome.Key.Public, grant.Replace("bg_test", "bg_x")); }, "other device cannot use it");
            }
        }

        [Test]
        public static void E11_SshCertificateAndWake()
        {
            using (System.Security.Cryptography.ECDsa user = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256))
            {
                System.Security.Cryptography.ECParameters up = user.ExportParameters(false);
                MemoryStream m = new MemoryStream();
                Action<byte[]> str = delegate (byte[] x) { m.Write(Bin.U32((uint)x.Length), 0, 4); m.Write(x, 0, x.Length); };
                str(Bin.Utf8("ecdsa-sha2-nistp256")); str(Bin.Utf8("nistp256")); str(Bin.Concat(new byte[] { 4 }, up.Q.X, up.Q.Y));
                JsonObject p = new JsonObject(); p["resource"] = "ssh-box"; p["publicKey"] = "ecdsa-sha2-nistp256 " + Convert.ToBase64String(m.ToArray()); p["minutes"] = 5;
                JsonObject r = (JsonObject)alice.Call("sshcert", p);
                Assert.Equal("ops", (string)r["principal"], "principal from the rule's account");
                Assert.True(((string)r["certificate"]).StartsWith("ecdsa-sha2-nistp256-cert-v01@openssh.com"), "certificate");
                p["resource"] = "echo";
                Assert.Throws<UserFacingException>(delegate { alice.Call("sshcert", p); }, "not an ssh resource");
            }
            UdpClient u = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            connector.WolTarget = "127.0.0.1:" + ((IPEndPoint)u.Client.LocalEndPoint).Port;
            u.Client.ReceiveTimeout = 5000;
            alice.Call("wake", J("{\"resource\":\"ssh-box\"}"));
            IPEndPoint from = null;
            byte[] pkt = u.Receive(ref from);
            Assert.Equal(102, pkt.Length, "magic packet received from connector");
            u.Close();
        }

        [Test]
        public static void E12_AgentInventoryChecksRunbookDrift()
        {
            string watched = Path.Combine(TestDir.New("watched"), "app.conf");
            File.WriteAllText(watched, "port=1\n");
            agentHome = NodeHome.Enroll(TestDir.New("agent"), "127.0.0.1:" + srv.ControlPort, Token("agent", null, "office"), "agent", "web-1");
            // The runbook is a real process: cmd.exe exists only on Windows, /bin/sh everywhere else.
            string hello = OperatingSystem.IsWindows() ? @"""file"": ""cmd.exe"", ""args"": [""/c"", ""echo"", ""hello-from-runbook""]"
                                                       : @"""file"": ""/bin/sh"", ""args"": [""-c"", ""echo hello-from-runbook""]";
            File.WriteAllText(Path.Combine(agentHome.Dir, "agent.json"), @"{
  ""heartbeatSeconds"": 1,
  ""checks"": [ { ""name"": ""echo-port"", ""type"": ""tcp"", ""target"": ""127.0.0.1:" + echoPort + @""" },
                { ""name"": ""dead-port"", ""type"": ""tcp"", ""target"": ""127.0.0.1:1"" } ],
  ""watchFiles"": [ """ + watched.Replace("\\", "\\\\") + @""" ],
  ""runbooks"": { ""hello"": { " + hello + @", ""timeoutSeconds"": 20 } }
}");
            hooks.Clear();
            agent = new Agent(agentHome);
            agent.Start();
            WaitFor(delegate { return agent.Connected; }, "agent online");
            WaitFor(delegate { lock (hooks) return hooks.Any(h => h.Contains("dead-port") && h.Contains("failed")); }, "failing check alerted");
            JsonArray nodes = (JsonArray)Admin("nodes.list", null);
            JsonNode an = nodes.First(x => (string)x["name"] == "web-1");
            Assert.True(an["inventory"] != null && an["inventory"]["hostname"] != null, "inventory reported");
            JsonArray runs = (JsonArray)Admin("runbook.run", J("{\"name\":\"hello\",\"target\":\"site:office\"}"));
            Assert.Equal(1, runs.Count, "one agent targeted by site group");
            WaitFor(delegate { JsonArray l = (JsonArray)Admin("runbook.list", null); return (string)l[0]["status"] == "done"; }, "runbook finished");
            Assert.True(((string)((JsonArray)Admin("runbook.list", null))[0]["output"]).Contains("hello-from-runbook"), "runbook output");
            Admin("runbook.run", J("{\"name\":\"format-disk\",\"target\":\"*\"}"));
            WaitFor(delegate { JsonArray l = (JsonArray)Admin("runbook.list", null); return (string)l[0]["status"] == "refused"; }, "unlisted runbook refused by the agent");
            File.WriteAllText(watched, "port=2\n");
            WaitFor(delegate { lock (hooks) return hooks.Any(h => h.Contains("configuration drift") && h.Contains("app.conf")); }, "drift alerted");
        }

        [Test]
        public static void E13_ConsoleSignInAndApi()
        {
            string baseUrl = "http://127.0.0.1:" + srv.ConsolePort;
            using (System.Net.Http.HttpClient h = new System.Net.Http.HttpClient(new System.Net.Http.HttpClientHandler { UseCookies = true }))
            {
                Assert.True(h.GetStringAsync(baseUrl + "/").Result.Contains("Keyway"), "console page served");
                System.Net.Http.HttpRequestMessage noHeader = new System.Net.Http.HttpRequestMessage(System.Net.Http.HttpMethod.Post, baseUrl + "/api/rpc");
                noHeader.Content = new System.Net.Http.StringContent("{\"m\":\"status\"}");
                Assert.Equal(403, (int)h.SendAsync(noHeader).Result.StatusCode, "X-Keyway header required");
                Func<string, string, System.Net.Http.HttpResponseMessage> post = delegate (string path, string body)
                {
                    System.Net.Http.HttpRequestMessage rq = new System.Net.Http.HttpRequestMessage(System.Net.Http.HttpMethod.Post, baseUrl + path);
                    rq.Headers.Add("X-Keyway", "1");
                    rq.Content = new System.Net.Http.StringContent(body);
                    return h.SendAsync(rq).Result;
                };
                Assert.Equal(401, (int)post("/api/rpc", "{\"m\":\"status\"}").StatusCode, "sign-in required");
                Assert.Equal(401, (int)post("/api/login", "{\"tenant\":\"default\",\"token\":\"kwc1.wrong\"}").StatusCode, "wrong token refused");
                Assert.Equal(200, (int)post("/api/login", "{\"tenant\":\"default\",\"token\":\"" + consoleToken + "\"}").StatusCode, "sign-in");
                JsonObject st = (JsonObject)JsonNode.Parse(post("/api/rpc", "{\"m\":\"status\"}").Content.ReadAsStringAsync().Result);
                Assert.True((bool)st["ok"] && (int)st["r"]["connectors"] == 1, "status through console: " + st.ToJsonString());
                JsonObject t = (JsonObject)JsonNode.Parse(post("/api/rpc", "{\"m\":\"tenants.create\",\"p\":{\"id\":\"evil\"}}").Content.ReadAsStringAsync().Result);
                Assert.False((bool)t["ok"], "console cannot create tenants");
            }
        }

        [Test]
        public static void E14_GitHubSyncGrantsAccessReport()
        {
            srv.GitHubGetter = delegate (string url) { return "[{\"login\":\"Carol\"}]"; };
            Admin("sync.github", null);
            JsonObject r = (JsonObject)Admin("report.access", J("{\"resource\":\"echo\"}"));
            string users = string.Join(",", ((JsonArray)r["users"]).Select(x => (string)x));
            Assert.Equal("alice,carol", users, "who can reach echo (alice via staff, carol via GitHub team devs)");
        }

        [Test]
        public static void E15_MultiTenantIsolation()
        {
            JsonObject t = (JsonObject)Admin("tenants.create", J("{\"id\":\"acme\",\"name\":\"Acme\"}"));
            Assert.True(((string)t["consoleToken"]).StartsWith("kwc1."), "tenant console token");
            JsonArray nodes = (JsonArray)srv.AdminRpc("acme", "test", true, "nodes.list", new JsonObject());
            Assert.Equal(0, nodes.Count, "new tenant sees none of default's devices");
            Assert.False(srv.CheckConsoleToken("acme", consoleToken), "default's console token does not open acme");
        }

        [Test]
        public static void E16_RevocationIsImmediate()
        {
            string bobId = bobHome.NodeId;
            Admin("nodes.revoke", J("{\"id\":\"" + bobId + "\"}"));
            Thread.Sleep(300);
            Client fresh = new Client(bobHome);
            UserFacingException e = Assert.Throws<UserFacingException>(delegate { fresh.Call("whoami", null); }, "revoked device refused at handshake");
            Assert.True(e.Message.Contains("revoked"), e.Message);
        }

        [Test]
        public static void E17_OfflineAlertAndAuditIntegrity()
        {
            hooks.Clear();
            agent.Dispose();
            WaitFor(delegate { return !((JsonArray)Admin("nodes.list", null)).Any(x => (string)x["name"] == "web-1" && (bool)x["online"]); }, "agent seen offline");
            Func<DateTime> saved = Clock.Now;
            try
            {
                Clock.Now = delegate { return DateTime.UtcNow.AddMinutes(3); };
                srv.MonitorOnce();
            }
            finally { Clock.Now = saved; }
            Assert.True(hooks.Any(h => h.Contains("web-1") && h.Contains("offline")), "offline alert sent: " + string.Join(" | ", hooks));
            JsonObject v = (JsonObject)Admin("audit.verify", null);
            Assert.True((bool)v["ok"] && (long)v["entries"] > 20, "audit chain intact: " + v.ToJsonString());
        }

        [Test]
        public static void E18_HandshakeFloodIsGatedAndRecovers()
        {
            // A19 on the real control listener: idle sockets from one address fill its 16 handshake slots, the next is
            // closed before any read, and once the flood goes away legitimate clients from that address work again.
            List<TcpClient> idle = new List<TcpClient>();
            for (int i = 0; i < 16; i++) { TcpClient c = new TcpClient(); c.Connect(IPAddress.Loopback, srv.ControlPort); idle.Add(c); }
            WaitFor(delegate { return srv.Gate.InFlight == 16; }, "16 handshakes in flight");
            TcpClient extra = new TcpClient(); extra.Connect(IPAddress.Loopback, srv.ControlPort);
            extra.ReceiveTimeout = 3000;
            bool closed;
            try { closed = extra.GetStream().Read(new byte[1], 0, 1) <= 0; } catch (IOException) { closed = true; }
            Assert.True(closed, "17th handshake from the same address refused at once");
            Assert.True(srv.Gate.RefusedPerIp >= 1, "per-address refusal counted");
            foreach (TcpClient c in idle) c.Close();
            extra.Close();
            WaitFor(delegate { return srv.Gate.InFlight == 0; }, "slots released when the flood closes");
            using (Client fresh = new Client(aliceHome)) Assert.True(fresh.Call("whoami", null) != null, "a new legitimate connection works after the flood");
        }

        // A10 helpers: open a session and keep it, then measure how fast the client sees EOF after a kill.
        static Stream OpenHeld(Client c, out string sid)
        {
            string route; JsonObject info;
            Stream s = c.Connect("echo", out route, out info);
            byte[] m = Bin.Utf8("ping"); s.Write(m, 0, m.Length);
            byte[] b = new byte[4]; int got = 0;
            while (got < 4) { int n = s.Read(b, got, 4 - got); if (n <= 0) throw new Exception("echo failed"); got += n; }
            string mine = null;
            WaitFor(delegate
            {
                foreach (JsonNode x in (JsonArray)Admin("sessions.list", null))
                    if ((string)x["state"] == "live" && (string)x["user"] == "alice" && !seenSids.Contains((string)x["sid"])) { mine = (string)x["sid"]; return true; }
                return false;
            }, "session confirmed live by the connector");
            seenSids.Add(mine);
            sid = mine;
            return s;
        }
        static readonly HashSet<string> seenSids = new HashSet<string>();

        static double SecondsToEof(Stream s)
        {
            System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
            byte[] b = new byte[16];
            try { while (sw.Elapsed.TotalSeconds < 15) { if (s.Read(b, 0, b.Length) <= 0) break; } } catch (Exception) { }
            return sw.Elapsed.TotalSeconds;
        }

        static bool Audited(string action, string sid)
        {
            JsonObject q = new JsonObject(); q["limit"] = 200;
            foreach (JsonNode e in (JsonArray)Admin("audit.list", q))
                if ((string)e["action"] == action && e.ToJsonString().Contains(sid)) return true;
            return false;
        }

        [Test]
        public static void E19_AdminKillEndsSessionWithin5s()
        {
            string sid;
            Stream s = OpenHeld(alice, out sid);
            JsonObject p = new JsonObject(); p["sid"] = sid;
            Assert.Equal(1, (int)Admin("sessions.kill", p)["killed"], "one session killed");
            double t = SecondsToEof(s);
            Assert.True(t < 5, "client stream hit EOF " + t.ToString("0.0") + " s after the kill");
            Assert.True(Audited("session.kill", sid), "kill audited");
            Assert.False(((JsonArray)Admin("sessions.list", null)).Any(x => (string)x["sid"] == sid), "gone from the live list");
            Assert.Throws<UserFacingException>(delegate { Admin("sessions.kill", p); }, "killing it again: no such session");
        }

        [Test]
        public static void E20_RevokingADeviceEndsItsLiveSessionsWithin5s()
        {
            NodeHome h2 = NodeHome.Enroll(TestDir.New("alice2"), "127.0.0.1:" + srv.ControlPort, Token("user", "alice", null), "user", "alice-tablet");
            using (Client c2 = new Client(h2))
            {
                string sid;
                Stream s = OpenHeld(c2, out sid);
                string keep; Stream other = OpenHeld(alice, out keep);   // another device of the same user is not affected
                Admin("nodes.revoke", J("{\"id\":\"" + h2.NodeId + "\"}"));
                double t = SecondsToEof(s);
                Assert.True(t < 5, "revoked device's stream hit EOF " + t.ToString("0.0") + " s after revoke");
                Assert.True(Audited("session.kill", sid), "kill on revoke audited");
                byte[] m = Bin.Utf8("still"); other.Write(m, 0, m.Length);
                byte[] b = new byte[5]; int got = 0;
                while (got < 5) { int n = other.Read(b, got, 5 - got); Assert.True(n > 0, "other device still works"); got += n; }
                other.Dispose();
            }
        }

        [Test]
        public static void E21_MaximumSessionLifetimeIsEnforced()
        {
            string sid;
            Stream s = OpenHeld(alice, out sid);
            Func<DateTime> saved = Clock.Now;
            double t;
            try
            {
                Clock.Now = delegate { return DateTime.UtcNow.AddMinutes(PolicyRouting.DefaultMaxSessionMinutes + 1); };
                t = SecondsToEof(s);
            }
            finally { Clock.Now = saved; }
            Assert.True(t < 5, "session past 12 h ended by the connector in " + t.ToString("0.0") + " s");
        }

        // ------------------------------------------------------------------ A1 keyway up (local proxy)

        static byte[] ReadN(Stream s, int n)
        {
            byte[] b = new byte[n]; int got = 0;
            while (got < n) { int r = s.Read(b, got, n - got); if (r <= 0) throw new EndOfStreamException("closed after " + got + " bytes"); got += r; }
            return b;
        }

        /// SOCKS5 CONNECT; returns the reply code (0 = ok) and leaves the stream open on success.
        static int Socks(int port, string host, byte[] ip, string user, string pass, out Stream stream)
        {
            TcpClient c = new TcpClient(); c.Connect(IPAddress.Loopback, port);
            Stream s = c.GetStream(); s.ReadTimeout = 20000; stream = s;
            s.Write(new byte[] { 5, 1, (byte)(user == null ? 0 : 2) }, 0, 3);
            byte[] m = ReadN(s, 2);
            if (m[1] == 0xff) return 0xff;
            if (user != null)
            {
                byte[] u = Bin.Utf8(user), p = Bin.Utf8(pass);
                s.Write(Bin.Concat(new byte[] { 1, (byte)u.Length }, u, new byte[] { (byte)p.Length }, p), 0, 3 + u.Length + p.Length);
                if (ReadN(s, 2)[1] != 0) return 0xfe;
            }
            byte[] req = ip != null ? Bin.Concat(new byte[] { 5, 1, 0, 1 }, ip, new byte[] { 0, 7 })
                                    : Bin.Concat(new byte[] { 5, 1, 0, 3, (byte)host.Length }, Bin.Utf8(host), new byte[] { 0, 7 });
            s.Write(req, 0, req.Length);
            byte[] r = ReadN(s, 10);
            return r[1];
        }

        static string HttpHead(int port, string request, out Stream stream)
        {
            TcpClient c = new TcpClient(); c.Connect(IPAddress.Loopback, port);
            Stream s = c.GetStream(); s.ReadTimeout = 20000; stream = s;
            byte[] b = Bin.Utf8(request); s.Write(b, 0, b.Length);
            StringBuilder h = new StringBuilder();
            while (!h.ToString().EndsWith("\r\n\r\n")) { int x = s.ReadByte(); if (x < 0) break; h.Append((char)x); }
            return h.ToString();
        }

        static string Body(Stream s) { using (StreamReader r = new StreamReader(s)) return r.ReadToEnd(); }

        static void Echo(Stream s, string msg)
        {
            byte[] m = Bin.Utf8(msg); s.Write(m, 0, m.Length);
            Assert.Equal(msg, Bin.Str(ReadN(s, m.Length)), "echo through the proxy");
        }

        [Test]
        public static void E22_KeywayUpReachesResourcesByNameOnly()
        {
            ILocalOwnerCheck oc = OwnerChecks.ForThisOs();
            Assert.True(oc != null, "this OS has an owner check");
            List<string> lines = new List<string>();
            using (LocalProxy p = new LocalProxy(alice, 0, oc, null, false, delegate (string m) { lock (lines) lines.Add(m); }))
            {
                Assert.Equal("owner", p.Mode, "owner-check mode");
                Stream s;
                Assert.Equal(0, Socks(p.Port, "echo.keyway", null, null, null, out s), "SOCKS5 echo.keyway");
                Echo(s, "socks hello"); s.Dispose();
                Assert.Equal(0, Socks(p.Port, "ECHO", null, null, null, out s), "bare name, any case");
                Echo(s, "bare"); s.Dispose();
                Assert.Equal(2, Socks(p.Port, "nothere.keyway", null, null, null, out s), "unknown name refused"); s.Dispose();
                Assert.Equal(2, Socks(p.Port, "example.com", null, null, null, out s), "internet name refused, never dialled"); s.Dispose();
                Assert.Equal(2, Socks(p.Port, null, new byte[] { 127, 0, 0, 1 }, null, null, out s), "IP:port outside every subnet resource refused (port 7)"); s.Dispose();
                Assert.Equal(2, Socks(p.Port, null, new byte[] { 192, 0, 2, 1 }, null, null, out s), "IP outside every subnet refused"); s.Dispose();
                string h = HttpHead(p.Port, "CONNECT echo.keyway:443 HTTP/1.1\r\nHost: echo.keyway:443\r\n\r\n", out s);
                Assert.True(h.StartsWith("HTTP/1.1 200"), "CONNECT: " + h);
                Echo(s, "connect hello"); s.Dispose();
                h = HttpHead(p.Port, "CONNECT example.com:443 HTTP/1.1\r\n\r\n", out s);
                Assert.True(h.StartsWith("HTTP/1.1 403"), "CONNECT to a non-Keyway name: " + h); s.Dispose();
                h = HttpHead(p.Port, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", out s);
                Assert.True(h.StartsWith("HTTP/1.1 404"), "no absolute-URI forwarding: " + h); s.Dispose();
                h = HttpHead(p.Port, "GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1:" + p.Port + "\r\n\r\n", out s);
                Assert.True(h.StartsWith("HTTP/1.1 200"), "PAC: " + h);
                Assert.True(Body(s).Contains("\"echo\":1"), "PAC lists echo");
                h = HttpHead(p.Port, "GET /proxy.pac HTTP/1.1\r\nHost: rebind.example:" + p.Port + "\r\n\r\n", out s);
                Assert.True(h.StartsWith("HTTP/1.1 403"), "PAC refuses a foreign Host header (DNS rebinding): " + h); s.Dispose();
                Assert.Equal(3L, p.Accepted, "three sessions opened, each through open");
            }
        }

        [Test]
        public static void E23_KeywayUpRefusesOtherUsersAndFailsClosed()
        {
            foreach (OwnerResult r in new OwnerResult[] { OwnerResult.OtherUser, OwnerResult.Unknown })
            {
                FakeOwner f = new FakeOwner(r);
                List<string> lines = new List<string>();
                using (LocalProxy p = new LocalProxy(alice, 0, f, null, false, delegate (string m) { lock (lines) lines.Add(m); }))
                {
                    Stream s;
                    Assert.Equal(2, Socks(p.Port, "echo.keyway", null, null, null, out s), r + ": SOCKS refused"); s.Dispose();
                    string h = HttpHead(p.Port, "CONNECT echo.keyway:443 HTTP/1.1\r\n\r\n", out s);
                    Assert.True(h.StartsWith("HTTP/1.1 403"), r + ": CONNECT refused: " + h);
                    Assert.True(Body(s).Contains(r == OwnerResult.OtherUser ? "another user" : "could not confirm"), r + ": body explains");
                    Assert.Equal(0L, p.Accepted, r + ": nothing opened");
                    lock (lines) Assert.True(lines.Any(x => x.StartsWith("refused:")), r + ": log line says why");
                }
            }
        }

        [Test]
        public static void E24_KeywayUpSecretModeNeedsTheSecret()
        {
            string secret = LocalProxy.LoadOrCreateSecret(TestDir.New("upsecret"));
            using (LocalProxy p = new LocalProxy(alice, 0, null, secret, false, null))
            {
                Assert.Equal("secret", p.Mode, "secret mode");
                Stream s;
                Assert.Equal(0xff, Socks(p.Port, "echo.keyway", null, null, null, out s), "SOCKS5 without auth: no acceptable method"); s.Dispose();
                Assert.Equal(0xfe, Socks(p.Port, "echo.keyway", null, "keyway", "wrong", out s), "wrong secret"); s.Dispose();
                Assert.Equal(0, Socks(p.Port, "echo.keyway", null, "keyway", secret, out s), "right secret");
                Echo(s, "secret socks"); s.Dispose();
                string h = HttpHead(p.Port, "CONNECT echo.keyway:443 HTTP/1.1\r\n\r\n", out s);
                Assert.True(h.StartsWith("HTTP/1.1 407") && h.Contains("Proxy-Authenticate: Basic"), "CONNECT without credentials: " + h); s.Dispose();
                string auth = Convert.ToBase64String(Bin.Utf8("keyway:" + secret));
                h = HttpHead(p.Port, "CONNECT echo.keyway:443 HTTP/1.1\r\nProxy-Authorization: Basic " + auth + "\r\n\r\n", out s);
                Assert.True(h.StartsWith("HTTP/1.1 200"), "CONNECT with credentials: " + h);
                Echo(s, "secret connect"); s.Dispose();
                h = HttpHead(p.Port, "GET /proxy.pac HTTP/1.1\r\nHost: localhost:" + p.Port + "\r\n\r\n", out s);
                Assert.True(h.StartsWith("HTTP/1.1 403"), "PAC without the secret"); s.Dispose();
                h = HttpHead(p.Port, "GET /proxy.pac?k=" + Uri.EscapeDataString(secret) + " HTTP/1.1\r\nHost: localhost:" + p.Port + "\r\n\r\n", out s);
                Assert.True(h.StartsWith("HTTP/1.1 200"), "PAC with the secret: " + h); s.Dispose();
            }
        }

        [Test]
        public static void E25_UsageExpiryClockIsServerSideBatchedAndRenewable()
        {
            // A22 on a real server: a separate tenant whose policy names a user who never enrolled.
            Admin("tenants.create", J("{\"id\":\"a22\",\"name\":\"A22\"}"));
            string pol = PolicyJson(false, "any").Replace("\"name\": \"staff-echo\",", "\"name\": \"staff-echo\", \"expireUnusedDays\": 30,").Replace("\"users\": [\"alice\"]", "\"users\": [\"carol\"]");
            JsonObject p = new JsonObject(); p["json"] = pol;
            srv.AdminRpc("a22", "test-admin", true, "policy.set", p);
            string key = "a22|carol|staff-echo";
            long first;
            lock (srv.St.Sync) first = srv.St.D.EligibleSince[key];
            Assert.True(Directory.GetFiles(data, "store.json.pre-a22-*").Length == 1, "state file backed up once before the first A22 save");
            Func<DateTime> saved = Clock.Now;
            try
            {
                Clock.Now = delegate { return DateTime.UtcNow.AddDays(10); };
                srv.MonitorOnce();
                srv.AdminRpc("a22", "test-admin", true, "policy.set", p);   // a policy edit must not reset it
                lock (srv.St.Sync) Assert.Equal(first, srv.St.D.EligibleSince[key], "monitor and policy edit did not move the clock");
                Clock.Now = delegate { return DateTime.UtcNow.AddDays(40); };
                JsonObject r = new JsonObject(); r["user"] = "carol"; r["rule"] = "staff-echo";
                srv.AdminRpc("a22", "test-admin", true, "access.renew", r);
                lock (srv.St.Sync) Assert.True(srv.St.D.EligibleSince[key] > first + 39 * 86400, "renew restarted the clock");
            }
            finally { Clock.Now = saved; }
            JsonObject q = new JsonObject(); q["limit"] = 50;
            Assert.True(((JsonArray)srv.AdminRpc("a22", "test-admin", true, "audit.list", q)).Count(e => (string)e["action"] == "access.renew") == 1, "renew audited once");
        }

        [Test]
        public static void E26_SubnetResourceThroughKeywayUp()
        {
            using (LocalProxy p = new LocalProxy(alice, 0, OwnerChecks.ForThisOs(), null, false, null))
            {
                Stream s = null;
                int socksPort = p.Port;
                Func<byte[], int, int> socksIp = delegate (byte[] ip, int port)
                {
                    TcpClient c = new TcpClient(); c.Connect(IPAddress.Loopback, socksPort);
                    s = c.GetStream(); s.ReadTimeout = 20000;
                    s.Write(new byte[] { 5, 1, 0 }, 0, 3); ReadN(s, 2);
                    byte[] req = Bin.Concat(new byte[] { 5, 1, 0, 1 }, ip, new byte[] { (byte)(port >> 8), (byte)port });
                    s.Write(req, 0, req.Length);
                    return ReadN(s, 10)[1];
                };
                Assert.Equal(0, socksIp(new byte[] { 127, 0, 0, 1 }, echoPort), "127.0.0.1:echo inside lan and named exactly on the connector");
                Echo(s, "subnet hello"); s.Dispose();
                Assert.Equal(2, socksIp(new byte[] { 127, 0, 0, 2 }, echoPort), "127.0.0.2 is in the policy subnet but the connector refuses an un-named loopback address"); s.Dispose();
                Assert.Equal(2, socksIp(new byte[] { 127, 0, 0, 1 }, echoPort + 1), "port outside the resource's ports"); s.Dispose();
                string h = HttpHead(p.Port, "CONNECT 127.0.0.1:" + echoPort + " HTTP/1.1\r\n\r\n", out s);
                Assert.True(h.StartsWith("HTTP/1.1 200"), "CONNECT to a subnet IP: " + h);
                Echo(s, "subnet connect"); s.Dispose();
            }
            string route; JsonObject info;
            Assert.Throws<UserFacingException>(delegate { alice.Connect("lan", "localhost:" + echoPort, out route, out info); }, "hostnames are never accepted for subnet resources");
            Assert.Throws<UserFacingException>(delegate { alice.Connect("lan", null, out route, out info); }, "a subnet resource needs a target");
        }

        [Test]
        public static void E27_PingIsAuditedAndNetinfoListsRelays()
        {
            Client pc = new Client(aliceHome); pc.Purpose = "ping";
            string route; JsonObject info;
            using (Stream s = pc.Connect("echo", out route, out info)) { }
            JsonObject q = new JsonObject(); q["limit"] = 20;
            Assert.True(((JsonArray)Admin("audit.list", q)).Any(e => (string)e["action"] == "connect" && e.ToJsonString().Contains("\"purpose\":\"ping\"")), "ping went through open and is audited as a ping");
            JsonObject ni = (JsonObject)alice.Call("netinfo", null);
            JsonArray rl = (JsonArray)ni["relays"];
            Assert.True(rl.Count >= 1 && rl.All(r => r["address"] != null && r["ticket"] == null), "relay names and addresses only");
            pc.Dispose();
        }

        [Test]
        public static void E99_Shutdown()
        {
            if (connector != null) connector.Dispose();
            if (alice != null) alice.Dispose();
            if (srv != null) srv.Dispose();
            Webhook.Override = null;
        }
    }
}
