// SPDX-License-Identifier: Apache-2.0
// Vote 9: role-based web access. A person signs in with a `keyway account` link from their own device; the server decides the
// role (admin, scoped admin, user) from existing data and the listener, and checks every call. Users get only "My account".
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Keyway.Core;
using Keyway.Node;
using Keyway.Server;

namespace Keyway.Tests
{
    public static class WebRbacTests
    {
        const string PolicyJson = @"{ ""version"": 1,
  ""groups"": { ""admins"": { ""users"": [] }, ""staff"": { ""users"": [""maya"", ""pat"", ""adam""] }, ""ops-paris"": { ""users"": [""pat""] } },
  ""sites"": { ""paris"": {}, ""lyon"": {} },
  ""resources"": { ""web1"": { ""site"": ""paris"", ""address"": ""127.0.0.1:22"", ""protocol"": ""ssh"" },
                   ""db"": { ""site"": ""lyon"", ""address"": ""127.0.0.1:5432"", ""protocol"": ""tcp"" } },
  ""rules"": [ { ""name"": ""staff-web"", ""who"": [""group:staff""], ""to"": [""resource:web1""] } ],
  ""roles"": { ""paris-ops"": { ""who"": [""group:ops-paris""], ""sites"": [""paris""], ""can"": [""sessions"", ""nodes""] } },
  ""crypto"": { ""requirePq"": true } }";

        sealed class Rig : IDisposable
        {
            public KeywayServer Srv; public string ConsoleToken;
            public NodeHome Maya, Pat, Adam;
            public void Dispose() { foreach (NodeHome h in new NodeHome[] { Maya, Pat, Adam }) if (h != null) h.Dispose(); Srv.Dispose(); }
            public JsonNode Admin(string m, JsonObject p) { return Srv.AdminRpc("default", "test-admin", true, m, p ?? new JsonObject()); }
        }

        static Rig Start(string policy)
        {
            Rig r = new Rig();
            string data = TestDir.New("websrv");
            ServerConfig cfg = new ServerConfig();
            cfg.Listen = "127.0.0.1:0"; cfg.RelayListen = "127.0.0.1:0"; cfg.ConsoleListen = "127.0.0.1:0"; cfg.ApiListen = "127.0.0.1:0";
            cfg.MonitorSeconds = 3600; cfg.FenceAfterSeconds = 0;
            r.ConsoleToken = KeywayServer.Init(data, cfg);
            r.Srv = new KeywayServer(data);
            r.Srv.Start();
            JsonObject pp = new JsonObject(); pp["json"] = policy ?? PolicyJson;
            r.Admin("policy.set", pp);
            r.Admin("admins.set", J("{\"users\":[\"adam\"]}"));
            string server = "127.0.0.1:" + r.Srv.ControlPort;
            r.Maya = NodeHome.Enroll(TestDir.New("maya"), server, Token(r, "maya"), "user", "maya-laptop");
            r.Pat = NodeHome.Enroll(TestDir.New("pat"), server, Token(r, "pat"), "user", "pat-laptop");
            r.Adam = NodeHome.Enroll(TestDir.New("adam"), server, Token(r, "adam"), "user", "adam-laptop");
            return r;
        }

        static string Token(Rig r, string user) { JsonObject p = new JsonObject(); p["kind"] = "user"; p["user"] = user; return (string)r.Admin("token.create", p)["token"]; }

        static JsonObject J(string s) { return (JsonObject)JsonNode.Parse(s); }

        /// A browser: one cookie jar for every port on 127.0.0.1, as real browsers do (cookies ignore ports).
        sealed class Browser : IDisposable
        {
            readonly HttpClient h;
            public Browser() { HttpClientHandler hh = new HttpClientHandler(); hh.UseCookies = true; hh.CookieContainer = new CookieContainer(); hh.AllowAutoRedirect = false; h = new HttpClient(hh); h.Timeout = TimeSpan.FromSeconds(15); }
            public HttpResponseMessage Post(int port, string path, string body, bool header)
            {
                HttpRequestMessage rq = new HttpRequestMessage(HttpMethod.Post, "http://127.0.0.1:" + port + path);
                if (header) rq.Headers.Add("X-Keyway", "1");
                rq.Content = new StringContent(body, Encoding.UTF8, "application/json");
                HttpResponseMessage r = h.SendAsync(rq).Result; r.Content.LoadIntoBufferAsync().Wait(); return r;
            }
            public HttpResponseMessage Post(int port, string path, string body) { return Post(port, path, body, true); }
            public JsonObject Rpc(int port, string m, string p, out int status)
            {
                HttpResponseMessage r = Post(port, "/api/rpc", "{\"m\":\"" + m + "\",\"p\":" + (p ?? "{}") + "}");
                status = (int)r.StatusCode;
                string s = r.Content.ReadAsStringAsync().Result;
                return s.StartsWith("{") ? (JsonObject)JsonNode.Parse(s) : new JsonObject();
            }
            public int Status(int port, string m) { int st; Rpc(port, m, null, out st); return st; }
            public JsonNode Ok(int port, string m, string p)
            {
                int st; JsonObject o = Rpc(port, m, p, out st);
                if (st != 200 || o["ok"] == null || !(bool)o["ok"]) throw new Exception(m + " failed (" + st + "): " + o.ToJsonString());
                return o["r"];
            }
            public string Err(int port, string m, string p) { int st; JsonObject o = Rpc(port, m, p, out st); Assert.False(st == 200 && (bool)o["ok"], m + " should fail"); return (string)o["err"]; }
            public void Dispose() { h.Dispose(); }
        }

        /// `keyway account` on a device: the link's token, taken from the fragment.
        static string LinkToken(NodeHome home)
        {
            using (Client c = new Client(home))
            {
                JsonObject r = (JsonObject)c.Call("web.link", null);
                string url = (string)r["console"];
                Assert.True(url.Contains("/login/once#t=kwl1."), "the token is in the fragment: " + url);
                Assert.Equal(60, (int)r["expiresIn"], "valid 60 s");
                return url.Substring(url.IndexOf("#t=") + 3);
            }
        }

        static void SignIn(Browser b, int port, NodeHome home, string code, string user)
        {
            string t = LinkToken(home);
            JsonObject who = (JsonObject)JsonNode.Parse(b.Post(port, "/api/login/peek", "{\"t\":\"" + t + "\"}").Content.ReadAsStringAsync().Result);
            Assert.Equal(user, (string)who["user"], "peek names the person");
            HttpResponseMessage r = b.Post(port, "/api/login/once", "{\"t\":\"" + t + "\",\"code\":\"" + (code ?? "") + "\"}");
            Assert.Equal(200, (int)r.StatusCode, "link redeemed: " + r.Content.ReadAsStringAsync().Result);
        }

        static string RepoFile(string rel)
        {
            string d = AppContext.BaseDirectory;
            for (int i = 0; i < 6 && d != null; i++)
            {
                string f = Path.Combine(d, rel);
                if (File.Exists(f)) return File.ReadAllText(f);
                d = Path.GetDirectoryName(d.TrimEnd('\\', '/'));
            }
            throw new Exception(rel + " not found above " + AppContext.BaseDirectory);
        }

        static List<string> Cases(string src, string fromMarker, string toMarker)
        {
            int a = src.IndexOf(fromMarker); Assert.True(a >= 0, "found " + fromMarker);
            int z = src.IndexOf(toMarker, a + fromMarker.Length); if (z < 0) z = src.Length;
            return Regex.Matches(src.Substring(a, z - a), "(?:case |method [!=]= )\"([a-z.]+)\"").Cast<Match>().Select(m => m.Groups[1].Value).Distinct().ToList();
        }

        [Test]
        public static void EveryRpcHasAMinimumRoleAndTheRestIsDenied()
        {
            // P4: walk every admin and self-service method in the source, so a new one can't ship without a decision here.
            List<string> admin = Cases(RepoFile("src/Keyway.Server/ControlServer.cs"), "public JsonNode AdminRpc(", "\n        }\n");
            // 9b (P4): AdminRpc first hands off to these helpers; their methods need a decision too.
            string[][] helpers = { new string[] { "Identity.cs", "bool IdentityAdmin(" }, new string[] { "Ops.cs", "bool OpsAdmin(" }, new string[] { "Rest.cs", "bool ApiKeyAdmin(" },
                new string[] { "Compliance.cs", "bool ComplianceAdmin(" }, new string[] { "Compliance.cs", "bool SecretsAdmin(" } };
            foreach (string[] h in helpers) { List<string> found = Cases(RepoFile("src/Keyway.Server/" + h[0]), h[1], "\n        }\n"); Assert.True(found.Count > 0, h[1] + " has methods"); admin.AddRange(found); }
            Assert.True(admin.Contains("secrets.set") && admin.Contains("apikey.create") && admin.Contains("access.explain") && admin.Contains("compliance.export"), "the helpers were walked");
            List<string> me = Cases(RepoFile("src/Keyway.Server/Me.cs"), "public JsonNode MeRpc(", "static string Str(");
            List<string> operatorOnly = new List<string> { "tenants.list", "tenants.create" };
            Assert.True(admin.Count > 20 && me.Count >= 15, "found the methods (" + admin.Count + " admin, " + me.Count + " me)");
            foreach (string m in admin)
                Assert.True(KeywayServer.WebMethods.ContainsKey(m) || operatorOnly.Contains(m), "admin method '" + m + "' has a minimum role in WebMethods (or is operator-only)");
            foreach (string m in me) Assert.Equal(KeywayServer.RoleUser, KeywayServer.WebMethods[m], m + " is self-service");
            foreach (string m in operatorOnly) foreach (string role in new string[] { "user", "scoped-admin", "admin" })
                Assert.False(KeywayServer.WebAllowed(role, m), m + " is never reachable from the web (" + role + ")");
            foreach (string role in new string[] { "user", "scoped-admin", "admin", null, "root" })
                Assert.False(KeywayServer.WebAllowed(role, "no.such.method"), "unknown methods are denied (" + role + ")");
            foreach (KeyValuePair<string, string> kv in KeywayServer.WebMethods)
            {
                Assert.True(KeywayServer.WebAllowed("admin", kv.Key), "admins can call " + kv.Key);
                Assert.Equal(kv.Value == "user", KeywayServer.WebAllowed("user", kv.Key), "users can call " + kv.Key + " only if it is self-service");
                Assert.Equal(kv.Value != "admin", KeywayServer.WebAllowed("scoped-admin", kv.Key), "scoped admins and " + kv.Key);
                Assert.False(KeywayServer.WebAllowed(null, kv.Key), "no role, no call: " + kv.Key);
            }
        }

        [Test]
        public static void RolesFollowThePersonAndTheListener()
        {
            using (Rig r = Start(null))
            using (Browser maya = new Browser())
            using (Browser pat = new Browser())
            using (Browser adam = new Browser())
            using (Browser glass = new Browser())
            {
                int con = r.Srv.ConsolePort, api = r.Srv.ApiPort;
                Assert.Equal(403, (int)maya.Post(con, "/api/login/once", "{\"t\":\"x\"}", false).StatusCode, "X-Keyway header required");
                Assert.Equal(401, maya.Status(con, "session.caps"), "signed out");

                // a user on the console: My account only, and every admin call is a 403 from the server
                string t = LinkToken(r.Maya);
                SignIn(maya, con, r.Maya, null, "maya");
                JsonObject caps = (JsonObject)maya.Ok(con, "session.caps", null);
                Assert.Equal("user", (string)caps["role"], "maya is a user");
                Assert.Equal("account,myaccess", string.Join(",", ((JsonArray)caps["views"]).Select(x => (string)x)), "maya sees only her own pages");
                foreach (string m in new string[] { "status", "nodes.list", "sessions.list", "policy.get", "audit.list", "token.create", "approvals.decide", "admins.set", "tenants.create", "mfa.reset" })
                    Assert.Equal(403, maya.Status(con, m), "a user is refused " + m);
                Assert.Equal("maya", (string)maya.Ok(con, "me.summary", null)["user"], "me.summary is about maya");
                Assert.Equal(401, (int)maya.Post(con, "/api/login/once", "{\"t\":\"" + LinkToken(r.Maya) + "x\"}").StatusCode, "a wrong link is refused");
                string used = LinkToken(r.Maya);
                Assert.Equal(200, (int)new Browser().Post(con, "/api/login/once", "{\"t\":\"" + used + "\"}").StatusCode, "first use");
                Assert.Equal(401, (int)new Browser().Post(con, "/api/login/once", "{\"t\":\"" + used + "\"}").StatusCode, "a link works once");
                Assert.Equal(410, (int)new Browser().Post(con, "/api/login/peek", "{\"t\":\"" + used + "\"}").StatusCode, "a used link can't even be peeked");
                Assert.True(t.Length > 40, "unused earlier link still well-formed");

                // a scoped admin: only their abilities, through ScopedAdminRpc
                SignIn(pat, con, r.Pat, null, "pat");
                JsonObject pc = (JsonObject)pat.Ok(con, "session.caps", null);
                Assert.Equal("scoped-admin", (string)pc["role"], "pat is a site admin");
                string pviews = string.Join(",", ((JsonArray)pc["views"]).Select(x => (string)x));
                Assert.Equal("devices,sessions,account,myaccess", pviews, "pat sees the pages for his abilities");
                Assert.Equal(200, pat.Status(con, "sessions.list"), "scoped: sessions.list");
                Assert.Equal(200, pat.Status(con, "nodes.list"), "scoped: nodes.list");
                Assert.True(pat.Err(con, "approvals.list", null).Contains("does not include"), "scoped: an ability he lacks is refused by ScopedAdminRpc");
                foreach (string m in new string[] { "status", "policy.get", "audit.verify", "token.create", "admins.set" }) Assert.Equal(403, pat.Status(con, m), "scoped admin refused " + m);

                // an admin: full on the console, but only the user panel on the API listener (vote 9, Q2 a)
                SignIn(adam, con, r.Adam, null, "adam");
                Assert.Equal("admin", (string)adam.Ok(con, "session.caps", null)["role"], "adam is admin on the console");
                Assert.Equal(200, adam.Status(con, "status"), "admin: status");
                Assert.Equal(401, adam.Status(api, "session.caps"), "the console cookie means nothing on the API listener");
                SignIn(adam, api, r.Adam, null, "adam");
                JsonObject ac = (JsonObject)adam.Ok(api, "session.caps", null);
                Assert.Equal("user", (string)ac["role"], "on the API listener even an admin is a user");
                Assert.Equal(403, adam.Status(api, "status"), "no admin call on the API listener");
                Assert.Equal(403, adam.Status(api, "nodes.list"), "no scoped call on the API listener");
                Assert.Equal(200, adam.Status(con, "status"), "the console session is still separate and still admin");

                // break-glass: console listener only, alerted
                Assert.Equal(403, (int)glass.Post(api, "/api/login", "{\"tenant\":\"default\",\"token\":\"" + r.ConsoleToken + "\"}").StatusCode, "no console token on the API listener");
                Assert.Equal(200, (int)glass.Post(con, "/api/login", "{\"tenant\":\"default\",\"token\":\"" + r.ConsoleToken + "\"}").StatusCode, "break-glass sign-in");
                JsonObject gc = (JsonObject)glass.Ok(con, "session.caps", null);
                Assert.True((string)gc["role"] == "admin" && (bool)gc["breakGlass"], "break-glass is admin and says so");
                Assert.Equal(403, glass.Status(con, "me.summary"), "break-glass has no account of its own");
                List<JsonObject> audit = r.Srv.Audit.Tail("default", 500);
                Assert.True(audit.Any(a => (string)a["action"] == "alert" && a["details"]["text"].ToString().Contains("break-glass")), "break-glass raised an alert");
                Assert.True(audit.Any(a => (string)a["action"] == "web.signin" && (string)a["actor"] == "maya@web"), "sign-in audited under the person");

                // 9b (P1, P2, P5): junk on the API listener blocks that address there, never the console
                // The limiter counts per calendar minute; these 31 requests take ~4 s, so hold the clock mid-minute or a
                // minute boundary in between resets the count (flaked on the Windows CI run of PR #2: 410, not 403).
                Func<DateTime> realClock = Clock.Now;
                DateTime now = DateTime.UtcNow, midMinute = now.AddSeconds(30 - now.Second);
                Clock.Now = delegate { return midMinute; };
                try
                {
                    using (Browser junk = new Browser())
                    {
                        for (int i = 0; i < 30; i++) { System.Threading.Thread.Sleep(120); junk.Post(api, "/api/login/peek", "{\"t\":\"kwl1.junk" + i + "\"}"); }   // under the A19 connection gate (10/s)
                        Assert.Equal(403, (int)junk.Post(api, "/api/login/peek", "{\"t\":\"kwl1.more\"}").StatusCode, "the API listener stops that address after 30 failures");
                    }
                }
                finally { Clock.Now = realClock; }
                Assert.True(r.Srv.Audit.Tail("default", 200).Any(a => (string)a["action"] == "alert" && a["details"]["text"].ToString().Contains("Too many failed web sign-ins")), "the lockout raised one alert");
                Assert.Equal(200, maya.Status(con, "me.summary"), "the console still works for everyone");
                using (Browser fresh = new Browser()) SignIn(fresh, con, r.Pat, null, "pat");   // a new link sign-in on the console still works
                // revoking the device ends its web sessions at once
                r.Admin("nodes.revoke", J("{\"id\":\"" + r.Maya.NodeId + "\"}"));
                Assert.Equal(401, maya.Status(con, "me.summary"), "revoked device: its web session ended");
            }
        }

        static string Ed25519Line(int seed, string comment)
        {
            byte[] key = new byte[32]; new Random(seed).NextBytes(key);
            MemoryStream m = new MemoryStream();
            byte[] t = Encoding.ASCII.GetBytes("ssh-ed25519");
            m.Write(Bin.U32((uint)t.Length), 0, 4); m.Write(t, 0, t.Length); m.Write(Bin.U32(32), 0, 4); m.Write(key, 0, 32);
            return "ssh-ed25519 " + Convert.ToBase64String(m.ToArray()) + (comment == null ? "" : " " + comment);
        }

        static string RsaLine(int bits)
        {
            MemoryStream m = new MemoryStream();
            Action<byte[]> s = delegate (byte[] b) { m.Write(Bin.U32((uint)b.Length), 0, 4); m.Write(b, 0, b.Length); };
            s(Encoding.ASCII.GetBytes("ssh-rsa")); s(new byte[] { 1, 0, 1 });
            byte[] n = new byte[bits / 8 + 1]; new Random(bits).NextBytes(n); n[0] = 0; n[1] |= 0x80; s(n);
            return "ssh-rsa " + Convert.ToBase64String(m.ToArray()) + " rsa";
        }

        [Test]
        public static void ApiNoiseNeverLocksTheConsole()
        {
            // 9c (P1, P2, P5): an attacker with many addresses fills the API table; the console and new API addresses still work.
            SignInLimiter l = new SignInLimiter();
            int alerts = 0;
            for (int i = 0; i < SignInLimiter.MaxKeys + 500; i++) for (int k = 0; k < 30; k++) if (l.Fail("api|link|2001:db8:" + i.ToString("x") + "::/64", 30)) alerts++;
            Assert.Equal(SignInLimiter.MaxAlerts, alerts, "lockout alerts are capped per minute");
            Assert.True(l.Blocked("api|link|2001:db8:0::/64", 30), "a noisy address is blocked on the API listener");
            Assert.False(l.Blocked("api|link|2001:db8:ffff::/64", 30), "a full table refuses nobody new");
            Assert.False(l.Blocked("console|link|127.0.0.1", 30) || l.Blocked("console|token|127.0.0.1", 10), "the console is untouched");
            for (int k = 0; k < 10; k++) l.Fail("console|token|127.0.0.1", 10);
            Assert.True(l.Blocked("console|token|127.0.0.1", 10), "the console still counts its own failures");
        }

        [Test]
        public static void SshKeysAreParsedStrictly()
        {
            SshUserKey k = KeywayServer.ParseSshKey(Ed25519Line(1, "maya@laptop"));
            Assert.True(k.Type == "ssh-ed25519" && k.Bits == 256 && k.Fingerprint.StartsWith("SHA256:") && k.Name == "maya@laptop", "ed25519 parsed");
            Assert.Equal(3072, KeywayServer.ParseSshKey(RsaLine(3072)).Bits, "RSA 3072 accepted");
            Assert.True(Assert.Throws<UserFacingException>(delegate { KeywayServer.ParseSshKey(RsaLine(2048)); }, "RSA 2048").Message.Contains("3072"), "RSA 2048 refused");
            Assert.Throws<UserFacingException>(delegate { KeywayServer.ParseSshKey("-----BEGIN OPENSSH PRIVATE KEY-----"); }, "private key refused");
            Assert.Throws<UserFacingException>(delegate { KeywayServer.ParseSshKey("ssh-rsa " + Ed25519Line(2, null).Split(' ')[1]); }, "type mismatch refused");
            Assert.Throws<UserFacingException>(delegate { KeywayServer.ParseSshKey("ssh-dss AAAAB3NzaC1kc3M="); }, "DSA refused");
            Assert.Throws<UserFacingException>(delegate { KeywayServer.ParseSshKey(Ed25519Line(3, null) + "\nssh-ed25519 x"); }, "one line only");
        }

        [Test]
        public static void SelfServiceStaysWithinTheAccount()
        {
            string policy = PolicyJson.Replace("\"crypto\"", "\"ssh\": { \"requireRegisteredKeys\": true }, \"crypto\"");
            policy = policy.Replace("\"to\": [\"resource:web1\"] } ]", "\"to\": [\"resource:web1\"] }, { \"name\": \"db-jit\", \"who\": [\"group:staff\"], \"to\": [\"resource:db\"], \"jit\": { \"maxMinutes\": 60, \"approval\": true } } ]");
            using (Rig r = Start(policy))
            using (Browser b = new Browser())
            {
                int con = r.Srv.ConsolePort;
                SignIn(b, con, r.Maya, null, "maya");
                // a device token for myself (no two-factor yet, so no code)
                JsonObject tok = (JsonObject)b.Ok(con, "me.devices.token", null);
                Assert.True(((string)tok["token"]).StartsWith("kwe1.") && ((string)tok["command"]).Contains("--token"), "one-time device token");
                Assert.True(b.Err(con, "me.devices.revoke", "{\"id\":\"" + r.Pat.NodeId + "\"}").Contains("not one of your devices"), "can't revoke someone else's device");
                Assert.True(b.Err(con, "me.sessions.end", "{\"sid\":\"nope\"}").Contains("not one of your"), "can't end a session that isn't mine");
                Assert.Equal(1, ((JsonArray)b.Ok(con, "me.devices", null)).Count, "only my device is listed");
                JsonObject dbRow = (JsonObject)((JsonArray)((JsonObject)b.Ok(con, "me.access", null))["resources"]).First(x => (string)x["resource"] == "db");
                Assert.True(!(bool)dbRow["allowed"] && (bool)dbRow["needsApproval"], "db is on request");
                Assert.Equal("pending", (string)((JsonObject)b.Ok(con, "me.request", "{\"resource\":\"db\",\"reason\":\"backup\",\"minutes\":60}"))["status"], "request sent from the web (9b, P3)");
                Assert.Equal(1, ((JsonArray)b.Ok(con, "me.requests", null)).Count, "it shows in My requests");

                // two-factor: nothing changes until a code from the new authenticator is confirmed
                JsonObject begin = (JsonObject)b.Ok(con, "me.mfa.begin", null);
                byte[] secret = Totp.FromBase32((string)begin["secret"]);
                long c = Totp.Counter(Clock.Unix());
                Assert.False((bool)b.Ok(con, "me.summary", null)["mfa"], "not on before confirming");
                Assert.True(b.Err(con, "me.mfa.confirm", "{\"code\":\"000000\"}") != null, "a wrong code is refused");
                b.Ok(con, "me.mfa.confirm", "{\"code\":\"" + Totp.Code(secret, c, 6) + "\"}");
                Assert.True((bool)b.Ok(con, "me.summary", null)["mfa"], "two-factor on");

                // now additions need a code (step-up), and keys are checked
                Assert.True(b.Err(con, "me.ssh.add", "{\"key\":\"" + Ed25519Line(7, "laptop") + "\"}").Contains("code"), "adding a key without a code is refused");
                Assert.True(b.Err(con, "me.ssh.add", "{\"key\":\"" + RsaLine(2048) + "\",\"code\":\"1\"}").Contains("3072"), "weak RSA refused before the code is used");
                JsonObject added = (JsonObject)b.Ok(con, "me.ssh.add", "{\"key\":\"" + Ed25519Line(7, "laptop") + "\",\"code\":\"" + Totp.Code(secret, c + 1, 6) + "\"}");
                string fp = (string)added["fingerprint"];
                Assert.Equal(1, ((JsonArray)b.Ok(con, "me.ssh.list", null)).Count, "one key");

                // ssh.requireRegisteredKeys: only registered keys get certificates
                using (Client dev = new Client(r.Maya))
                {
                    UserFacingException e = Assert.Throws<UserFacingException>(delegate { dev.Call("sshcert", J("{\"resource\":\"web1\",\"publicKey\":\"" + Ed25519Line(8, "other") + "\"}")); }, "unregistered key");
                    Assert.True(e.Message.Contains("isn't registered"), e.Message);
                    JsonObject cert = (JsonObject)dev.Call("sshcert", J("{\"resource\":\"web1\",\"publicKey\":\"" + Ed25519Line(7, "laptop") + "\"}"));
                    Assert.True(((string)cert["certificate"]).StartsWith("ssh-ed25519-cert-v01@openssh.com"), "registered key gets a certificate");
                    Assert.Equal("maya", (string)((JsonObject)dev.Call("me.summary", null))["user"], "the CLI reaches the same self-service");
                }

                JsonArray act = (JsonArray)b.Ok(con, "me.activity", null);
                Assert.True(act.Any(a => (string)a["action"] == "me.ssh.add" && (string)a["by"] == "you"), "my activity shows what I did");
                Assert.False(act.Any(a => ((string)a["by"]).Contains("@")), "nobody else's name appears");
                b.Ok(con, "me.ssh.remove", "{\"fingerprint\":\"" + fp + "\"}");
                Assert.Equal(0, ((JsonArray)b.Ok(con, "me.ssh.list", null)).Count, "key removed");

                // the lost-phone path: an admin (or the CLI with the root key) resets it, with an alert
                r.Admin("mfa.reset", J("{\"user\":\"maya\"}"));
                Assert.False((bool)b.Ok(con, "me.summary", null)["mfa"], "reset");
                Assert.True(r.Srv.Audit.Tail("default", 200).Any(a => (string)a["action"] == "alert" && a["details"]["text"].ToString().Contains("reset for maya")), "reset raised an alert");
            }
        }

        static KeywayServer StartAt(string data)
        {
            KeywayServer s = new KeywayServer(data);
            s.Start();
            return s;
        }

        static string MeErr(KeywayServer s, string user, string method, string json)
        {
            try { s.MeRpc("default", user, null, user + "@test", method, J(json)); }
            catch (Exception e) { UserFacingException u = e as UserFacingException; return e.Message + (u != null ? " | " + u.Hint : ""); }
            throw new Exception(method + " should have failed");
        }

        [Test]
        public static void TwoFactorSetupSurvivesARestartAndStillEnds()
        {
            // Vote 10: the pending setup is in the store (sealed), so a restart between "scan" and "confirm" keeps it.
            string data = TestDir.New("mfapend");
            ServerConfig cfg = new ServerConfig();
            cfg.Listen = "127.0.0.1:0"; cfg.RelayListen = "127.0.0.1:0"; cfg.ConsoleListen = "127.0.0.1:0"; cfg.ApiListen = "127.0.0.1:0";
            cfg.MonitorSeconds = 3600; cfg.FenceAfterSeconds = 0;
            KeywayServer.Init(data, cfg);
            byte[] secret; string b32;
            using (KeywayServer s = StartAt(data))
            {
                JsonObject r = (JsonObject)s.MeRpc("default", "maya", null, "maya@test", "me.mfa.begin", new JsonObject());
                b32 = (string)r["secret"];
                secret = Totp.FromBase32(b32);
                string[] rows = ((JsonArray)r["qr"]).Select(x => (string)x).ToArray();
                Assert.True(rows.SequenceEqual(QrCode.EncodeText((string)r["uri"]).Rows()), "the QR rows encode the otpauth link");
                Assert.True(rows.Length >= 21 && rows[0].StartsWith("1111111"), "QR rows look like a symbol");
            }
            foreach (string f in Directory.GetFiles(data, "*", SearchOption.AllDirectories))
                Assert.False(Encoding.ASCII.GetString(File.ReadAllBytes(f)).Contains(b32), "the pending secret is sealed on disk: " + Path.GetFileName(f));
            using (KeywayServer s = StartAt(data))
            {
                for (int i = 0; i < 4; i++) Assert.True(MeErr(s, "maya", "me.mfa.confirm", "{\"code\":\"00000" + i + "\"}").Contains("doesn't match"), "a wrong code is refused");
                long c = Totp.Counter(Clock.Unix());
                JsonObject ok = (JsonObject)s.MeRpc("default", "maya", null, "maya@test", "me.mfa.confirm", J("{\"code\":\"" + Totp.Code(secret, c, 6) + "\"}"));
                Assert.True((bool)ok["ok"], "after a restart, the right code still confirms the setup");
                Assert.True(MeErr(s, "maya", "me.mfa.confirm", "{\"code\":\"" + Totp.Code(secret, c, 6) + "\"}").Contains("has ended"), "a confirmed setup is gone");

                s.MeRpc("default", "pat", null, "pat@test", "me.mfa.begin", new JsonObject());
                string last = null;
                for (int i = 0; i < 5; i++) last = MeErr(s, "pat", "me.mfa.confirm", "{\"code\":\"00000" + i + "\"}");
                Assert.True(last.Contains("Too many wrong codes") && last.Contains("Delete the Keyway entry"), "5 wrong codes end the setup: " + last);
                Assert.True(MeErr(s, "pat", "me.mfa.confirm", "{\"code\":\"000000\"}").Contains("has ended"), "an ended setup is gone");

                JsonObject r2 = (JsonObject)s.MeRpc("default", "pat", null, "pat@test", "me.mfa.begin", new JsonObject());
                byte[] patSecret = Totp.FromBase32((string)r2["secret"]);
                Func<DateTime> real = Clock.Now;
                try
                {
                    DateTime later = DateTime.UtcNow.AddSeconds(KeywayServer.MfaPendingSeconds + 5);
                    Clock.Now = delegate { return later; };
                    string code = Totp.Code(patSecret, Totp.Counter(Clock.Unix()), 6);
                    Assert.True(MeErr(s, "pat", "me.mfa.confirm", "{\"code\":\"" + code + "\"}").Contains("has ended"), "a setup expires after 10 minutes");
                }
                finally { Clock.Now = real; }

                // 10b (P1): an admin enroll after "begin" ends that setup, so it can't replace the secret the admin gave out
                byte[] leeSecret = Totp.FromBase32((string)((JsonObject)s.MeRpc("default", "lee", null, "lee@test", "me.mfa.begin", new JsonObject()))["secret"]);
                string adminSecret = (string)s.AdminRpc("default", "test-admin", true, "mfa.enroll", J("{\"user\":\"lee\"}"))["secret"];
                Assert.True(MeErr(s, "lee", "me.mfa.confirm", "{\"code\":\"" + Totp.Code(leeSecret, Totp.Counter(Clock.Unix()), 6) + "\"}").Contains("has ended"), "an older setup can't replace an admin's enroll");
                Assert.True(MeErr(s, "lee", "me.mfa.begin", "{\"code\":\"" + Totp.Code(leeSecret, Totp.Counter(Clock.Unix()), 6) + "\"}").Contains("code"), "the abandoned secret isn't accepted as the current one");
                Assert.True(s.MeRpc("default", "lee", null, "lee@test", "me.mfa.begin", J("{\"code\":\"" + Totp.Code(Totp.FromBase32(adminSecret), Totp.Counter(Clock.Unix()), 6) + "\"}")) != null, "the admin's secret is the one in use");

                // 10b (P5): a reset that only cancels an unfinished setup is saved and audited
                s.MeRpc("default", "kim", null, "kim@test", "me.mfa.begin", new JsonObject());
                string reset = null;
                try { s.AdminRpc("default", "test-admin", true, "mfa.reset", J("{\"user\":\"kim\"}")); } catch (UserFacingException e) { reset = e.Message; }
                Assert.True(reset != null && reset.Contains("unfinished setup was cancelled"), "reset reports the cancelled setup: " + reset);
            }
            using (KeywayServer s = StartAt(data))
                Assert.True(MeErr(s, "kim", "me.mfa.confirm", "{\"code\":\"000000\"}").Contains("has ended"), "the cancelled setup stays cancelled after a restart");
        }

        [Test]
        public static void TwoFactorStaysWhenThePolicyUsesIt()
        {
            string policy = PolicyJson.Replace("\"to\": [\"resource:web1\"] }", "\"to\": [\"resource:web1\"], \"require\": { \"mfaWithinMinutes\": 60 } }");
            using (Rig r = Start(policy))
            using (Browser b = new Browser())
            {
                int con = r.Srv.ConsolePort;
                SignIn(b, con, r.Maya, null, "maya");
                byte[] secret = Totp.FromBase32((string)((JsonObject)b.Ok(con, "me.mfa.begin", null))["secret"]);
                long c = Totp.Counter(Clock.Unix());
                b.Ok(con, "me.mfa.confirm", "{\"code\":\"" + Totp.Code(secret, c, 6) + "\"}");
                Assert.True(b.Err(con, "me.mfa.remove", "{\"code\":\"" + Totp.Code(secret, c + 1, 6) + "\"}").Contains("can't be removed"), "removal refused while the policy uses two-factor");
                // a link now needs a code too
                using (Browser b2 = new Browser())
                {
                    string t = LinkToken(r.Maya);
                    Assert.True((bool)((JsonObject)JsonNode.Parse(b2.Post(con, "/api/login/peek", "{\"t\":\"" + t + "\"}").Content.ReadAsStringAsync().Result))["needsCode"], "peek says a code is needed");
                    Assert.Equal(401, (int)b2.Post(con, "/api/login/once", "{\"t\":\"" + t + "\",\"code\":\"\"}").StatusCode, "no code, no sign-in");
                    Assert.Equal(200, (int)b2.Post(con, "/api/login/once", "{\"t\":\"" + t + "\",\"code\":\"" + Totp.Code(secret, c + 1, 6) + "\"}").StatusCode, "with the code the same link still works once");
                }
                using (Browser b3 = new Browser())
                {
                    string t = LinkToken(r.Maya);
                    string last = null;
                    for (int i = 0; i < 5; i++) last = b3.Post(con, "/api/login/once", "{\"t\":\"" + t + "\",\"code\":\"00000" + i + "\"}").Content.ReadAsStringAsync().Result;
                    Assert.True(last.Contains("no longer works"), "5 wrong codes burn the link: " + last);
                    Assert.Equal(410, (int)b3.Post(con, "/api/login/peek", "{\"t\":\"" + t + "\"}").StatusCode, "a burned link is gone");
                }
            }
        }
    }
}
