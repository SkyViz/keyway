// SPDX-License-Identifier: Apache-2.0
// B1 end-to-end on 127.0.0.1 with its own server: tags, reusable and ephemeral keys, key expiry and re-auth, OIDC
// against an in-test identity provider, SCIM, posture, node-signing lock, guest invites, site-scoped admin roles,
// anomaly alerts, SSH command rules. Tests run in name order and share one environment.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;
using Keyway.Node;
using Keyway.Server;

namespace Keyway.Tests
{
    public static class IdentityE2E
    {
        static KeywayServer srv;
        static int echoPort;
        static string server;
        static NodeHome connHome, aliceHome;
        static Connector connector;
        static Client alice;
        static HttpLite idp;
        static RSA idpKey;
        static readonly Dictionary<string, JsonObject> codes = new Dictionary<string, JsonObject>();
        static string subOverride;   // R5: the IdP account behind an address changes (recycled or reassigned address)
        static JsonObject UserArg(string u) { JsonObject o = new JsonObject(); o["user"] = u; return o; }
        static readonly List<string> hooks = new List<string>();
        static readonly HttpClient http = new HttpClient();

        static JsonNode Admin(string m, JsonObject p) { return srv.AdminRpc("default", "test-admin", true, m, p ?? new JsonObject()); }

        static string Token(string user, string extraJson)
        {
            JsonObject p = extraJson == null ? new JsonObject() : (JsonObject)JsonNode.Parse(extraJson);
            p["kind"] = "user"; p["user"] = user;
            return (string)Admin("token.create", p)["token"];
        }

        static string Echo(Client c, string resource)
        {
            string route; JsonObject info;
            using (Stream s = c.Connect(resource, out route, out info))
            {
                byte[] m = Bin.Utf8("ping-" + resource);
                s.Write(m, 0, m.Length);
                byte[] buf = new byte[m.Length]; int got = 0;
                while (got < m.Length) { int n = s.Read(buf, got, buf.Length - got); if (n <= 0) break; got += n; }
                return Bin.Str(Bin.Slice(buf, 0, got));
            }
        }

        static string IdpBase { get { return "http://127.0.0.1:" + idp.Port; } }

        static string PolicyJson()
        {
            string ep = "127.0.0.1:" + echoPort;
            return @"{
  ""version"": 1,
  ""groups"": { ""staff"": { ""users"": [""alice""] }, ""guests"": { ""users"": [] } },
  ""sites"": { ""office"": {}, ""paris"": {} },
  ""resources"": {
    ""echo"":     { ""site"": ""office"", ""address"": """ + ep + @""", ""protocol"": ""tcp"" },
    ""secure"":   { ""site"": ""office"", ""address"": """ + ep + @""", ""protocol"": ""tcp"" },
    ""ssh-box"":  { ""site"": ""office"", ""address"": """ + ep + @""", ""protocol"": ""ssh"" },
    ""paris-db"": { ""site"": ""paris"", ""address"": ""10.9.9.9:5432"", ""protocol"": ""tcp"" }
  },
  ""rules"": [
    { ""name"": ""staff-echo"", ""who"": [""group:staff""], ""to"": [""resource:echo""] },
    { ""name"": ""ci-echo"", ""who"": [""tag:ci""], ""to"": [""resource:echo""] },
    { ""name"": ""guest-echo"", ""who"": [""group:guests""], ""to"": [""resource:echo""] },
    { ""name"": ""staff-secure"", ""who"": [""group:staff""], ""to"": [""resource:secure""], ""require"": { ""posture"": { ""diskEncrypted"": true, ""firewall"": true } } },
    { ""name"": ""staff-ssh"", ""who"": [""group:staff""], ""to"": [""resource:ssh-box""], ""as"": ""{user}"",
      ""ssh"": { ""forceCommand"": ""/usr/local/bin/backup-only"", ""noPty"": true, ""extraPrincipals"": [""{user}-sudo""] } }
  ],
  ""devices"": { ""keyExpiryDays"": 30, ""ephemeralOfflineMinutes"": 5 },
  ""identity"": { ""oidc"": { ""issuer"": """ + IdpBase + @""", ""clientId"": ""keyway"", ""redirectUri"": ""http://127.0.0.1:" + srv.ApiPort + @"/oidc/callback"",
                              ""allowedDomains"": [""example.com"", ""example.org""], ""groupsClaim"": ""groups"" } },
  ""roles"": { ""office-ops"": { ""who"": [""user:carol""], ""sites"": [""office""], ""can"": [""sessions"", ""nodes""] } },
  ""alerts"": { ""webhook"": ""http://127.0.0.1:9/hook"", ""anomalies"": true }
}";
        }

        static HttpResp Idp(HttpReq req)
        {
            if (req.Path == "/.well-known/openid-configuration")
                return HttpResp.Json(200, "{\"issuer\":\"" + IdpBase + "\",\"authorization_endpoint\":\"" + IdpBase + "/authorize\",\"token_endpoint\":\"" + IdpBase + "/token\",\"jwks_uri\":\"" + IdpBase + "/jwks\"}");
            if (req.Path == "/jwks") { JsonObject o = new JsonObject(); o["keys"] = IdentityUnitTests.Jwks(idpKey, "k1"); return HttpResp.Json(200, o.ToJsonString()); }
            if (req.Path == "/token" && req.Method == "POST")
            {
                Dictionary<string, string> f = new Dictionary<string, string>();
                foreach (string kv in Bin.Str(req.Body).Split('&')) { int e = kv.IndexOf('='); if (e > 0) f[Uri.UnescapeDataString(kv.Substring(0, e))] = Uri.UnescapeDataString(kv.Substring(e + 1).Replace('+', ' ')); }
                JsonObject c;
                lock (codes) { if (!codes.TryGetValue(f["code"], out c)) return HttpResp.Json(400, "{\"error\":\"invalid_grant\"}"); codes.Remove(f["code"]); }
                // PKCE: the verifier must match the challenge the browser carried.
                if (Pkce.Challenge(f["code_verifier"]) != (string)c["challenge"]) return HttpResp.Json(400, "{\"error\":\"invalid_grant\",\"error_description\":\"pkce\"}");
                JsonObject claims = new JsonObject();
                claims["iss"] = IdpBase; claims["aud"] = "keyway"; claims["sub"] = subOverride ?? ((string)c["email"]).ToLowerInvariant(); claims["email"] = (string)c["email"]; claims["email_verified"] = true;
                claims["nonce"] = (string)c["nonce"]; claims["iat"] = Clock.Unix(); claims["exp"] = Clock.Unix() + 300; if (c["groups"] != null) claims["groups"] = c["groups"].DeepClone();
                return HttpResp.Json(200, "{\"id_token\":\"" + IdentityUnitTests.MakeJwt(idpKey, "RS256", claims, "k1") + "\",\"token_type\":\"Bearer\"}");
            }
            return HttpResp.Json(404, "{}");
        }

        static string Query(string url, string name)
        {
            string q = url.Substring(url.IndexOf('?') + 1);
            foreach (string kv in q.Split('&')) { int e = kv.IndexOf('='); if (kv.Substring(0, e) == name) return Uri.UnescapeDataString(kv.Substring(e + 1)); }
            return null;
        }

        /// Runs `keyway login --sso` in a thread and plays the browser: the IdP "authenticates" email and redirects.
        static NodeHome SsoLogin(string dir, string email, string groupsJson, out int callbackStatus)
        {
            ManualResetEventSlim got = new ManualResetEventSlim(false);
            string url = null; NodeHome h = null; Exception err = null;
            Thread t = new Thread(delegate ()
            {
                try { h = NodeHome.EnrollSso(dir, server, srv.Key.Public.Fingerprint, "default", "laptop", delegate (string u) { url = u; got.Set(); }); }
                catch (Exception e) { err = e; got.Set(); }
            });
            t.IsBackground = true; t.Start();
            Assert.True(got.Wait(20000), "sign-in URL shown");
            if (err != null) throw err;
            Assert.True(url.StartsWith(IdpBase + "/authorize?") && url.Contains("code_challenge_method=S256"), "authorize URL with PKCE");
            string code = "c" + Bin.Hex(Bin.Random(4));
            JsonObject c = new JsonObject(); c["nonce"] = Query(url, "nonce"); c["challenge"] = Query(url, "code_challenge"); c["email"] = email; c["groups"] = groupsJson == null ? null : JsonNode.Parse(groupsJson);
            lock (codes) codes[code] = c;
            HttpResponseMessage r = http.GetAsync("http://127.0.0.1:" + srv.ApiPort + "/oidc/callback?state=" + Uri.EscapeDataString(Query(url, "state")) + "&code=" + code).GetAwaiter().GetResult();
            callbackStatus = (int)r.StatusCode;
            Assert.True(t.Join(20000), "login finished");
            if (err != null) throw err;
            return h;
        }

        [Test]
        public static void I01_Setup()
        {
            idpKey = RSA.Create(2048);
            idp = new HttpLite("127.0.0.1:0", Idp, false);
            TcpListener l = new TcpListener(IPAddress.Loopback, 0); l.Start(); echoPort = ((IPEndPoint)l.LocalEndpoint).Port;
            Thread et = new Thread(delegate () { while (true) { TcpClient c = l.AcceptTcpClient(); ThreadPool.QueueUserWorkItem(delegate { using (c) { NetworkStream s = c.GetStream(); byte[] b = new byte[4096]; int n; try { while ((n = s.Read(b, 0, b.Length)) > 0) s.Write(b, 0, n); } catch (Exception) { } } }); } });
            et.IsBackground = true; et.Start();
            Webhook.Override = delegate (string u, string json) { lock (hooks) hooks.Add(json); };
            string data = TestDir.New("idsrv");
            ServerConfig cfg = new ServerConfig();
            cfg.Listen = "127.0.0.1:0"; cfg.RelayListen = "127.0.0.1:0"; cfg.ConsoleListen = "127.0.0.1:0"; cfg.ApiListen = "127.0.0.1:0"; cfg.MonitorSeconds = 3600;
            KeywayServer.Init(data, cfg);
            // Every device in this suite connects from 127.0.0.1, like an office behind one address. On a fast machine
            // (the Linux CI runner finishes I01-I04 in ~0.2 s; Windows takes ~10 s) that exceeds the per-address
            // default of 10 new connections/s (burst 20) and the gate resets connections mid-test. The operator's
            // answer for one shared address is an exemption; it keeps the global cap and the handshake deadline.
            // The gate itself is tested in GateTests and E2E.E18.
            string savedExempt = Environment.GetEnvironmentVariable("KEYWAY_GATE_EXEMPT");
            Environment.SetEnvironmentVariable("KEYWAY_GATE_EXEMPT", "127.0.0.1");
            try
            {
                srv = new KeywayServer(data);
                srv.Start();
            }
            finally { Environment.SetEnvironmentVariable("KEYWAY_GATE_EXEMPT", savedExempt); }
            Assert.True(srv.ApiPort > 0, "API listener on loopback");
            Assert.True(Directory.GetFiles(data, "store.json.pre-v2-*").Length == 1, "C8: backup before the first v2 save");
            server = "127.0.0.1:" + srv.ControlPort;
            JsonObject p = new JsonObject(); p["json"] = PolicyJson(); Admin("policy.set", p);
            JsonObject ct = new JsonObject(); ct["kind"] = "connector"; ct["site"] = "office";
            connHome = NodeHome.Enroll(TestDir.New("idconn"), server, (string)Admin("token.create", ct)["token"], "connector", "office-gw");
            connector = new Connector(connHome);
            connector.Start();
            aliceHome = NodeHome.Enroll(TestDir.New("idalice"), server, Token("alice", null), "user", "alice-pc");
            alice = new Client(aliceHome);
            WaitFor(delegate { return ((JsonArray)Admin("nodes.list", null)).Any(x => (bool)x["online"] && (string)x["kind"] == "connector"); }, "connector online");
            Assert.Equal("ping-echo", Echo(alice, "echo"), "baseline");
            Assert.True((long)aliceHome.Cfg["keyExpiresAt"] > Clock.Unix() + 29 * 86400L, "A12: 30-day key expiry set at enrollment");
            Assert.Throws<UserFacingException>(delegate { new HttpLite("0.0.0.0:0", Idp, false); }, "C2: no public bind without opting in");
        }

        static void WaitFor(Func<bool> c, string what) { for (int i = 0; i < 200; i++) { if (c()) return; Thread.Sleep(50); } throw new Exception("timed out waiting for " + what); }

        [Test]
        public static void I02_TagsReusableEphemeral()
        {
            Assert.Throws<UserFacingException>(delegate { Token("ci", "{\"tags\":\"ci\"}"); }, "tags on a user token need --allow-user-tags");
            string tok = Token("ci", "{\"tags\":\"ci\",\"reusable\":true,\"ephemeral\":true,\"allowUserTags\":true,\"uses\":1}");
            NodeHome r1 = NodeHome.Enroll(TestDir.New("ci1"), server, tok, "user", "runner-1");
            NodeHome r2 = NodeHome.Enroll(TestDir.New("ci2"), server, tok, "user", "runner-2");
            Client c1 = new Client(r1);
            Assert.Equal("ping-echo", Echo(c1, "echo"), "who: tag:ci reaches echo");
            using (Client c2 = new Client(r2)) Assert.False(c2.Call("ls", null).AsArray().Any(x => (string)x["resource"] == "secure"), "tag gives only what the tag rule says");
            c1.Dispose();
            WaitFor(delegate { return !((JsonArray)Admin("nodes.list", null)).Any(x => ((string)x["name"]).StartsWith("runner-") && (bool)x["online"]); }, "runners offline");
            Func<DateTime> saved = Clock.Now;
            try
            {
                Clock.Now = delegate { return DateTime.UtcNow.AddMinutes(6); };
                srv.MonitorOnce();
            }
            finally { Clock.Now = saved; }
            JsonArray nodes = (JsonArray)Admin("nodes.list", null);
            Assert.False(nodes.Any(x => (string)x["name"] == "runner-1" || (string)x["name"] == "runner-2"), "ephemeral devices removed after 5 min offline");
            Assert.True(Admin("audit.list", null).AsArray().Any(x => (string)x["action"] == "node.ephemeral-removed"), "removal audited");
        }

        [Test]
        public static void I03_KeyExpiryAndReauth()
        {
            NodeHome h = NodeHome.Enroll(TestDir.New("exp"), server, Token("alice", null), "user", "alice-old");
            Func<DateTime> saved = Clock.Now;
            try
            {
                Clock.Now = delegate { return DateTime.UtcNow.AddDays(31); };
                using (Client c = new Client(h))
                {
                    UserFacingException e = Assert.Throws<UserFacingException>(delegate { c.Call("whoami", null); }, "expired key refused");
                    Assert.True(e.Message.Contains("expired") && e.Hint.Contains("keyway login --token"), "says how to re-authenticate: " + e.Hint);
                }
                NodeHome.Reauth(h, Token("alice", null));
                using (Client c = new Client(h)) Assert.Equal("alice", (string)c.Call("whoami", null)["user"], "same key works after re-auth");
                Assert.Throws<UserFacingException>(delegate { NodeHome.Reauth(h, Token("bob", null)); }, "re-auth as another user refused");
            }
            finally { Clock.Now = saved; }
        }

        [Test]
        public static void I04_OidcSignIn()
        {
            int st;
            NodeHome dana = SsoLogin(TestDir.New("dana"), "Dana@example.com", "[\"staff\"]", out st);
            Assert.Equal(200, st, "callback page ok");
            Assert.Equal("dana", (string)dana.Cfg["user"], "user from the e-mail claim");
            using (Client c = new Client(dana))
            {
                Assert.Equal("ping-echo", Echo(c, "echo"), "groups from the ID token give access");
                Assert.True(c.Call("whoami", null)["groups"].AsArray().Any(x => (string)x == "staff"), "staff group from IdP");
            }
            Assert.True(Admin("audit.list", null).AsArray().Any(x => (string)x["action"] == "enroll" && x["details"] != null && (string)x["details"]["via"] == "oidc"), "SSO enrollment audited");
            Exception err = null;
            try { SsoLogin(TestDir.New("mallory"), "mallory@evil.com", "[]", out st); } catch (UserFacingException e) { err = e; }
            Assert.True(err != null && err.Message.Contains("evil.com"), "other domains refused at the terminal too");
            Assert.Equal(403, st, "callback page says no");
            HttpResponseMessage replay = http.GetAsync("http://127.0.0.1:" + srv.ApiPort + "/oidc/callback?state=bogus&code=x").GetAwaiter().GetResult();
            Assert.Equal(400, (int)replay.StatusCode, "unknown state refused");

            // Found with a real Okta org (2026-12-12): one name, two addresses; and a token without the groups claim.
            err = null;
            try { SsoLogin(TestDir.New("dana2"), "dana@example.org", "[\"staff\"]", out st); } catch (UserFacingException e) { err = e; }
            Assert.True(err != null && err.Message.Contains("dana@example.com"), "dana@example.org can't take the name owned by dana@example.com: " + (err == null ? "signed in" : err.Message));
            NodeHome erin = SsoLogin(TestDir.New("erin"), "erin@example.org", null, out st);
            Assert.Equal("erin", (string)erin.Cfg["user"], "second allowed domain works");
            Assert.True(Admin("audit.list", null).AsArray().Any(x => (string)x["action"] == "oidc.groups" && ((string)x["details"]["claimsReceived"]).Contains("email") && !((string)x["details"]["claimsReceived"]).Contains("@")), "claim names (not values) recorded");
            Assert.True(Admin("audit.list", null).AsArray().Any(x => (string)x["action"] == "oidc.groups" && (string)x["result"] == "missing" && (string)x["actor"] == "erin"), "a missing groups claim is audited, not silent");
            NodeHome dana3 = SsoLogin(TestDir.New("dana3"), "dana@example.com", "[\"staff\"]", out st);
            Assert.Equal("dana", (string)dana3.Cfg["user"], "the owner can sign in again");

            // R5 (P1): the name is bound to the IdP account (issuer + sub) that first used it.
            Assert.True(Admin("audit.list", null).AsArray().Any(x => (string)x["action"] == "oidc.admit" && (string)x["actor"] == "dana" && (string)x["details"]["by"] == "allowedDomains"), "the audit says which list admitted the sign-in");
            subOverride = "someone-else";
            try
            {
                err = null;
                try { SsoLogin(TestDir.New("dana4"), "dana@example.com", "[\"staff\"]", out st); } catch (UserFacingException e) { err = e; }
                Assert.True(err != null && err.Message.Contains("different account"), "a recycled address (new sub) can't take dana over: " + (err == null ? "signed in" : err.Message));
                Assert.True(Admin("audit.list", null).AsArray().Any(x => (string)x["action"] == "oidc.callback" && (string)x["result"] == "denied" && ((string)x["details"]["reason"]).Contains("different account")), "the refusal is audited");
                Admin("sso.unbind", UserArg("dana"));
                Assert.True(Admin("audit.list", null).AsArray().Any(x => (string)x["action"] == "sso.unbind" && (string)x["target"] == "dana"), "unbinding is audited");
                NodeHome dana5 = SsoLogin(TestDir.New("dana5"), "dana@example.com", "[\"staff\"]", out st);
                Assert.Equal("dana", (string)dana5.Cfg["user"], "after an admin unbinds it, the replaced account can sign in");
            }
            finally { subOverride = null; try { Admin("sso.unbind", UserArg("dana")); } catch (UserFacingException) { } }
        }

        static HttpResponseMessage Scim(string method, string path, string token, string body)
        {
            HttpRequestMessage m = new HttpRequestMessage(new HttpMethod(method), "http://127.0.0.1:" + srv.ApiPort + "/scim/v2/default/" + path);
            if (token != null) m.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
            if (body != null) m.Content = new StringContent(body, Encoding.UTF8, "application/scim+json");
            return http.SendAsync(m).GetAwaiter().GetResult();
        }

        static JsonObject Body(HttpResponseMessage r) { return (JsonObject)JsonNode.Parse(r.Content.ReadAsStringAsync().GetAwaiter().GetResult()); }

        [Test]
        public static void I05_Scim()
        {
            Assert.Equal(401, (int)Scim("GET", "Users", null, null).StatusCode, "no token: 401");
            Assert.Equal(401, (int)Scim("GET", "Users", "kwscim_wrong", null).StatusCode, "wrong token: 401");
            string tok = (string)Admin("scim.token", null)["token"];
            HttpResponseMessage r = Scim("POST", "Users", tok, "{\"schemas\":[\"urn:ietf:params:scim:schemas:core:2.0:User\"],\"userName\":\"erin@example.com\",\"active\":true}");
            Assert.Equal(201, (int)r.StatusCode, "user created");
            string uid = (string)Body(r)["id"];
            r = Scim("POST", "Groups", tok, "{\"displayName\":\"Staff\",\"members\":[{\"value\":\"" + uid + "\"}]}");
            Assert.Equal(201, (int)r.StatusCode, "group created");
            Assert.Equal(1, (int)Body(Scim("GET", "Users?filter=" + Uri.EscapeDataString("userName eq \"erin@example.com\""), tok, null))["totalResults"], "filter by userName");
            NodeHome erin = NodeHome.Enroll(TestDir.New("erin"), server, Token("erin", null), "user", "erin-pc");
            using (Client c = new Client(erin)) Assert.Equal("ping-echo", Echo(c, "echo"), "SCIM group 'staff' gives access");
            r = Scim("PATCH", "Users/" + uid, tok, "{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:PatchOp\"],\"Operations\":[{\"op\":\"replace\",\"path\":\"active\",\"value\":false}]}");
            Assert.Equal(200, (int)r.StatusCode, "deactivated");
            Assert.True(((JsonArray)Admin("nodes.list", null)).Any(x => (string)x["name"] == "erin-pc" && (bool)x["revoked"]), "A8: deactivation revokes the devices");
            UserFacingException e = Assert.Throws<UserFacingException>(delegate { NodeHome.Enroll(TestDir.New("erin2"), server, Token("erin", null), "user", "erin-2"); }, "deactivated user can't enroll");
            Assert.True(e.Message.Contains("deactivated"), e.Message);
        }

        [Test]
        public static void I06_Posture()
        {
            Func<string, string, string> saved = PostureCollector.Run;
            try
            {
                string bitlocker = "2";
                PostureCollector.Run = delegate (string f, string a)
                {
                    if (f == "netsh") return "Domain Profile Settings:\r\nState  ON\r\nPrivate Profile Settings:\r\nState  ON\r\nPublic Profile Settings:\r\nState  ON\r\n";
                    if (f == "powershell") return bitlocker;
                    if (f == "lsblk") return bitlocker == "1" ? "crypt /\n" : "part /\n";
                    if (f == "fdesetup") return bitlocker == "1" ? "true" : "false";
                    if (f.EndsWith("socketfilterfw")) return "Firewall is enabled. (State = 1)";
                    return null;
                };
                UserFacingException e = Assert.Throws<UserFacingException>(delegate { Echo(alice, "secure"); }, "encryption off");
                Assert.True(e.Message.Contains("disk encryption is off"), "says which check failed: " + e.Message);
                if (Os.Family == "windows" || Os.Family == "macos")
                {
                    bitlocker = "1";
                    Assert.Equal("ping-secure", Echo(alice, "secure"), "compliant device allowed (stale report refreshed automatically)");
                }
                else if (Os.Family == "linux")
                {
                    // Linux reports the firewall as unknown (its state needs root), so 'staff-secure' (firewall: true)
                    // must refuse even with the disk encrypted: fail closed, naming the check and why.
                    bitlocker = "1";
                    e = Assert.Throws<UserFacingException>(delegate { Echo(alice, "secure"); }, "Linux: firewall unknown");
                    Assert.True(e.Message.Contains("firewall state could not be checked") && e.Message.Contains("on Linux"), "says which check and why: " + e.Message);
                }
            }
            finally { PostureCollector.Run = saved; }
        }

        [Test]
        public static void I07_NodeSigningLock()
        {
            using (SigningKey lk = SigningKey.Generate(false))
            {
                NodeLock.Pin(connHome.Dir, "default", lk.Public);
                try
                {
                    UserFacingException e = Assert.Throws<UserFacingException>(delegate { Echo(alice, "echo"); }, "unsigned device refused by the connector");
                    Assert.True(e.Message.Contains("lock"), "names the lock: " + e.Message);
                    JsonObject p = new JsonObject(); p["id"] = (string)aliceHome.Cfg["nodeId"]; p["sig"] = NodeLock.SignDevice(lk, "default", aliceHome.Key.Public.Fingerprint);
                    Admin("lock.attach", p);
                    Assert.Equal("ping-echo", Echo(alice, "echo"), "signed device allowed");
                    using (SigningKey fake = SigningKey.Generate(false))
                    {
                        p["sig"] = NodeLock.SignDevice(fake, "default", aliceHome.Key.Public.Fingerprint);   // a compromised control plane forging one
                        Admin("lock.attach", p);
                        Assert.Throws<UserFacingException>(delegate { Echo(alice, "echo"); }, "signature by another key refused");
                    }
                }
                finally { NodeLock.Disable(connHome.Dir, NodeLock.DisableStatement(lk, "default")); }
                Assert.Equal("ping-echo", Echo(alice, "echo"), "lock off again");
            }
        }

        [Test]
        public static void I08_GuestInvite()
        {
            JsonObject p = new JsonObject(); p["kind"] = "user"; p["user"] = "gary"; p["guest"] = true; p["accessDays"] = 3;
            JsonObject r = (JsonObject)Admin("token.create", p);
            Assert.True(((string)r["invite"]).StartsWith("keyway login --token kwe1."), "invite command");
            NodeHome g = NodeHome.Enroll(TestDir.New("gary"), server, (string)r["token"], "user", "gary-laptop");
            long exp = (long)g.Cfg["keyExpiresAt"];
            Assert.True(exp > Clock.Unix() + 2 * 86400 && exp < Clock.Unix() + 4 * 86400, "guest device expires after 3 days");
            using (Client c = new Client(g))
            {
                Assert.True(c.Call("whoami", null)["groups"].AsArray().Any(x => (string)x == "guests"), "in group guests");
                Assert.Equal("ping-echo", Echo(c, "echo"), "guest rule works");
            }
            Assert.Throws<UserFacingException>(delegate { NodeHome.Enroll(TestDir.New("gary2"), server, (string)r["token"], "user", "x"); }, "invite is single-use");
        }

        [Test]
        public static void I09_SiteScopedAdminRole()
        {
            NodeHome carol = NodeHome.Enroll(TestDir.New("carol"), server, Token("carol", null), "user", "carol-pc");
            JsonObject pt = new JsonObject(); pt["kind"] = "connector"; pt["site"] = "paris";
            NodeHome paris = NodeHome.Enroll(TestDir.New("parisconn"), server, (string)Admin("token.create", pt)["token"], "connector", "paris-gw");
            using (Mux m = carol.Connect("admin"))
            {
                JsonArray nodes = (JsonArray)m.Call("nodes.list", new JsonObject(), 10000);
                Assert.True(nodes.Count >= 1 && nodes.All(x => (string)x["site"] == "office"), "sees only office nodes");
                JsonObject p = new JsonObject(); p["id"] = (string)paris.Cfg["nodeId"];
                Assert.Throws<UserFacingException>(delegate { m.Call("nodes.revoke", p, 10000); }, "can't revoke in paris");
                Assert.True(Assert.Throws<UserFacingException>(delegate { m.Call("audit.list", new JsonObject(), 10000); }, "no audit").Message.Contains("audit"), "ability not in role");
                Assert.Throws<UserFacingException>(delegate { m.Call("policy.set", new JsonObject(), 10000); }, "no policy changes");
                m.Call("sessions.list", new JsonObject(), 10000);
            }
        }

        [Test]
        public static void I10_AnomalyAlerts()
        {
            lock (hooks) hooks.Clear();
            NodeHome.Enroll(TestDir.New("alice2"), server, Token("alice", null), "user", "alice-tablet");
            for (int i = 0; i < 10; i++) { try { alice.Call("open", (JsonObject)JsonNode.Parse("{\"resource\":\"paris-db\"}")); } catch (UserFacingException) { } }
            WaitFor(delegate { lock (hooks) return hooks.Any(x => x.Contains("new device")) && hooks.Any(x => x.Contains("refused 10 times")); }, "new-device and refusal-burst alerts");
        }

        [Test]
        public static void I10b_AnomalyPrefixAndHour()
        {
            lock (hooks) hooks.Clear();
            Tenant t = srv.St.Tenant("default"); Policy pol = srv.PolicyFor("default");
            Func<DateTime> saved = Clock.Now;
            try
            {
                DateTime day = new DateTime(2026, 12, 1, 10, 0, 0, DateTimeKind.Utc);
                for (int i = 0; i < 30; i++) { DateTime d = day.AddDays(i); Clock.Now = delegate { return d; }; srv.AnomalyConnect(t, pol, "zed", IPAddress.Parse("10.1.2.3"), true); }
                lock (hooks) Assert.True(hooks.Count == 0, "the first prefix and a regular hour raise nothing");
                Clock.Now = delegate { return day.AddDays(31).AddHours(-7); };   // 03:00 UTC, never seen
                srv.AnomalyConnect(t, pol, "zed", IPAddress.Parse("198.51.100.7"), true);
            }
            finally { Clock.Now = saved; }
            WaitFor(delegate { lock (hooks) return hooks.Any(x => x.Contains("new network prefix 198.51.100.0/24")) && hooks.Any(x => x.Contains("03:00 UTC")); }, "prefix and hour alerts");
        }

        [Test]
        public static void I11_SshCommandRules()
        {
            string pub;
            using (ECDsa k = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                ECParameters ep = k.ExportParameters(false);
                MemoryStream m = new MemoryStream();
                Action<byte[]> str = delegate (byte[] b) { m.Write(Bin.U32((uint)b.Length), 0, 4); m.Write(b, 0, b.Length); };
                str(Bin.Utf8("ecdsa-sha2-nistp256")); str(Bin.Utf8("nistp256")); str(Bin.Concat(new byte[] { 4 }, ep.Q.X, ep.Q.Y));
                pub = "ecdsa-sha2-nistp256 " + Convert.ToBase64String(m.ToArray()) + " test";
            }
            JsonObject p = new JsonObject(); p["resource"] = "ssh-box"; p["publicKey"] = pub;
            JsonObject r = (JsonObject)alice.Call("sshcert", p);
            string blob = Encoding.UTF8.GetString(Convert.FromBase64String(((string)r["certificate"]).Split(' ')[1]));
            Assert.True(blob.Contains("force-command") && blob.Contains("/usr/local/bin/backup-only"), "force-command critical option");
            Assert.False(blob.Contains("permit-pty") || blob.Contains("permit-port-forwarding"), "no pty, no forwarding");
            Assert.True(blob.Contains("alice-sudo") && blob.Contains("\u0005alice"), "per-person principal and the sudo principal");
            if (Os.OnPath("ssh-keygen"))
            {
                string f = Path.Combine(TestDir.New("cert"), "id-cert.pub");
                File.WriteAllText(f, (string)r["certificate"] + "\n");
                System.Diagnostics.ProcessStartInfo si = new System.Diagnostics.ProcessStartInfo("ssh-keygen", "-L -f \"" + f + "\"");
                si.RedirectStandardOutput = true; si.UseShellExecute = false;
                using (System.Diagnostics.Process pr = System.Diagnostics.Process.Start(si))
                {
                    string o = pr.StandardOutput.ReadToEnd(); pr.WaitForExit();
                    Assert.True(o.Contains("force-command /usr/local/bin/backup-only"), "ssh-keygen reads the force-command: " + o);
                }
            }
        }

        [Test]
        public static void I99_Shutdown()
        {
            connector.Dispose(); alice.Dispose(); srv.Dispose(); idp.Dispose(); idpKey.Dispose();
        }
    }
}
