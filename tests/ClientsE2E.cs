// SPDX-License-Identifier: Apache-2.0
// B3 end-to-end on 127.0.0.1 with its own server: file sending (A14), the local web UI (A16), browser access with
// identity headers (A15, F29), .rdp files (F35), dev-setup (F39), autostart (T3, C9) and live view (F31).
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
    public static class ClientsE2E
    {
        static KeywayServer srv;
        static string srvData;
        static int echoPort;
        static string server;
        static NodeHome conn, alice, bob, carol;
        static Connector connector;
        static Client ac;
        static HttpLite idp, app;
        static RSA idpKey;
        static string nextEmail = "alice@example.com";
        static readonly Dictionary<string, JsonObject> codes = new Dictionary<string, JsonObject>();

        static JsonNode Admin(string m, JsonObject p) { return srv.AdminRpc("default", "test-admin", true, m, p ?? new JsonObject()); }
        static NodeHome User(string name)
        {
            JsonObject p = new JsonObject(); p["kind"] = "user"; p["user"] = name;
            return NodeHome.Enroll(TestDir.New("cl" + name), server, (string)Admin("token.create", p)["token"], "user", name + "-pc");
        }
        static void WaitFor(Func<bool> c, string what) { for (int i = 0; i < 200; i++) { if (c()) return; Thread.Sleep(50); } throw new Exception("timed out waiting for " + what); }
        static string IdpBase { get { return "http://127.0.0.1:" + idp.Port; } }

        static string RoundTrip(Stream s, string msg)
        {
            byte[] m = Bin.Utf8(msg);
            s.Write(m, 0, m.Length); s.Flush();
            byte[] buf = new byte[m.Length]; int got = 0;
            while (got < m.Length) { int n = s.Read(buf, got, buf.Length - got); if (n <= 0) break; got += n; }
            return Bin.Str(Bin.Slice(buf, 0, got));
        }

        // The identity provider: /authorize "signs in" nextEmail at once and redirects back with a code.
        static HttpResp Idp(HttpReq req)
        {
            if (req.Path == "/.well-known/openid-configuration")
                return HttpResp.Json(200, "{\"issuer\":\"" + IdpBase + "\",\"authorization_endpoint\":\"" + IdpBase + "/authorize\",\"token_endpoint\":\"" + IdpBase + "/token\",\"jwks_uri\":\"" + IdpBase + "/jwks\"}");
            if (req.Path == "/jwks") { JsonObject o = new JsonObject(); o["keys"] = IdentityUnitTests.Jwks(idpKey, "k1"); return HttpResp.Json(200, o.ToJsonString()); }
            if (req.Path == "/authorize")
            {
                string code = "c" + Bin.Hex(Bin.Random(4));
                JsonObject c = new JsonObject(); c["nonce"] = req.Q("nonce"); c["challenge"] = req.Q("code_challenge"); c["email"] = nextEmail;
                lock (codes) codes[code] = c;
                HttpResp r = HttpResp.Text(302, "text/plain", "");
                r.ExtraHeaders.Add("Location: " + req.Q("redirect_uri") + "?state=" + Uri.EscapeDataString(req.Q("state")) + "&code=" + code);
                return r;
            }
            if (req.Path == "/token")
            {
                Dictionary<string, string> f = new Dictionary<string, string>();
                foreach (string kv in Bin.Str(req.Body).Split('&')) { int e = kv.IndexOf('='); if (e > 0) f[Uri.UnescapeDataString(kv.Substring(0, e))] = Uri.UnescapeDataString(kv.Substring(e + 1).Replace('+', ' ')); }
                JsonObject c;
                lock (codes) { if (!codes.TryGetValue(f["code"], out c)) return HttpResp.Json(400, "{\"error\":\"invalid_grant\"}"); codes.Remove(f["code"]); }
                if (Pkce.Challenge(f["code_verifier"]) != (string)c["challenge"]) return HttpResp.Json(400, "{\"error\":\"invalid_grant\"}");
                JsonObject claims = new JsonObject();
                claims["iss"] = IdpBase; claims["aud"] = "keyway"; claims["sub"] = (string)c["email"]; claims["email"] = (string)c["email"]; claims["email_verified"] = true;
                claims["nonce"] = (string)c["nonce"]; claims["iat"] = Clock.Unix(); claims["exp"] = Clock.Unix() + 300;
                return HttpResp.Json(200, "{\"id_token\":\"" + IdentityUnitTests.MakeJwt(idpKey, "RS256", claims, "k1") + "\"}");
            }
            return HttpResp.Json(404, "{}");
        }

        // The internal web application behind browser access: echoes what it was sent.
        static HttpResp App(HttpReq req)
        {
            if (req.Path == "/go") { HttpResp g = HttpResp.Text(302, "text/plain", ""); g.ExtraHeaders.Add("Location: /landed"); return g; }
            JsonObject o = new JsonObject();
            o["path"] = req.Path; o["query"] = req.Query; o["method"] = req.Method; o["body"] = Bin.Str(req.Body);
            JsonObject h = new JsonObject(); foreach (KeyValuePair<string, string> kv in req.Headers) h[kv.Key.ToLowerInvariant()] = kv.Value; o["headers"] = h;
            HttpResp r = HttpResp.Json(200, o.ToJsonString());
            r.ExtraHeaders.Add("Set-Cookie: appsession=xyz; Path=/; HttpOnly");
            return r;
        }

        [Test]
        public static void C01_Setup()
        {
            idpKey = RSA.Create(2048);
            idp = new HttpLite("127.0.0.1:0", Idp, false);
            app = new HttpLite("127.0.0.1:0", App, false);
            TcpListener l = new TcpListener(IPAddress.Loopback, 0); l.Start(); echoPort = ((IPEndPoint)l.LocalEndpoint).Port;
            Thread et = new Thread(delegate () { while (true) { TcpClient c = l.AcceptTcpClient(); ThreadPool.QueueUserWorkItem(delegate { using (c) { NetworkStream s = c.GetStream(); byte[] b = new byte[4096]; int n; try { while ((n = s.Read(b, 0, b.Length)) > 0) s.Write(b, 0, n); } catch (Exception) { } } }); } });
            et.IsBackground = true; et.Start();
            string data = TestDir.New("clsrv");
            srvData = data;
            ServerConfig cfg = new ServerConfig();
            cfg.Listen = "127.0.0.1:0"; cfg.RelayListen = "127.0.0.1:0"; cfg.ConsoleListen = "127.0.0.1:0"; cfg.ApiListen = "127.0.0.1:0"; cfg.MonitorSeconds = 3600;
            KeywayServer.Init(data, cfg);
            srv = new KeywayServer(data);
            srv.Start();
            server = "127.0.0.1:" + srv.ControlPort;
            string ep = "127.0.0.1:" + echoPort, ap = "127.0.0.1:" + app.Port;
            string pol = @"{
  ""version"": 1,
  ""groups"": { ""staff"": { ""users"": [""alice"", ""bob""] } },
  ""sites"": { ""office"": {} },
  ""resources"": {
    ""echo"":  { ""site"": ""office"", ""address"": """ + ep + @""", ""protocol"": ""tcp"" },
    ""taped"": { ""site"": ""office"", ""address"": """ + ep + @""", ""protocol"": ""tcp"" },
    ""desk"":  { ""site"": ""office"", ""address"": """ + ep + @""", ""protocol"": ""rdp"" },
    ""box"":   { ""site"": ""office"", ""address"": """ + ep + @""", ""protocol"": ""ssh"" },
    ""wiki"":  { ""site"": ""office"", ""address"": """ + ap + @""", ""protocol"": ""http"", ""browser"": true, ""injectHeaders"": { ""Authorization"": ""secret:wiki-token"" } },
    ""vault"": { ""site"": ""office"", ""address"": """ + ap + @""", ""protocol"": ""http"", ""browser"": true }
  },
  ""rules"": [
    { ""name"": ""staff"", ""who"": [""group:staff""], ""to"": [""resource:echo"", ""resource:desk"", ""resource:box"", ""resource:wiki"", ""share:*/inbox""], ""as"": ""{user}"" },
    { ""name"": ""taped"", ""who"": [""group:staff""], ""to"": [""resource:taped""], ""record"": true },
    { ""name"": ""vault"", ""who"": [""group:staff""], ""to"": [""resource:vault""], ""require"": { ""posture"": { ""diskEncrypted"": true } } }
  ],
  ""identity"": { ""oidc"": { ""issuer"": """ + IdpBase + @""", ""clientId"": ""keyway"", ""redirectUri"": ""http://127.0.0.1:" + srv.ApiPort + @"/oidc/callback"", ""allowedDomains"": [""example.com""] } }
}";
            JsonObject p = new JsonObject(); p["json"] = pol; Admin("policy.set", p);
            JsonObject sec = new JsonObject(); sec["name"] = "wiki-token"; sec["value"] = "Bearer wiki-s3cret"; Admin("secrets.set", sec);
            JsonObject ct = new JsonObject(); ct["kind"] = "connector"; ct["site"] = "office";
            conn = NodeHome.Enroll(TestDir.New("clconn"), server, (string)Admin("token.create", ct)["token"], "connector", "office-gw");
            connector = new Connector(conn);
            connector.Start();
            alice = User("alice"); bob = User("bob"); carol = User("carol");
            ac = new Client(alice);
            WaitFor(delegate { return ((JsonArray)Admin("nodes.list", null)).Any(x => (bool)x["online"] && (string)x["kind"] == "connector"); }, "connector online");
        }

        [Test]
        public static void C02_FileSend()
        {
            Assert.Equal("passwd", FileInbox.SafeName("../../etc/passwd"), "no paths");
            Assert.Equal("passwd", FileInbox.SafeName("..\\..\\etc\\passwd"), "no Windows paths");
            Assert.Equal("file-CON.txt", FileInbox.SafeName("CON.txt"), "no reserved device names");
            Assert.Equal("hidden", FileInbox.SafeName(".hidden"), "no hidden or dot-dot names");
            Assert.Equal("file-", FileInbox.SafeName(""), "never empty");
            string inboxDir = TestDir.New("inbox");
            using (FileInbox inbox = new FileInbox(inboxDir, 1024 * 1024, null))
            {
                Connector rc = new Connector(bob);
                rc.Shares = new Dictionary<string, string>(); rc.Shares[FileInbox.ShareName] = "127.0.0.1:" + inbox.Port;
                rc.SharesWithSender.Add(FileInbox.ShareName);
                rc.Start();
                try
                {
                    WaitFor(delegate { return Admin("audit.list", null).AsArray().Any(x => (string)x["action"] == "share.online" && (string)x["target"] == "bob"); }, "bob receiving");
                    string src = Path.Combine(TestDir.New("send"), "report Q4.pdf");
                    byte[] content = Bin.Random(300000);
                    File.WriteAllBytes(src, content);
                    string sum = FileInbox.Send(ac, "bob", src, null);
                    string got = Path.Combine(inboxDir, "alice", "report Q4.pdf");
                    Assert.True(File.Exists(got), "arrived in the sender's folder (sender named by bob's own connector)");
                    Assert.True(File.ReadAllBytes(got).SequenceEqual(content), "same bytes");
                    Assert.Equal(Bin.Hex(SHA256.HashData(content)), sum, "checksum");
                    FileInbox.Send(ac, "bob", src, null);
                    Assert.True(File.Exists(Path.Combine(inboxDir, "alice", "report Q4 (1).pdf")), "never overwrites");
                    string big = Path.Combine(TestDir.New("send2"), "big.bin");
                    File.WriteAllBytes(big, new byte[2 * 1024 * 1024]);
                    UserFacingException e = Assert.Throws<UserFacingException>(delegate { FileInbox.Send(ac, "bob", big, null); }, "over the receiver's limit");
                    Assert.True(e.Message.Contains("larger"), e.Message);
                    using (Client cc = new Client(carol)) Assert.Throws<UserFacingException>(delegate { FileInbox.Send(cc, "bob", src, null); }, "carol has no share:*/inbox rule");
                    Assert.False(Directory.GetFiles(inboxDir, "*.part", SearchOption.AllDirectories).Any(), "no partial files left");
                }
                finally { rc.Dispose(); }
            }
        }

        static HttpResponseMessage Ui(HttpClient h, LocalUi ui, string method, string path, string cookie, string origin, string body, string host)
        {
            HttpRequestMessage m = new HttpRequestMessage(new HttpMethod(method), "http://127.0.0.1:" + ui.Port + path);
            if (cookie != null) m.Headers.TryAddWithoutValidation("Cookie", cookie);
            if (origin != null) m.Headers.TryAddWithoutValidation("Origin", origin);
            if (host != null) m.Headers.Host = host;
            if (body != null) m.Content = new StringContent(body, Encoding.UTF8, "application/json");
            return h.SendAsync(m).GetAwaiter().GetResult();
        }

        [Test]
        public static void C03_LocalUi()
        {
            HttpClientHandler hh = new HttpClientHandler(); hh.AllowAutoRedirect = false; hh.UseCookies = false;
            using (HttpClient h = new HttpClient(hh))
            using (LocalUi ui = new LocalUi(ac, 0, null))
            {
                Assert.Equal(403, (int)Ui(h, ui, "GET", "/api/resources", null, null, null, null).StatusCode, "no secret, no access");
                Assert.Equal(403, (int)Ui(h, ui, "GET", "/?t=wrong", null, null, null, null).StatusCode, "wrong secret");
                HttpResponseMessage r = Ui(h, ui, "GET", ui.Url.Substring(ui.Url.IndexOf("/?")), null, null, null, null);
                Assert.Equal(303, (int)r.StatusCode, "secret link sets the cookie");
                string setCookie = r.Headers.GetValues("Set-Cookie").First();
                Assert.True(setCookie.Contains("HttpOnly") && setCookie.Contains("SameSite=Strict"), setCookie);
                string cookie = setCookie.Split(';')[0];
                Assert.Equal(421, (int)Ui(h, ui, "GET", "/api/status", cookie, null, null, "evil.example:" + ui.Port).StatusCode, "DNS rebinding: other Host refused");
                Assert.True(Ui(h, ui, "GET", "/", cookie, null, null, null).Headers.GetValues("Content-Security-Policy").First().Contains("default-src 'self'"), "strict CSP");
                JsonArray res = (JsonArray)JsonNode.Parse(Ui(h, ui, "GET", "/api/resources", cookie, null, null, null).Content.ReadAsStringAsync().GetAwaiter().GetResult());
                Assert.True(res.Any(x => (string)x["resource"] == "echo"), "lists resources");
                string open = "{\"resource\":\"echo\"}";
                Assert.Equal(403, (int)Ui(h, ui, "POST", "/api/open", cookie, null, open, null).StatusCode, "POST without Origin refused (CSRF)");
                Assert.Equal(403, (int)Ui(h, ui, "POST", "/api/open", cookie, "http://evil.example", open, null).StatusCode, "POST from another origin refused");
                r = Ui(h, ui, "POST", "/api/open", cookie, "http://127.0.0.1:" + ui.Port, open, null);
                Assert.Equal(200, (int)r.StatusCode, "open");
                int port = (int)JsonNode.Parse(r.Content.ReadAsStringAsync().GetAwaiter().GetResult())["port"];
                using (TcpClient t = new TcpClient()) { t.Connect(IPAddress.Loopback, port); Assert.Equal("via-ui", RoundTrip(t.GetStream(), "via-ui"), "the forward works"); }
                r = Ui(h, ui, "POST", "/api/open", cookie, "http://127.0.0.1:" + ui.Port, "{\"resource\":\"nope\"}", null);
                Assert.Equal(400, (int)r.StatusCode, "errors come back as plain messages");
            }
        }

        [Test]
        public static void C04_BrowserAccess()
        {
            CookieContainer jar = new CookieContainer();
            HttpClientHandler hh = new HttpClientHandler(); hh.CookieContainer = jar; hh.AllowAutoRedirect = true;
            string b = "http://127.0.0.1:" + srv.ApiPort + "/b/default/";
            using (HttpClient h = new HttpClient(hh))
            {
                HttpRequestMessage m = new HttpRequestMessage(HttpMethod.Get, b + "wiki/page?x=1");
                m.Headers.TryAddWithoutValidation("X-Keyway-User", "root");   // spoofing attempt
                HttpResponseMessage r = h.SendAsync(m).GetAwaiter().GetResult();
                Assert.Equal(200, (int)r.StatusCode, "sign-in then the app: " + r.Content.ReadAsStringAsync().GetAwaiter().GetResult());
                // after SSO the browser lands on the resource root; request the page again with the session
                HttpRequestMessage again = new HttpRequestMessage(HttpMethod.Get, b + "wiki/page?x=1");
                again.Headers.TryAddWithoutValidation("Authorization", "Bearer from-the-browser");
                r = h.SendAsync(again).GetAwaiter().GetResult();
                JsonObject seen = (JsonObject)JsonNode.Parse(r.Content.ReadAsStringAsync().GetAwaiter().GetResult());
                Assert.Equal("/page", (string)seen["path"], "prefix stripped");
                Assert.Equal("x=1", (string)seen["query"], "query kept");
                JsonObject hd = (JsonObject)seen["headers"];
                Assert.Equal("alice", (string)hd["x-keyway-user"], "F29: user header from the SSO identity, not the browser");
                Assert.True(((string)hd["x-keyway-groups"]).Contains("staff"), "groups header");
                Assert.Equal("Bearer wiki-s3cret", (string)hd["authorization"], "F29: injected secret replaces what the browser sent");
                Assert.False(((JsonArray)Admin("secrets.list", null)).ToJsonString().Contains("s3cret") || File.ReadAllText(Path.Combine(srvData, "store.json")).Contains("wiki-s3cret"), "secret sealed at rest, never listed");
                Ticket asr = Ticket.Verify((string)hd["x-keyway-assertion"], "assertion", srv.Key.Public);
                Assert.Equal("alice", asr.Get("user"), "signed assertion the app can verify");
                Assert.True(hd["cookie"] == null || !((string)hd["cookie"]).Contains("kwb="), "the Keyway session cookie never reaches the app");
                Assert.True(r.Headers.GetValues("Set-Cookie").Any(x => x.Contains("Path=/b/default/wiki/")), "app cookies stay inside the resource path");
                r = h.PostAsync(b + "wiki/form", new StringContent("a=1", Encoding.UTF8, "application/x-www-form-urlencoded")).GetAwaiter().GetResult();
                Assert.Equal("a=1", (string)JsonNode.Parse(r.Content.ReadAsStringAsync().GetAwaiter().GetResult())["body"], "POST bodies forwarded");
                HttpClientHandler nh = new HttpClientHandler(); nh.CookieContainer = jar; nh.AllowAutoRedirect = false;
                using (HttpClient h2 = new HttpClient(nh))
                    Assert.Equal("/b/default/wiki/landed", h2.GetAsync(b + "wiki/go").GetAwaiter().GetResult().Headers.Location.ToString(), "redirects rewritten into the prefix");
                r = h.GetAsync(b + "vault/").GetAwaiter().GetResult();
                Assert.Equal(403, (int)r.StatusCode, "a posture rule never matches a browser (no device)");
                Assert.Equal(404, (int)h.GetAsync(b + "echo/").GetAwaiter().GetResult().StatusCode, "only resources marked browser: true");
            }
            Assert.True(Admin("audit.list", null).AsArray().Any(x => (string)x["action"] == "browser.signin" && (string)x["actor"] == "alice@browser"), "sign-in audited");
            Assert.True(Admin("audit.list", null).AsArray().Any(x => (string)x["action"] == "connect" && (string)x["target"] == "wiki" && x["details"] != null && (string)x["details"]["route"] == "browser"), "access audited");
            // A callback in another browser (without the binding cookie) is refused.
            HttpClientHandler ah = new HttpClientHandler(); ah.AllowAutoRedirect = false; ah.UseCookies = false;
            using (HttpClient h = new HttpClient(ah))
            {
                HttpResponseMessage r = h.GetAsync(b + "login?to=wiki").GetAwaiter().GetResult();
                string idpUrl = r.Headers.Location.ToString();
                string cb = h.GetAsync(idpUrl).GetAwaiter().GetResult().Headers.Location.ToString();
                Assert.Equal(403, (int)h.GetAsync(cb).GetAwaiter().GetResult().StatusCode, "login CSRF / fixation refused");
            }
        }

        [Test]
        public static void C05_RdpDevSetupAutostart()
        {
            string rdp = DevSetup.RdpFile(13389, "alice");
            Assert.True(rdp.Contains("full address:s:127.0.0.1:13389") && rdp.Contains("username:s:alice") && rdp.Contains("drivestoredirect:s:\r\n"), "rdp file, no drive redirection");
            Assert.False(DevSetup.RdpFile(1, "x\r\nalternate shell:s:cmd").Contains("alternate shell"), "no injected settings");
            string dir = TestDir.New("devsetup");
            List<string> files = DevSetup.Write(dir, (JsonArray)ac.Call("ls", null), "keyway", alice.Dir, 13389);
            Assert.True(File.ReadAllText(Path.Combine(dir, "ssh_config")).Contains("Host box.keyway") && File.ReadAllText(Path.Combine(dir, "ssh_config")).Contains("User alice"), "ssh entry with the {user} account");
            Assert.True(File.Exists(Path.Combine(dir, "desk.rdp")), "rdp file for the RDP resource");
            Assert.True(File.ReadAllText(Path.Combine(dir, "README.txt")).Contains("Include"), "readme with the Include line");
            JsonArray fake = (JsonArray)JsonNode.Parse("[{\"resource\":\"pg-main\",\"protocol\":\"db\"},{\"resource\":\"prod\",\"protocol\":\"k8s\"},{\"resource\":\"bad name\",\"protocol\":\"tcp\"}]");
            string d2 = TestDir.New("devsetup2");
            DevSetup.Write(d2, fake, "keyway", alice.Dir, 13389);
            Assert.True(File.ReadAllText(Path.Combine(d2, "keyway.env")).Contains("KEYWAY_PG_MAIN_PORT=14389") && !File.ReadAllText(Path.Combine(d2, "keyway.env")).Contains("BAD"), "env file with fixed ports, unsafe names skipped");
            Assert.True(File.ReadAllText(Path.Combine(d2, "pg_service.conf")).Contains("[pg-main]\nhost=127.0.0.1\nport=14389"), "pg_service entry");
            Assert.True(File.ReadAllText(Path.Combine(d2, "kubeconfig-clusters.yaml")).Contains("server: https://127.0.0.1:14390"), "kubeconfig cluster stub");
            string home = TestDir.New("asuser");
            AutostartPlan w = Autostart.Plan("windows", new string[] { "C:\\kw\\keyway.exe" }, "C:\\kw home", 1080, home, Path.Combine(home, "AppData"));
            Assert.Equal("owner", w.Mode, "C9: owner check on Windows");
            Assert.True(w.File.EndsWith("Startup" + Path.DirectorySeparatorChar + "Keyway up.cmd") && w.Content.Contains("\"--local-auth\" \"owner\""), w.Content);
            AutostartPlan lx = Autostart.Plan("linux", new string[] { "/usr/bin/dotnet", "/opt/keyway/keyway.dll" }, "/home/a/.keyway", 1080, "/home/a", null);
            Assert.Equal("secret", lx.Mode, "C9: secret mode elsewhere");
            Assert.True(lx.Content.Contains("\"--local-auth\" \"secret\"") && lx.File.Contains("systemd"), lx.Content);
            AutostartPlan mac = Autostart.Plan("macos", new string[] { "/usr/local/bin/keyway" }, "/Users/a/.keyway", 1080, "/Users/a", null);
            Assert.True(mac.Content.Contains("<string>secret</string>") && mac.File.EndsWith("dev.keyway.up.plist"), mac.Content);
            Assert.False(w.Content.Contains("no-local-auth") || lx.Content.Contains("no-local-auth") || mac.Content.Contains("no-local-auth"), "never without local auth");
            Assert.Throws<UserFacingException>(delegate { Autostart.Plan("freebsd", new string[] { "keyway" }, "/h", 1080, "/h", null); }, "honest refusal on other systems");
            Assert.Throws<UserFacingException>(delegate { Autostart.Plan("windows", new string[] { "C:\\a\"&calc&\"" }, "h", 1080, home, home); }, "no quote injection");
        }

        [Test]
        public static void C06_LiveView()
        {
            string route; JsonObject info;
            using (Stream s = ac.Connect("taped", null, out route, out info))
            {
                RoundTrip(s, "hello-live-view");
                string sid = (string)info["sid"];
                WaitFor(delegate { JsonObject p = new JsonObject(); p["sid"] = sid; JsonNode r = Admin("sessions.watch", p); return r["data"] != null && Bin.Str(Convert.FromBase64String((string)r["data"])).Contains("hello-live-view"); }, "live data");
                Assert.True(Admin("audit.list", null).AsArray().Any(x => (string)x["action"] == "session.watch"), "watching is audited");
            }
            using (Stream s = ac.Connect("echo", null, out route, out info))
            {
                RoundTrip(s, "private");
                JsonObject p = new JsonObject(); p["sid"] = (string)info["sid"];
                WaitFor(delegate { return Admin("sessions.list", null).AsArray().Any(x => (string)x["sid"] == (string)info["sid"]); }, "session listed");
                UserFacingException e = Assert.Throws<UserFacingException>(delegate { Admin("sessions.watch", p); }, "unrecorded sessions cannot be watched");
                Assert.True(e.Message.Contains("not recorded"), e.Message);
            }
        }

        [Test]
        public static void C07_ClientMcp()
        {
            Func<ClientMcp, string, string> run = delegate (ClientMcp m, string lines) { StringWriter w = new StringWriter(); m.Server.Run(new StringReader(lines), w); return w.ToString(); };
            using (ClientMcp ro = new ClientMcp(ac, false))
            {
                string o = run(ro, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"keyway_ls\",\"arguments\":{}}}\n{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"keyway_forward\",\"arguments\":{\"resource\":\"echo\"}}}");
                string[] l = o.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
                Assert.False(l[0].Contains("\"keyway_forward\""), "read-only by default");
                Assert.True(l[1].Contains("echo"), "ls through MCP");
                Assert.True(JsonNode.Parse(l[2])["error"] != null, "forward refused without --allow-connect");
            }
            using (ClientMcp rw = new ClientMcp(ac, true))
            {
                string o = run(rw, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"keyway_forward\",\"arguments\":{\"resource\":\"echo\"}}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"keyway_forward\",\"arguments\":{\"resource\":\"nope\"}}}");
                string[] l = o.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
                JsonObject fw = (JsonObject)JsonNode.Parse((string)JsonNode.Parse(l[0])["result"]["content"][0]["text"]);
                string addr = (string)fw["address"];
                Assert.True(addr.StartsWith("127.0.0.1:"), "forward on loopback");
                using (TcpClient t = new TcpClient()) { t.Connect("127.0.0.1", int.Parse(addr.Split(':')[1])); Assert.Equal("via-mcp", RoundTrip(t.GetStream(), "via-mcp"), "data through the MCP-opened forward"); }
                Assert.True((bool)JsonNode.Parse(l[1])["result"]["isError"], "unknown resource is a tool error");
            }
        }

        [Test]
        public static void C99_Shutdown() { ac.Dispose(); connector.Dispose(); srv.Dispose(); idp.Dispose(); app.Dispose(); idpKey.Dispose(); }
    }
}
