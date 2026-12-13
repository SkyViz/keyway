// SPDX-License-Identifier: AGPL-3.0-only
// Web console backend (F: admin console). Serves web/ and one JSON endpoint that maps onto the admin API.
// Sign-in with the tenant's console token; session cookie is HttpOnly + SameSite=Strict, and every API call must also
// carry the X-Keyway header (blocks cross-site form posts). Listens on 127.0.0.1 only.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed class ConsoleHttp : IDisposable
    {
        readonly KeywayServer srv;
        readonly HttpLite http;
        readonly Dictionary<string, Sess> sessions = new Dictionary<string, Sess>();
        readonly Dictionary<string, int> failures = new Dictionary<string, int>();
        long failWindow;
        readonly string webDir;
        public int Port { get { return http.Port; } }

        sealed class Sess { public string Tenant; public long Expires; }

        /// Vote 7: the console serves this explicit list and nothing else from web/ (never a directory listing or a path
        /// built from the request). A test checks that every file under web/ is listed here with the right type.
        public static readonly Dictionary<string, string> StaticFiles = new Dictionary<string, string> {
            { "/", "index.html" }, { "/index.html", "index.html" }, { "/app.css", "app.css" },
            { "/js/main.js", "js/main.js" }, { "/js/dom.js", "js/dom.js" }, { "/js/api.js", "js/api.js" }, { "/js/ui.js", "js/ui.js" },
            { "/js/views/overview.js", "js/views/overview.js" }, { "/js/views/fleet.js", "js/views/fleet.js" },
            { "/js/views/control.js", "js/views/control.js" }, { "/js/views/audit.js", "js/views/audit.js" } };

        public static string ContentType(string file)
        {
            return file.EndsWith(".js") ? "text/javascript; charset=utf-8" : file.EndsWith(".css") ? "text/css; charset=utf-8" : "text/html; charset=utf-8";
        }

        public ConsoleHttp(KeywayServer srv, string listen)
        {
            this.srv = srv;
            webDir = FindWeb();
            http = new HttpLite(listen, Handle, false);
        }

        static string FindWeb()
        {
            string env = Environment.GetEnvironmentVariable("KEYWAY_WEB");
            if (!string.IsNullOrEmpty(env)) return env;
            string d = AppContext.BaseDirectory;
            for (int i = 0; i < 4 && d != null; i++)
            {
                string w = Path.Combine(d, "web");
                if (File.Exists(Path.Combine(w, "index.html"))) return w;
                d = Path.GetDirectoryName(d.TrimEnd('\\', '/'));
            }
            return null;
        }

        HttpResp Handle(HttpReq req)
        {
            HttpResp src = srv.SourceHttp(req);   // vote 8: /source and /source.json, before sign-in (AGPL-3.0 section 13)
            if (src != null) return src;
            string file;
            if (req.Method == "GET" && StaticFiles.TryGetValue(req.Path, out file))
            {
                if (webDir == null) return HttpResp.Text(404, "text/plain", "web/ folder not found (set KEYWAY_WEB)");
                HttpResp page = HttpResp.Text(200, ContentType(file), File.ReadAllText(Path.Combine(webDir, file.Replace('/', Path.DirectorySeparatorChar))));
                // Vote 7: a second CSP header adds Trusted Types on top of HttpLite's default-src 'self' (both are enforced).
                page.ExtraHeaders.Add("Content-Security-Policy: require-trusted-types-for 'script'");
                return page;
            }
            if (req.Method == "GET" && req.Path == "/api/health") return HttpResp.Json(200, "{\"ok\":true,\"crypto\":\"" + Suite.Id + "\"}");
            if (req.Method != "POST") return HttpResp.Json(404, "{\"error\":\"not found\"}");
            if (req.Header("X-Keyway") != "1") return HttpResp.Json(403, "{\"error\":\"missing X-Keyway header\"}");
            JsonObject body;
            try { body = JsonNode.Parse(Bin.Str(req.Body)) as JsonObject; } catch (Exception) { body = null; }
            if (body == null) return HttpResp.Json(400, "{\"error\":\"JSON body required\"}");

            if (req.Path == "/api/login")
            {
                long minute = Clock.Unix() / 60;
                lock (failures)
                {
                    if (minute != failWindow) { failures.Clear(); failWindow = minute; }
                    int f; failures.TryGetValue("all", out f);
                    if (f >= 10) return HttpResp.Json(403, "{\"error\":\"too many failed sign-ins; wait a minute\"}");
                }
                string tenant = body["tenant"] == null ? "default" : body["tenant"].ToString();
                string token = body["token"] == null ? null : body["token"].ToString();
                if (!srv.CheckConsoleToken(tenant, token))
                {
                    lock (failures) { int f; failures.TryGetValue("all", out f); failures["all"] = f + 1; }
                    srv.Audit.Append(tenant, "console", "console.login", tenant, "denied", null);
                    return HttpResp.Json(401, "{\"error\":\"wrong tenant or console token\"}");
                }
                string sid = Bin.B64Url(Bin.Random(32));
                Sess s = new Sess(); s.Tenant = tenant; s.Expires = Clock.Unix() + 12 * 3600;
                lock (sessions) sessions[sid] = s;
                srv.Audit.Append(tenant, "console", "console.login", tenant, "ok", null);
                HttpResp r = HttpResp.Json(200, "{\"ok\":true}");
                r.ExtraHeaders.Add("Set-Cookie: kw_session=" + sid + "; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200");
                return r;
            }
            Sess sess = null;
            string cookie = req.Cookie("kw_session");
            if (cookie != null) lock (sessions) { if (sessions.TryGetValue(cookie, out sess) && sess.Expires < Clock.Unix()) { sessions.Remove(cookie); sess = null; } }
            if (sess == null) return HttpResp.Json(401, "{\"error\":\"sign in first\"}");
            if (req.Path == "/api/logout") { lock (sessions) sessions.Remove(cookie); return HttpResp.Json(200, "{\"ok\":true}"); }
            if (req.Path != "/api/rpc") return HttpResp.Json(404, "{\"error\":\"not found\"}");
            JsonObject resp = new JsonObject();
            try
            {
                string m = body["m"] == null ? "" : body["m"].ToString();
                if (m.StartsWith("tenants.")) throw new UserFacingException("Tenants are managed by the server operator.", "");
                JsonNode r = srv.AdminRpc(sess.Tenant, "console", false, m, body["p"] as JsonObject ?? new JsonObject());
                resp["ok"] = true;
                resp["r"] = r == null ? null : (r.Parent != null ? r.DeepClone() : r);
            }
            catch (UserFacingException e) { resp["ok"] = false; resp["err"] = e.Message; resp["hint"] = e.Hint; }
            return HttpResp.Json(200, resp.ToJsonString());
        }

        public void Dispose() { http.Dispose(); }
    }
}
