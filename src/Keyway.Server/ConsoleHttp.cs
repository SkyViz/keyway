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

        static readonly Dictionary<string, string> Static = new Dictionary<string, string> {
            { "/", "index.html" }, { "/index.html", "index.html" }, { "/app.js", "app.js" }, { "/app.css", "app.css" } };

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
            string file;
            if (req.Method == "GET" && Static.TryGetValue(req.Path, out file))
            {
                if (webDir == null) return HttpResp.Text(404, "text/plain", "web/ folder not found (set KEYWAY_WEB)");
                string ct = file.EndsWith(".js") ? "text/javascript; charset=utf-8" : file.EndsWith(".css") ? "text/css; charset=utf-8" : "text/html; charset=utf-8";
                return HttpResp.Text(200, ct, File.ReadAllText(Path.Combine(webDir, file)));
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
