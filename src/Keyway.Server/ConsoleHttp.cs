// SPDX-License-Identifier: AGPL-3.0-only
// Web console backend (F: admin console). Serves web/ and one JSON endpoint that maps onto the admin API.
// Vote 9: per-person sign-in (`keyway account` links, SSO on the API listener; the console token is break-glass only) and roles
// checked on the server for every call (KeywayServer.WebRpc). Session cookies are HttpOnly + SameSite=Strict, one per listener,
// and every API call must also carry the X-Keyway header (blocks cross-site form posts). The console listens on 127.0.0.1 only.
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
        readonly string webDir;
        public int Port { get { return http.Port; } }

        /// Vote 7: the console serves this explicit list and nothing else from web/ (never a directory listing or a path
        /// built from the request). A test checks that every file under web/ is listed here with the right type.
        public static readonly Dictionary<string, string> StaticFiles = new Dictionary<string, string> {
            { "/", "index.html" }, { "/index.html", "index.html" }, { "/login/once", "index.html" }, { "/app.css", "app.css" },
            { "/js/main.js", "js/main.js" }, { "/js/dom.js", "js/dom.js" }, { "/js/api.js", "js/api.js" }, { "/js/ui.js", "js/ui.js" },
            { "/js/views/overview.js", "js/views/overview.js" }, { "/js/views/fleet.js", "js/views/fleet.js" },
            { "/js/views/control.js", "js/views/control.js" }, { "/js/views/audit.js", "js/views/audit.js" },
            { "/js/views/account.js", "js/views/account.js" } };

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

        HttpResp Handle(HttpReq req) { return Serve(req, "console"); }

        /// Vote 9: the web app on either listener. "console" is 127.0.0.1 only and the only place admin roles and the break-glass
        /// console token work; "api" (maybe public) serves the user panel only. Each listener has its own cookie and sessions.
        public HttpResp Serve(HttpReq req, string listener)
        {
            if (listener == "console")
            {
                HttpResp src = srv.SourceHttp(req);   // vote 8: /source and /source.json, before sign-in (AGPL-3.0 section 13); the API listener does this itself
                if (src != null) return src;
            }
            string file;
            if (req.Method == "GET" && StaticFiles.TryGetValue(req.Path, out file))
            {
                if (webDir == null) return HttpResp.Text(404, "text/plain", "web/ folder not found (set KEYWAY_WEB)");
                HttpResp page = HttpResp.Text(200, ContentType(file), File.ReadAllText(Path.Combine(webDir, file.Replace('/', Path.DirectorySeparatorChar))));
                // Vote 7: a second CSP header adds Trusted Types on top of HttpLite's default-src 'self' (both are enforced).
                page.ExtraHeaders.Add("Content-Security-Policy: require-trusted-types-for 'script'");
                return page;
            }
            if (req.Method == "GET" && req.Path == "/api/health") return HttpResp.Json(200, "{\"ok\":true,\"crypto\":\"" + Suite.Id + "\",\"listener\":\"" + listener + "\"}");
            if (req.Method == "GET" && req.Path == "/login/sso" && listener == "api")
            {
                string q = req.Q("tenant");
                return srv.WebSsoStart(string.IsNullOrEmpty(q) ? "default" : q);
            }
            if (req.Method != "POST") return HttpResp.Json(404, "{\"error\":\"not found\"}");
            if (req.Header("X-Keyway") != "1") return HttpResp.Json(403, "{\"error\":\"missing X-Keyway header\"}");
            JsonObject body;
            try { body = JsonNode.Parse(Bin.Str(req.Body)) as JsonObject; } catch (Exception) { body = null; }
            if (body == null) return HttpResp.Json(400, "{\"error\":\"JSON body required\"}");
            string cookieName = srv.WebCookieName(listener);

            if (req.Path == "/api/login")   // break-glass: the tenant's console token, console listener only
            {
                if (listener != "console") return HttpResp.Json(403, "{\"error\":\"the console token works only on the server's own console (127.0.0.1)\"}");
                if (TooManyFailures(FailKey(req, listener, "token"), 10)) return HttpResp.Json(403, "{\"error\":\"too many failed sign-ins; wait a minute\"}");
                string tenant = body["tenant"] == null ? "default" : body["tenant"].ToString();
                string token = body["token"] == null ? null : body["token"].ToString();
                if (!srv.CheckConsoleToken(tenant, token))
                {
                    Failed(FailKey(req, listener, "token"), 10);
                    srv.Audit.Append(tenant, "console-token", "console.login", tenant, "denied", null);
                    return HttpResp.Json(401, "{\"error\":\"wrong tenant or console token\"}");
                }
                string sid = srv.WebSessionStart(tenant, null, null, listener, "console-token");
                srv.Audit.Append(tenant, "console-token", "console.login", tenant, "ok", O("breakGlass", true));
                srv.Alert(tenant, "Someone signed in to the console with the break-glass console token.", O("listener", listener));   // vote 9 (P5)
                return SignedIn(sid, cookieName);
            }
            if (req.Path == "/api/login/peek" || req.Path == "/api/login/once")   // `keyway account` links (vote 9)
            {
                if (TooManyFailures(FailKey(req, listener, "link"), 30)) return HttpResp.Json(403, "{\"error\":\"too many failed sign-ins; wait a minute\"}");
                string tok = body["t"] == null ? null : body["t"].ToString();
                if (req.Path == "/api/login/peek")
                {
                    JsonObject who = srv.WebLinkPeek(tok);
                    if (who == null) { Failed(FailKey(req, listener, "link"), 30); return HttpResp.Json(410, "{\"error\":\"This sign-in link is not valid any more (they work once, for 60 seconds). Run keyway account again.\"}"); }
                    return HttpResp.Json(200, who.ToJsonString());
                }
                try
                {
                    string sid = srv.WebLinkRedeem(tok, body["code"] == null ? null : body["code"].ToString(), listener);
                    return SignedIn(sid, cookieName);
                }
                catch (UserFacingException e)
                {
                    Failed(FailKey(req, listener, "link"), 30);
                    JsonObject o = new JsonObject(); o["error"] = e.Message; o["hint"] = e.Hint;
                    return HttpResp.Json(401, o.ToJsonString());
                }
            }
            string cookie = req.Cookie(cookieName);
            WebSession sess = srv.WebSessionGet(cookie, listener);
            if (sess == null) return HttpResp.Json(401, "{\"error\":\"sign in first\"}");
            if (req.Path == "/api/logout")
            {
                srv.WebSessionEnd(cookie);
                HttpResp bye = HttpResp.Json(200, "{\"ok\":true}");
                bye.ExtraHeaders.Add("Set-Cookie: " + cookieName + "=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0" + (srv.ApiTls && listener == "api" ? "; Secure" : ""));
                return bye;
            }
            if (req.Path != "/api/rpc") return HttpResp.Json(404, "{\"error\":\"not found\"}");
            JsonObject resp = new JsonObject();
            try
            {
                string m = body["m"] == null ? "" : body["m"].ToString();
                JsonNode r = srv.WebRpc(sess, m, body["p"] as JsonObject ?? new JsonObject());
                resp["ok"] = true;
                resp["r"] = r == null ? null : (r.Parent != null ? r.DeepClone() : r);
            }
            catch (ForbiddenException e)
            {
                resp["ok"] = false; resp["err"] = e.Message; resp["hint"] = e.Hint; resp["forbidden"] = true;
                return HttpResp.Json(403, resp.ToJsonString());
            }
            catch (UserFacingException e)
            {
                resp["ok"] = false; resp["err"] = e.Message; resp["hint"] = e.Hint;
                if (e is KeywayServer.MfaSetupEndedException) resp["setupEnded"] = true;   // vote 10b (P3)
            }
            return HttpResp.Json(200, resp.ToJsonString());
        }

        HttpResp SignedIn(string sid, string cookieName)
        {
            HttpResp r = HttpResp.Json(200, "{\"ok\":true}");
            bool secure = cookieName.StartsWith("__Host-") || (cookieName == "kw_user" && srv.ApiTls);
            r.ExtraHeaders.Add("Set-Cookie: " + cookieName + "=" + sid + "; HttpOnly; SameSite=Strict; Path=/; Max-Age=" + KeywayServer.WebAbsoluteSeconds + (secure ? "; Secure" : ""));
            return r;
        }

        readonly SignInLimiter limiter = new SignInLimiter();

        static string FailKey(HttpReq req, string listener, string kind)
        {
            return listener + "|" + kind + "|" + (req.RemoteIp == null ? "?" : AcceptGate.KeyFor(req.RemoteIp));
        }

        bool TooManyFailures(string key, int max) { return limiter.Blocked(key, max); }

        void Failed(string key, int max)
        {
            if (limiter.Fail(key, max))   // vote 9b (P5): say so once when an address hits the limit
                try { srv.Alert("default", "Too many failed web sign-ins from one address (" + key + "); it is blocked for the rest of the minute.", O("key", key)); } catch (Exception) { }
        }

        static JsonObject O(string k, object v) { JsonObject o = new JsonObject(); o[k] = JsonValue.Create(v); return o; }

        public void Dispose() { http.Dispose(); }
    }
    /// Vote 9b/9c: failed web sign-ins, counted per minute per key ("listener|kind|address"), each listener in its own table, so
    /// nothing sent to a public API listener can lock anyone out of the 127.0.0.1 console. A full table stops counting new keys
    /// (it never refuses them), and lockout alerts are capped per listener per minute.
    public sealed class SignInLimiter
    {
        sealed class Table { public readonly Dictionary<string, int> Counts = new Dictionary<string, int>(); public long Window; public int Alerts; }
        readonly Dictionary<string, Table> tables = new Dictionary<string, Table>();
        public const int MaxKeys = 10000, MaxAlerts = 5;

        Table For(string key)   // call locked
        {
            int bar = key.IndexOf('|');
            string listener = bar < 0 ? key : key.Substring(0, bar);
            Table t;
            if (!tables.TryGetValue(listener, out t)) tables[listener] = t = new Table();
            long minute = Clock.Unix() / 60;
            if (t.Window != minute) { t.Counts.Clear(); t.Window = minute; t.Alerts = 0; }
            return t;
        }

        public bool Blocked(string key, int max)
        {
            lock (tables) { int f; For(key).Counts.TryGetValue(key, out f); return f >= max; }
        }

        /// Records a failure; true when this one reached the limit and an alert is still allowed this minute.
        public bool Fail(string key, int max)
        {
            lock (tables)
            {
                Table t = For(key);
                int f;
                if (!t.Counts.TryGetValue(key, out f) && t.Counts.Count >= MaxKeys) return false;   // full: stop counting new keys
                t.Counts[key] = ++f;
                if (f == max && t.Alerts < MaxAlerts) { t.Alerts++; return true; }
                return false;
            }
        }
    }
}
