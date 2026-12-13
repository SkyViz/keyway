// SPDX-License-Identifier: AGPL-3.0-only
// A17 REST API on the API listener: /api/v1/... with API keys (Authorization: Bearer kwapi_ID.SECRET), and the
// OpenAPI 3.0 description at /openapi.json. Keys are stored as SHA-256 hashes, compared in fixed time, scoped
// (read | write), expire, and act as "apikey:NAME" through the same admin operations the CLI uses, so every change
// is validated and audited exactly the same way. Keys never bypass MFA or JIT for resource access: they only
// administer. D5 exception: the HTTPS of the API listener is classical TLS.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed partial class KeywayServer
    {
        sealed class Route { public string Method, Path, Admin, Scope, Summary; public Route(string m, string p, string a, string s, string sum) { Method = m; Path = p; Admin = a; Scope = s; Summary = sum; } }

        static readonly Route[] Routes = new Route[]
        {
            new Route("GET", "/api/v1/nodes", "nodes.list", "read", "List devices, connectors and agents"),
            new Route("POST", "/api/v1/nodes/{id}/revoke", "nodes.revoke", "nodes:write", "Revoke a node"),
            new Route("GET", "/api/v1/sessions", "sessions.list", "read", "List live sessions"),
            new Route("DELETE", "/api/v1/sessions/{sid}", "sessions.kill", "sessions:write", "End a live session now"),
            new Route("GET", "/api/v1/audit", "audit.list", "read", "Recent audit entries (?limit=N)"),
            new Route("GET", "/api/v1/audit/verify", "audit.verify", "read", "Verify the audit hash chain and signatures"),
            new Route("GET", "/api/v1/policy", "policy.get", "read", "The policy as JSON text"),
            new Route("PUT", "/api/v1/policy", "policy.set", "policy:write", "Replace the policy (body: the policy JSON); validated first"),
            new Route("POST", "/api/v1/policy/check", "policy.check", "read", "Validate a policy without applying it"),
            new Route("POST", "/api/v1/tokens", "token.create", "tokens:write", "Create an enrollment token (body like the CLI options)"),
            new Route("GET", "/api/v1/runs", "runbook.list", "read", "Recent runbook runs"),
            new Route("POST", "/api/v1/runs", "runbook.run", "runs:write", "Run a runbook (body: {name, target})"),
            new Route("GET", "/api/v1/approvals", "approvals.list", "read", "Access requests"),
            new Route("GET", "/api/v1/access/explain", "access.explain", "read", "What a user may reach and why (?user=NAME&resource=R)"),
            new Route("GET", "/api/v1/compliance", "compliance.export", "read", "Signed compliance evidence bundle"),
        };

        /// R3: what an API key may do. Every key can read; each write scope covers one area. The legacy scope "write" (keys
        /// made before R3) covers every write. approvals:write is reserved for approving access requests: no key may hold
        /// it together with runs:write, so one automation can't request and approve its own run past four-eyes (F46).
        public static readonly string[] ApiScopes = { "read", "sessions:write", "nodes:write", "policy:write", "tokens:write", "runs:write", "approvals:write", "write" };

        static bool KeyHas(ApiKey k, string scope)
        {
            if (string.IsNullOrEmpty(scope)) return false;   // a route without a scope is denied to every key (fail closed)
            if (scope == "read") return true;
            string[] have = (k.Scope ?? "").Split(',');
            return have.Contains("write") || have.Contains(scope);
        }

        /// Parses "--scope sessions:write,runs:write"; refuses unknown names and unsafe combinations.
        public static string ParseScopes(string raw, out string warning)
        {
            warning = null;
            List<string> s = (raw ?? "read").Split(new char[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim().ToLowerInvariant()).Distinct().ToList();
            if (s.Count == 0) s.Add("read");
            foreach (string x in s)
                if (!ApiScopes.Contains(x)) throw new UserFacingException("Unknown API key scope '" + x + "'.", "Use one or more of: " + string.Join(", ", ApiScopes) + " (comma-separated).");
            if (s.Contains("approvals:write") && (s.Contains("runs:write") || s.Contains("write")))
                throw new UserFacingException("A key can't hold approvals:write together with runs:write (or write).", "Four-eyes: the key that requests a run must not approve it. Make two keys.");
            if (s.Count > 1) s.Remove("read");   // implied
            if (s.Contains("write") || s.Contains("policy:write") || s.Contains("tokens:write"))
                warning = "policy:write and tokens:write (and the legacy write) are as powerful as an admin: they can grant any access. Prefer narrower scopes.";
            return string.Join(",", s);
        }

        static bool Match(string pattern, string path, Dictionary<string, string> vars)
        {
            string[] a = pattern.Split('/'), b = path.TrimEnd('/').Split('/');
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++)
            {
                if (a[i].StartsWith("{")) { if (b[i].Length == 0 || b[i].Length > 100) return false; vars[a[i].Trim('{', '}')] = Uri.UnescapeDataString(b[i]); }
                else if (a[i] != b[i]) return false;
            }
            return true;
        }

        HttpResp Rest(HttpReq req)
        {
            if (req.Path == "/openapi.json") {
                JsonObject doc = OpenApi();
                JsonObject si = SourceInfo();   // vote 8: where API users get the source (absent when the offer is off)
                if (si != null) ((JsonObject)doc["info"])["x-source"] = Cfg.SourceUrl ?? "/source";
                return HttpResp.Json(200, doc.ToJsonString());
            }
            string auth = req.Header("Authorization") ?? "";
            ApiKey key = null; string tenant = null;
            if (auth.StartsWith("Bearer kwapi_"))
            {
                string tok = auth.Substring(13);
                int dot = tok.IndexOf('.');
                if (dot > 0)
                {
                    string id = tok.Substring(0, dot);
                    byte[] h = Bin.Sha256(Bin.Utf8("kwapi_" + tok));
                    lock (St.Sync)
                        foreach (Tenant t in St.D.Tenants)
                            foreach (ApiKey k in t.ApiKeys ?? new List<ApiKey>())
                                if (k.Id == id && CryptographicOperations.FixedTimeEquals(h, Convert.FromHexString(k.Hash))) { key = k; tenant = t.Id; }
                }
            }
            if (key == null || key.Revoked || (key.ExpiresAt > 0 && key.ExpiresAt < Clock.Unix()))
            {
                AuthFailure(tenant ?? "default", "api.auth", req.RemoteIp == null ? null : req.RemoteIp.ToString(), key == null ? "unknown key" : key.Revoked ? "revoked" : "expired");
                HttpResp no = HttpResp.Json(401, "{\"error\":\"a valid API key is required (Authorization: Bearer kwapi_...)\"}");
                no.ExtraHeaders.Add("WWW-Authenticate: Bearer");
                return no;
            }
            Dictionary<string, string> vars = new Dictionary<string, string>();
            Route route = Routes.FirstOrDefault(r => r.Method == req.Method && Match(r.Path, req.Path, vars));
            if (route == null) return HttpResp.Json(Routes.Any(r => Match(r.Path, req.Path, new Dictionary<string, string>())) ? 405 : 404, "{\"error\":\"no such endpoint; see /openapi.json\"}");
            if (!KeyHas(key, route.Scope))
            {
                string need = string.IsNullOrEmpty(route.Scope) ? "(none assigned)" : route.Scope;
                Audit.Append(tenant, "apikey:" + key.Name, "api.call", route.Admin, "denied", O("reason", "missing scope", "needs", need, "has", key.Scope));
                JsonObject e403 = new JsonObject(); e403["error"] = "this API key lacks the scope " + need; e403["needs"] = need; e403["has"] = key.Scope;
                return HttpResp.Json(403, e403.ToJsonString());
            }
            JsonObject p;
            if (route.Admin == "policy.set" || route.Admin == "policy.check") { p = new JsonObject(); p["json"] = Bin.Str(req.Body); }
            else
            {
                try { p = req.Body.Length == 0 ? new JsonObject() : (JsonObject)JsonNode.Parse(Bin.Str(req.Body)); }
                catch (Exception) { return HttpResp.Json(400, "{\"error\":\"the body must be a JSON object\"}"); }
                if (p == null) p = new JsonObject();
            }
            foreach (KeyValuePair<string, string> v in vars) p[v.Key == "sid" ? "sid" : "id"] = v.Value;
            if (req.Q("limit") != null) { int lim; if (int.TryParse(req.Q("limit"), out lim)) p["limit"] = lim; }
            foreach (string qn in new string[] { "user", "resource" }) if (req.Q(qn) != null && p[qn] == null) p[qn] = req.Q(qn);
            key.LastUsed = Clock.Unix();
            try
            {
                JsonNode r = AdminRpc(tenant, "apikey:" + key.Name, false, route.Admin, p);
                return HttpResp.Json(200, r == null ? "null" : r.ToJsonString());
            }
            catch (UserFacingException e)
            {
                JsonObject o = new JsonObject(); o["error"] = e.Message; o["hint"] = e.Hint;
                return HttpResp.Json(400, o.ToJsonString());
            }
        }

        bool ApiKeyAdmin(Tenant t, string tenant, string actor, string method, JsonObject p, out JsonNode result)
        {
            result = null;
            if (method == "apikey.create")
            {
                string name = (S(p, "name") ?? "").Trim(), warning;
                string scope = ParseScopes(S(p, "scope"), out warning);
                if (!System.Text.RegularExpressions.Regex.IsMatch(name, "^[a-z0-9][a-z0-9._-]{0,62}$")) throw new UserFacingException("Name the key (lower-case letters, digits, . _ -).", "apikey create ci-reader --scope read");
                int days = I(p, "days", 90);
                if (days < 1 || days > 730) throw new UserFacingException("Keys expire after 1 to 730 days.", "");
                ApiKey k = new ApiKey();
                k.Id = Bin.B64Url(Bin.Random(9)).Replace("-", "a").Replace("_", "b"); k.Name = name; k.Scope = scope; k.CreatedBy = actor; k.CreatedAt = Clock.Unix(); k.ExpiresAt = k.CreatedAt + days * 86400L;
                string secret = "kwapi_" + k.Id + "." + Bin.B64Url(Bin.Random(32));
                k.Hash = Bin.Hex(Bin.Sha256(Bin.Utf8(secret)));
                lock (St.Sync) { if (t.ApiKeys == null) t.ApiKeys = new List<ApiKey>(); if (t.ApiKeys.Any(x => x.Name == name && !x.Revoked)) throw new UserFacingException("A key named " + name + " exists.", "Revoke it first: apikey revoke " + name); t.ApiKeys.Add(k); }
                St.Save();
                Audit.Append(tenant, actor, "apikey.create", name, "ok", O("scope", scope, "days", days));
                result = O("key", secret, "name", name, "scope", scope, "expiresAt", k.ExpiresAt, "note", "Shown once; stored only as a hash.", "warning", warning);
                return true;
            }
            if (method == "apikey.revoke")
            {
                ApiKey k;
                lock (St.Sync) k = (t.ApiKeys ?? new List<ApiKey>()).FirstOrDefault(x => x.Name == S(p, "name") && !x.Revoked);
                if (k == null) throw new UserFacingException("No active key named " + S(p, "name") + ".", "");
                k.Revoked = true; St.Save();
                Audit.Append(tenant, actor, "apikey.revoke", k.Name, "ok", null);
                result = O("ok", true);
                return true;
            }
            if (method == "apikey.list")
            {
                JsonArray a = new JsonArray();
                lock (St.Sync) foreach (ApiKey k in t.ApiKeys ?? new List<ApiKey>()) a.Add(O("name", k.Name, "scope", k.Scope, "createdBy", k.CreatedBy, "expiresAt", k.ExpiresAt, "lastUsed", k.LastUsed, "revoked", k.Revoked));
                result = a;
                return true;
            }
            return false;
        }

        static JsonObject OpenApi()
        {
            JsonObject paths = new JsonObject();
            foreach (Route r in Routes)
            {
                JsonObject item = paths[r.Path] as JsonObject;
                if (item == null) { item = new JsonObject(); paths[r.Path] = item; }
                JsonObject op = new JsonObject();
                op["summary"] = r.Summary + " (scope: " + r.Scope + ")";
                op["x-keyway-scope"] = r.Scope;
                op["operationId"] = r.Admin.Replace(".", "_") + "_" + r.Method.ToLowerInvariant();
                JsonArray prms = new JsonArray();
                foreach (string seg in r.Path.Split('/').Where(x => x.StartsWith("{")))
                {
                    JsonObject pr = new JsonObject(); pr["name"] = seg.Trim('{', '}'); pr["in"] = "path"; pr["required"] = true;
                    JsonObject sch = new JsonObject(); sch["type"] = "string"; pr["schema"] = sch; prms.Add(pr);
                }
                if (prms.Count > 0) op["parameters"] = prms;
                JsonObject resp = new JsonObject();
                foreach (string code in new string[] { "200", "400", "401", "403" })
                {
                    JsonObject rr = new JsonObject(); rr["description"] = code == "200" ? "OK (JSON)" : code == "400" ? "{error, hint}" : code == "401" ? "missing or invalid key" : "read-only key";
                    resp[code] = rr;
                }
                op["responses"] = resp;
                item[r.Method.ToLowerInvariant()] = op;
            }
            JsonObject doc = new JsonObject();
            doc["openapi"] = "3.0.3";
            JsonObject info = new JsonObject(); info["title"] = "Keyway admin API"; info["version"] = "1"; info["description"] = "EXPERIMENTAL, UNAUDITED. Keys: keyway-server apikey create NAME --scope read|write.";
            // The license URL is the licence text; the source itself is in x-source (vote 8, P2: absolute, never built from the Host header).
            JsonObject lic = new JsonObject(); lic["name"] = "AGPL-3.0-only"; lic["url"] = "https://www.gnu.org/licenses/agpl-3.0.html"; info["license"] = lic;
            doc["info"] = info;
            JsonObject comp = new JsonObject(), ss = new JsonObject(), bearer = new JsonObject();
            bearer["type"] = "http"; bearer["scheme"] = "bearer"; ss["apiKey"] = bearer; comp["securitySchemes"] = ss;
            doc["components"] = comp;
            JsonArray sec = new JsonArray(); JsonObject s1 = new JsonObject(); s1["apiKey"] = new JsonArray(); sec.Add(s1); doc["security"] = sec;
            doc["paths"] = paths;
            return doc;
        }
    }
}

namespace Keyway.Server
{
    public sealed partial class KeywayServer
    {
        // P1 / R6: failed API and SCIM authentication is unauthenticated work, so it must not write one signed audit
        // entry per attempt. The first failure in each minute is recorded; the rest are counted and written as one
        // summary (count and up to 20 source addresses) when the minute is over.
        sealed class AuthFails { public long WindowStart; public int Suppressed; public Dictionary<string, int> From = new Dictionary<string, int>(); }
        readonly Dictionary<string, AuthFails> authFails = new Dictionary<string, AuthFails>();

        void AuthFailure(string tenant, string kind, string ip, string reason)
        {
            List<JsonObject[]> write = new List<JsonObject[]>();
            bool first = false;
            lock (authFails)
            {
                string k = tenant + "|" + kind;
                AuthFails af;
                long now = Clock.Unix();
                if (!authFails.TryGetValue(k, out af) || now - af.WindowStart >= 60)
                {
                    if (af != null && af.Suppressed > 0) write.Add(new JsonObject[] { Summary(af) });
                    af = new AuthFails(); af.WindowStart = now; authFails[k] = af; first = true;
                }
                else
                {
                    af.Suppressed++;
                    string key = ip ?? "?";
                    if (af.From.ContainsKey(key)) af.From[key]++; else if (af.From.Count < 20) af.From[key] = 1;
                }
            }
            foreach (JsonObject[] s in write) Audit.Append(tenant, kind.Split('.')[0], kind, null, "denied-summary", s[0]);
            if (first) Audit.Append(tenant, kind.Split('.')[0], kind, null, "denied", O("from", ip, "reason", reason, "note", "further failures this minute are written as one summary"));
        }

        static JsonObject Summary(AuthFails af)
        {
            JsonObject from = new JsonObject();
            foreach (KeyValuePair<string, int> kv in af.From) from[kv.Key] = kv.Value;
            return O("moreFailures", af.Suppressed, "windowStart", af.WindowStart, "from", from);
        }

        /// Called by the monitor: writes summaries for minutes that are over.
        void FlushAuthFailures()
        {
            List<KeyValuePair<string, AuthFails>> done = new List<KeyValuePair<string, AuthFails>>();
            lock (authFails)
            {
                long now = Clock.Unix();
                foreach (KeyValuePair<string, AuthFails> kv in authFails.ToList())
                    if (now - kv.Value.WindowStart >= 60) { authFails.Remove(kv.Key); if (kv.Value.Suppressed > 0) done.Add(kv); }
            }
            foreach (KeyValuePair<string, AuthFails> kv in done)
            {
                string[] tk = kv.Key.Split('|');
                Audit.Append(tk[0], tk[1].Split('.')[0], tk[1], null, "denied-summary", Summary(kv.Value));
            }
        }
    }
}
