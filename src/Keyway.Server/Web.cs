// SPDX-License-Identifier: AGPL-3.0-only
// Vote 9: per-person web sign-in and role-based access for the web app (admin panel and user panel).
// - Sign-in: `keyway account` on an enrolled device makes a single-use 60-second link (/login/once#t=...). The page shows whose link
//   it is and redeems it by POST only after the person confirms. SSO where the tenant has OIDC (API listener). The console
//   token stays a break-glass admin sign-in on the 127.0.0.1 console listener only, and every use raises an alert.
// - Roles come from existing data: admin (tenant Admins or the admins group), scoped admin (F60 policy roles), user.
//   The admin roles apply ONLY on the console listener; on the API listener (maybe public) everyone gets the user panel.
// - Every web RPC is checked against WebMethods (default deny) before it runs. The UI draws its views from session.caps.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Server
{
    /// Refused by role: the web layer answers 403.
    public sealed class ForbiddenException : UserFacingException
    {
        public ForbiddenException(string message, string hint) : base(message, hint) { }
    }

    public sealed partial class KeywayServer
    {
        public const int WebLinkSeconds = 60, WebIdleSeconds = 30 * 60, WebAbsoluteSeconds = 12 * 3600;
        public const string RoleUser = "user", RoleScoped = "scoped-admin", RoleAdmin = "admin";

        /// The minimum role for every method the web app may call. Anything not listed is refused (default deny).
        /// "scoped-admin" methods go through ScopedAdminRpc, which also checks the role's abilities and sites.
        public static readonly Dictionary<string, string> WebMethods = BuildWebMethods();

        static Dictionary<string, string> BuildWebMethods()
        {
            Dictionary<string, string> m = new Dictionary<string, string>();
            foreach (string x in new string[] { "session.caps", "me.summary", "me.devices", "me.devices.revoke", "me.devices.token",
                "me.mfa.begin", "me.mfa.confirm", "me.mfa.remove", "me.ssh.list", "me.ssh.add", "me.ssh.remove",
                "me.access", "me.requests", "me.request", "me.sessions", "me.sessions.end", "me.activity" }) m[x] = RoleUser;
            foreach (string x in new string[] { "sessions.list", "sessions.kill", "nodes.list", "nodes.revoke", "nodes.sign", "drift.accept",
                "runbook.run", "approvals.list", "approvals.decide", "audit.list", "whoami.roles" }) m[x] = RoleScoped;
            foreach (string x in new string[] { "status", "token.create", "sso.unbind", "sessions.watch", "policy.get", "policy.check", "policy.set",
                "audit.verify", "mfa.enroll", "mfa.reset", "report.access", "runbook.list", "relays.add", "relays.list", "sync.github",
                "console.token", "access.renew", "admins.set", "siem.clientcert",
                "lock.attach", "nodes.expiry", "nodes.tag", "scim.token", "scim.users", "patch.rollout", "runbook.approve", "runbook.deny",
                "apikey.create", "apikey.list", "apikey.revoke", "access.explain", "compliance.export", "secrets.set", "secrets.list", "secrets.delete" }) m[x] = RoleAdmin;
            return m;   // tenants.* are for the server operator only and are never reachable from the web
        }

        static int Rank(string role) { return role == RoleAdmin ? 3 : role == RoleScoped ? 2 : role == RoleUser ? 1 : 0; }

        /// Pure check, tested over every method, role and listener: may this role call this method?
        public static bool WebAllowed(string role, string method)
        {
            string min;
            return method != null && WebMethods.TryGetValue(method, out min) && Rank(role) >= Rank(min);
        }

        // ------------------------------------------------------------------ links (`keyway account`)

        JsonNode WebLinkCreate(Node n)
        {
            if (n.Kind != "user") throw new UserFacingException("Only a person's device can sign in to the web app.", "");
            string tok = "kwl1." + Bin.B64Url(Bin.Random(32));
            WebLink l = new WebLink(); l.Hash = Bin.Hex(Bin.Sha256(Bin.Utf8(tok))); l.TenantId = n.TenantId; l.User = n.User; l.NodeId = n.Id; l.Created = Clock.Unix();
            lock (St.Sync)
            {
                St.D.WebLinks.RemoveAll(x => x.Used || Clock.Unix() - x.Created > WebLinkSeconds);
                if (St.D.WebLinks.Count(x => x.NodeId == n.Id) >= 5) throw new UserFacingException("Too many open sign-in links from this device; wait a minute.", "");
                St.D.WebLinks.Add(l);
            }
            St.Save();
            Audit.Append(n.TenantId, Actor(n), "web.link", n.User, "ok", null);
            string path = "/login/once#t=" + tok;   // the fragment never reaches a server, proxy or access log (vote 9, X1)
            return O("console", console == null ? null : "http://127.0.0.1:" + ConsolePort + path, "web", Cfg.WebUrl == null ? null : Cfg.WebUrl.TrimEnd('/') + path,
                     "expiresIn", WebLinkSeconds);
        }

        WebLink FindLink(string tok)
        {
            if (tok == null || !tok.StartsWith("kwl1.")) return null;
            string h = Bin.Hex(Bin.Sha256(Bin.Utf8(tok)));
            lock (St.Sync)
                return St.D.WebLinks.FirstOrDefault(x => !x.Used && Clock.Unix() - x.Created <= WebLinkSeconds && Bin.Eq(Bin.Utf8(x.Hash), Bin.Utf8(h)));
        }

        /// Says whose link this is, without using it, so the page can ask "Sign in as maya from laptop-1?" (vote 9: a link someone
        /// else sent you must not sign you in as them without you seeing it).
        public JsonObject WebLinkPeek(string tok)
        {
            WebLink l = FindLink(tok);
            if (l == null) return null;
            Node n = St.NodeById(l.NodeId);
            bool mfa; lock (St.Sync) mfa = St.D.Mfa.Any(x => x.TenantId == l.TenantId && x.User == l.User);
            return O("user", l.User, "device", n == null ? null : n.Name, "needsCode", mfa, "tenant", l.TenantId);
        }

        /// Uses the link and starts a session; the result is the cookie value. Asks for a TOTP code when the user has one.
        public string WebLinkRedeem(string tok, string code, string listener)
        {
            WebLink l = FindLink(tok);
            if (l == null) throw new UserFacingException("This sign-in link is not valid any more (they work once, for 60 seconds).", "Run keyway account again.");
            Node n = St.NodeById(l.NodeId);
            if (n == null || n.Revoked || KeyExpired(n) || ScimDeactivated(St.Tenant(l.TenantId), l.User))
                throw new UserFacingException("The device that made this link can't sign in any more.", "");
            bool mfa; lock (St.Sync) mfa = St.D.Mfa.Any(x => x.TenantId == l.TenantId && x.User == l.User);
            if (mfa)
            {
                try { CheckUserTotp(l.TenantId, l.User, code, l.User + "@web"); }
                catch (UserFacingException)
                {
                    // Vote 9b (P1): a stolen link can't be used to guess codes; after 5 wrong ones it is burned.
                    bool burned; lock (St.Sync) { l.BadCodes++; burned = l.BadCodes >= 5; if (burned) l.Used = true; }
                    if (burned) { St.Save(); Audit.Append(l.TenantId, l.User + "@web", "web.link", l.User, "denied", O("reason", "5 wrong codes; link burned")); throw new UserFacingException("Too many wrong codes; this link no longer works.", "Run keyway account again."); }
                    throw;
                }
            }
            lock (St.Sync) { if (l.Used) throw new UserFacingException("This sign-in link was already used.", "Run keyway account again."); l.Used = true; }
            string sid = WebSessionStart(l.TenantId, l.User, l.NodeId, listener, "device");
            Audit.Append(l.TenantId, l.User + "@web", "web.signin", l.User, "ok", O("via", "device", "device", n.Name, "listener", listener));
            return sid;
        }

        /// Checks a TOTP code for a person (per-user replay protection, shared with the devices' mfa.verify).
        void CheckUserTotp(string tenant, string user, string code, string actor)
        {
            MfaSecret ms;
            lock (St.Sync) ms = St.D.Mfa.FirstOrDefault(x => x.TenantId == tenant && x.User == user);
            if (ms == null) throw new UserFacingException("Two-factor is not set up for " + user + ".", "");
            if (string.IsNullOrEmpty(code)) throw new UserFacingException("Enter the current code from your authenticator app.", "");
            byte[] secret = mfaSeal.Open(Bin.FromB64Url(ms.Sealed), "mfa/" + tenant + "/" + user);
            long c = Totp.Verify(secret, code, Clock.Unix());
            CryptographicOperations.ZeroMemory(secret);
            lock (St.Sync)
            {
                if (c < 0 || c <= ms.LastCounter)
                {
                    Audit.Append(tenant, actor, "mfa.verify", user, "denied", O("where", "web"));
                    throw new UserFacingException("That code is not valid (or was already used).", "Use the current code from your authenticator app.");
                }
                ms.LastCounter = c;
            }
            St.Save();
        }

        // ------------------------------------------------------------------ sessions

        public string WebSessionStart(string tenant, string user, string nodeId, string listener, string via)
        {
            string sid = Bin.B64Url(Bin.Random(32));
            WebSession s = new WebSession(); s.Hash = Bin.Hex(Bin.Sha256(Bin.Utf8(sid))); s.TenantId = tenant; s.User = user; s.NodeId = nodeId;
            s.Listener = listener; s.Via = via; s.Created = s.LastSeen = Clock.Unix();
            lock (St.Sync)
            {
                long now = Clock.Unix();
                St.D.WebSessions.RemoveAll(x => now - x.LastSeen > WebIdleSeconds || now - x.Created > WebAbsoluteSeconds);
                St.D.WebSessions.Add(s);
            }
            St.Save();
            return sid;
        }

        /// The session for this cookie on THIS listener, or null. It ends when idle, at its absolute limit, or when its device or
        /// person is revoked (checked on every request).
        public WebSession WebSessionGet(string sid, string listener)
        {
            if (string.IsNullOrEmpty(sid)) return null;
            string h = Bin.Hex(Bin.Sha256(Bin.Utf8(sid)));
            WebSession s;
            long now = Clock.Unix();
            lock (St.Sync) s = St.D.WebSessions.FirstOrDefault(x => Bin.Eq(Bin.Utf8(x.Hash), Bin.Utf8(h)));
            if (s == null || s.Listener != listener) return null;
            bool dead = now - s.LastSeen > WebIdleSeconds || now - s.Created > WebAbsoluteSeconds;
            if (!dead && s.NodeId != null) { Node n = St.NodeById(s.NodeId); dead = n == null || n.Revoked || KeyExpired(n); }
            if (!dead && s.User != null) dead = ScimDeactivated(St.Tenant(s.TenantId), s.User);
            if (dead) { WebSessionEnd(sid); return null; }
            if (now - s.LastSeen > 60) { s.LastSeen = now; St.Save(); }
            return s;
        }

        public void WebSessionEnd(string sid)
        {
            string h = Bin.Hex(Bin.Sha256(Bin.Utf8(sid ?? "")));
            int n; lock (St.Sync) n = St.D.WebSessions.RemoveAll(x => x.Hash == h);
            if (n > 0) St.Save();
        }

        /// A12/A13: revoking a device ends the web sessions it approved, and deactivating a person ends all of theirs.
        void EndWebSessionsFor(string tenant, string user, string nodeId)
        {
            int n;
            lock (St.Sync) n = St.D.WebSessions.RemoveAll(x => x.TenantId == tenant && ((nodeId != null && x.NodeId == nodeId) || (nodeId == null && user != null && x.User == user)));
            if (n > 0) St.Save();
        }

        /// The role of a session. Decided by the listener that accepted the request and the person, never by an IP address.
        public string WebRole(WebSession s)
        {
            if (s.Via == "console-token") return s.Listener == "console" ? RoleAdmin : null;
            if (s.Listener != "console") return RoleUser;
            Node n = s.NodeId == null ? null : St.NodeById(s.NodeId);
            if (n == null) return RoleUser;
            if (IsAdmin(n)) return RoleAdmin;
            return RolesOf(n, PolicyFor(n.TenantId)) != null ? RoleScoped : RoleUser;
        }

        /// Every web RPC passes here. The role check happens on the server; the web app only hides what it can't use.
        public JsonNode WebRpc(WebSession s, string method, JsonObject p)
        {
            string role = WebRole(s);
            if (role == null || !WebAllowed(role, method))
                throw new ForbiddenException("Your role (" + (role ?? "none") + ") can't do that here.", s.Listener != "console" && role == RoleUser ? "Admin pages are only on the server's own console (127.0.0.1)." : "");
            string actor = s.Via == "console-token" ? "console-token" : s.User + "@web";
            if (method == "session.caps") return Caps(s, role);
            if (method.StartsWith("me."))
            {
                if (s.User == null) throw new ForbiddenException("The break-glass sign-in has no account of its own.", "Sign in with keyway account to use My account.");
                return MeRpc(s.TenantId, s.User, s.NodeId == null ? null : St.NodeById(s.NodeId), actor, method, p);
            }
            if (role == RoleScoped)
            {
                Node n = St.NodeById(s.NodeId);
                Policy pol = PolicyFor(n.TenantId);
                Dictionary<string, HashSet<string>> roles = RolesOf(n, pol);
                if (roles == null) throw new ForbiddenException("Your admin role was removed.", "");
                return ScopedAdminRpc(n, pol, roles, method, p);
            }
            return AdminRpc(s.TenantId, actor, false, method, p);
        }

        /// What this session may see: the web app draws its navigation from this alone (vote 9, P4).
        JsonObject Caps(WebSession s, string role)
        {
            JsonArray views = new JsonArray();
            JsonObject abilities = null;
            if (role == RoleAdmin) foreach (string v in new string[] { "overview", "devices", "sessions", "access", "approvals", "servers", "audit", "enroll" }) views.Add(v);
            else if (role == RoleScoped)
            {
                Node n = St.NodeById(s.NodeId);
                Dictionary<string, HashSet<string>> r = RolesOf(n, PolicyFor(n.TenantId));
                abilities = new JsonObject();
                foreach (KeyValuePair<string, HashSet<string>> kv in r) { JsonArray a = new JsonArray(); foreach (string x in kv.Value.OrderBy(x => x)) a.Add(x); abilities[kv.Key] = a; }
                if (r.ContainsKey("nodes")) views.Add("devices");
                if (r.ContainsKey("sessions")) views.Add("sessions");
                if (r.ContainsKey("approvals")) views.Add("approvals");
                if (r.ContainsKey("audit")) views.Add("audit");
            }
            if (s.User != null) { views.Add("account"); views.Add("myaccess"); }
            Tenant t = St.Tenant(s.TenantId);
            return O("role", role, "user", s.User, "tenant", s.TenantId, "tenantName", t == null ? s.TenantId : t.Name, "listener", s.Listener,
                     "via", s.Via, "views", views, "abilities", abilities, "breakGlass", s.Via == "console-token");
        }

        // ------------------------------------------------------------------ SSO into the web app (API listener)

        internal HttpResp WebSsoStart(string tenant)
        {
            OidcSettings os = OidcFor(tenant);
            OidcProvider prov = Provider(tenant, os);
            OidcPending pend = new OidcPending();
            pend.State = Bin.B64Url(Bin.Random(24)); pend.Nonce = Bin.B64Url(Bin.Random(24)); pend.Verifier = Pkce.NewVerifier();
            pend.Tenant = tenant; pend.Created = Clock.Unix(); pend.WebPanel = true; pend.BrowserBind = Bin.B64Url(Bin.Random(24)); pend.PeerFp = "web";
            lock (oidcPending)
            {
                foreach (string k in oidcPending.Where(kv => Clock.Unix() - kv.Value.Created > OidcPendingSeconds).Select(kv => kv.Key).ToList()) oidcPending.Remove(k);
                if (oidcPending.Count > 10000) return Page(503, "Too many sign-ins in progress; try again in a few minutes.");
                oidcPending[pend.State] = pend;
            }
            HttpResp go = Redirect(Oidc.AuthorizeUrl(prov, os, pend.State, pend.Nonce, pend.Verifier));
            go.ExtraHeaders.Add("Set-Cookie: kwbs=" + pend.BrowserBind + "; HttpOnly; SameSite=Lax; Path=/oidc/callback; Max-Age=" + OidcPendingSeconds + SecureFlag);
            return go;
        }

        HttpResp WebSignedIn(OidcPending pend, HttpReq req, string user, List<string> groups)
        {
            string bind = CookieValue(req, "kwbs");
            if (bind == null || !CryptographicOperations.FixedTimeEquals(Bin.Utf8(bind), Bin.Utf8(pend.BrowserBind)))
                throw new UserFacingException("This sign-in was started in another browser.", "Start it again in this browser.");
            string sid = WebSessionStart(pend.Tenant, user, null, "api", "oidc");
            pend.Result = new JsonObject();
            Audit.Append(pend.Tenant, user + "@web", "web.signin", user, "ok", O("via", "oidc", "listener", "api", "groups", string.Join(",", groups)));
            HttpResp go = Redirect("/#/account");
            go.ExtraHeaders.Add("Set-Cookie: " + WebCookieName("api") + "=" + sid + "; HttpOnly; SameSite=Strict; Path=/; Max-Age=" + WebAbsoluteSeconds + SecureFlag);
            go.ExtraHeaders.Add("Set-Cookie: kwbs=; HttpOnly; Path=/oidc/callback; Max-Age=0" + SecureFlag);
            return go;
        }

        public static void CheckWebUrl(string url)
        {
            if (url == null) return;
            Uri u;
            if (!Uri.TryCreate(url, UriKind.Absolute, out u) || u.Scheme != "https" || !string.IsNullOrEmpty(u.UserInfo) || u.Query.Length > 0 || u.Fragment.Length > 0
                || url.IndexOfAny(new char[] { '\r', '\n', ' ', '"', '<', '>' }) >= 0)
                throw new UserFacingException("webUrl in server.json must be the https:// address people use to reach the API listener.", "For example https://keyway.example.com");
        }

        /// One cookie per listener, because cookies ignore ports (vote 9, P2): __Host- on HTTPS.
        internal string WebCookieName(string listener)
        {
            if (listener == "console") return "kw_console";
            return api != null && api.Tls ? "__Host-kw_user" : "kw_user";
        }
        internal bool ApiTls { get { return api != null && api.Tls; } }
    }
}
