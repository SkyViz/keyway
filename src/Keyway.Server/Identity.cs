// SPDX-License-Identifier: AGPL-3.0-only
// B1 identity and policy (docs/panel/ballot-4.md, round-4-tally.md):
//   A12 device tags, reusable/ephemeral enrollment keys, device key expiry and re-auth
//   A7  OIDC sign-in (authorization code + PKCE) for user devices
//   A8  SCIM 2.0 Users/Groups (deactivate -> revoke devices, end sessions)
//   A9  posture reports
//   A11 node-signing lock: the server only stores and forwards lock signatures; connectors verify them
//   F18 guest invites, F60 site-scoped admin roles, F53 anomaly alerts
// New HTTP endpoints (OIDC callback, SCIM, REST) live on the API listener, which is off unless `serve --api` is given,
// binds 127.0.0.1 unless --api-public, and goes through an AcceptGate (C2).
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed partial class KeywayServer
    {
        static readonly Regex NameRe = new Regex("^[a-z0-9][a-z0-9._-]{0,62}$");

        // ------------------------------------------------------------------ groups from every source

        /// Groups a user gets from outside the policy file: GitHub team sync, the last SSO sign-in, SCIM.
        public IEnumerable<string> ExtraGroups(Tenant t, string user)
        {
            HashSet<string> g = new HashSet<string>(GitHubSync.GroupsFor(t, user));
            if (t == null || user == null) return g;
            lock (St.Sync)
            {
                List<string> idp;
                if (t.IdpGroups != null && t.IdpGroups.TryGetValue(user, out idp)) foreach (string x in idp) g.Add(x);
                if (t.ScimGroups != null && t.ScimUsers != null)
                {
                    ScimUser su = t.ScimUsers.FirstOrDefault(x => x.User == user && x.Active);
                    if (su != null) foreach (ScimGroup sg in t.ScimGroups) if (sg.Members.Contains(su.Id)) g.Add(sg.Group);
                }
            }
            return g;
        }

        /// A8: a user deactivated by SCIM can't enroll, sign in or use devices.
        bool ScimDeactivated(Tenant t, string user)
        {
            if (t == null || t.ScimUsers == null || user == null) return false;
            lock (St.Sync) return t.ScimUsers.Any(x => x.User == user && !x.Active);
        }

        // ------------------------------------------------------------------ C8 schema upgrade

        void UpgradeStore()
        {
            if (St.D.Version >= 2) return;
            string store = P("store.json");
            if (File.Exists(store))
            {
                string bak = P("store.json.pre-v2-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss"));
                File.Copy(store, bak, false);
                Log.Info("store upgraded to version 2 (identity fields); backup " + bak);
            }
            St.D.Version = 2;
            St.Save();
        }

        // ------------------------------------------------------------------ enrollment helpers

        JsonObject EnrollResult(Node n)
        {
            return O("nodeId", n.Id, "tenant", n.TenantId, "user", n.User, "site", n.Site, "kind", n.Kind, "keyExpiresAt", n.KeyExpiresAt,
                     "serverKey", Key.Public.Encode(), "rootKey", RootPub.Encode(), "serverCert", File.ReadAllText(P("server.cert")).Trim());
        }

        long KeyExpiry(Policy pol, int overrideDays)
        {
            int days = overrideDays > 0 ? overrideDays : pol.Devices.KeyExpiryDays;
            return days > 0 ? Clock.Unix() + days * 86400L : 0;
        }

        static bool KeyExpired(Node n) { return n.Kind == "user" && n.KeyExpiresAt > 0 && Clock.Unix() > n.KeyExpiresAt; }

        static string Day(long unix) { return unix <= 0 ? "never" : DateTimeOffset.FromUnixTimeSeconds(unix).UtcDateTime.ToString("yyyy-MM-dd HH:mm") + " UTC"; }

        /// An existing, expired (not revoked) user device of the same user re-authenticates: its key gets a new expiry.
        bool TryRenew(Node existing, string tenant, string user, long newExpiry, string via, string actor)
        {
            if (existing == null || existing.Revoked || existing.Kind != "user" || existing.TenantId != tenant || existing.User != user) return false;
            existing.KeyExpiresAt = newExpiry;
            St.Save();
            Audit.Append(tenant, actor, "device.reauth", existing.Id, "ok", O("via", via, "until", newExpiry));
            return true;
        }

        // ------------------------------------------------------------------ A7 OIDC

        sealed class OidcPending
        {
            public string State, Nonce, Verifier, Tenant, PeerFp, PeerKey, Name, Version;
            public bool Browser; public string BrowserTo, BrowserBind;   // A15
            public bool WebPanel;   // vote 9: SSO into the web user panel
            public long Created;
            public JsonObject Result;
            public string Error, Hint;
        }

        readonly Dictionary<string, OidcPending> oidcPending = new Dictionary<string, OidcPending>();
        readonly Dictionary<string, OidcProvider> oidcProviders = new Dictionary<string, OidcProvider>();
        public const int OidcPendingSeconds = 600;

        OidcProvider Provider(string tenant, OidcSettings s)
        {
            lock (oidcProviders)
            {
                OidcProvider p;
                if (oidcProviders.TryGetValue(tenant + "|" + s.Issuer, out p) && Clock.Unix() - p.FetchedAt < 3600) return p;
            }
            OidcProvider np = Oidc.Discover(s);
            lock (oidcProviders) oidcProviders[tenant + "|" + s.Issuer] = np;
            return np;
        }

        OidcSettings OidcFor(string tenant)
        {
            Policy pol = PolicyFor(tenant);
            if (pol.Identity == null || pol.Identity.Oidc == null)
                throw new UserFacingException("Single sign-on is not set up for this organization.", "Ask your admin for an enrollment token, or to add identity.oidc to the policy.");
            if (api == null) throw new UserFacingException("Single sign-on needs the server's API listener (for the sign-in callback), which is off.", "The server operator starts it with: keyway-server serve --api 127.0.0.1:7481 (behind a TLS proxy) or --api-cert.");
            return pol.Identity.Oidc;
        }

        JsonNode OidcStart(Ctx ctx, JsonObject p)
        {
            string tenant = S(p, "tenant") ?? "default";
            if (St.Tenant(tenant) == null) throw new UserFacingException("Unknown organization '" + tenant + "'.", "");
            OidcSettings s = OidcFor(tenant);
            OidcProvider prov = Provider(tenant, s);
            OidcPending pend = new OidcPending();
            pend.State = Bin.B64Url(Bin.Random(24)); pend.Nonce = Bin.B64Url(Bin.Random(24)); pend.Verifier = Pkce.NewVerifier();
            pend.Tenant = tenant; pend.PeerFp = ctx.Peer.Fingerprint; pend.PeerKey = ctx.Peer.Encode(); pend.Created = Clock.Unix();
            pend.Name = (S(p, "name") ?? "device").Trim(); if (pend.Name.Length > 64) pend.Name = pend.Name.Substring(0, 64);
            pend.Version = S(p, "version");
            lock (oidcPending)
            {
                foreach (string k in oidcPending.Where(kv => Clock.Unix() - kv.Value.Created > OidcPendingSeconds).Select(kv => kv.Key).ToList()) oidcPending.Remove(k);
                if (oidcPending.Count > 10000) throw new UserFacingException("Too many sign-ins in progress.", "Try again in a few minutes.");
                oidcPending[pend.State] = pend;
            }
            Audit.Append(tenant, ctx.Peer.Fingerprint, "oidc.start", null, "ok", null);
            return O("url", Oidc.AuthorizeUrl(prov, s, pend.State, pend.Nonce, pend.Verifier), "state", pend.State, "expiresIn", OidcPendingSeconds);
        }

        JsonNode OidcPoll(Ctx ctx, JsonObject p)
        {
            OidcPending pend;
            lock (oidcPending) oidcPending.TryGetValue(S(p, "state") ?? "", out pend);
            // The poll must come from the same key that started the sign-in: knowing the state alone is not enough.
            if (pend == null || pend.PeerFp != ctx.Peer.Fingerprint || Clock.Unix() - pend.Created > OidcPendingSeconds)
                throw new UserFacingException("This sign-in is unknown or expired.", "Run `keyway login --sso` again.");
            if (pend.Error != null) { lock (oidcPending) oidcPending.Remove(pend.State); throw new UserFacingException(pend.Error, pend.Hint ?? ""); }
            if (pend.Result == null) return O("pending", true);
            lock (oidcPending) oidcPending.Remove(pend.State);
            return pend.Result;
        }

        HttpResp OidcCallback(HttpReq req)
        {
            string state = req.Q("state"), code = req.Q("code"), err = req.Q("error");
            OidcPending pend;
            lock (oidcPending) oidcPending.TryGetValue(state ?? "", out pend);
            if (pend == null || pend.Result != null || pend.Error != null || Clock.Unix() - pend.Created > OidcPendingSeconds)
                return Page(400, "This sign-in link is unknown, already used or expired. Start again with: keyway login --sso");
            try
            {
                if (err != null) throw new UserFacingException("The identity provider refused the sign-in (" + err + ").", "Check that you may use Keyway, then try again.");
                if (string.IsNullOrEmpty(code)) throw new UserFacingException("The identity provider sent no code.", "");
                OidcSettings s = OidcFor(pend.Tenant);
                string nonce = pend.Nonce;
                pend.Nonce = null;   // single use, even if the exchange fails
                JsonObject claims = Oidc.Redeem(Provider(pend.Tenant, s), s, code, pend.Verifier, nonce, Clock.Unix());
                string admittedBy; bool unverified;
                string user = Oidc.UserFromClaims(claims, s, out admittedBy, out unverified);
                Tenant t = St.Tenant(pend.Tenant);
                // Real-Okta test: e-mail users are named by the part before @, so alice@a.com and alice@b.com would be one user.
                // The first address to sign in owns the name; another address with the same name is refused.
                string full = claims[s.UserClaim ?? "email"].ToString().Trim().ToLowerInvariant(), owner = null;
                // R5 (P1): the name is also bound to the IdP account (issuer + sub) that first signed in with it, so an address
                // that the IdP later recycles or reassigns to someone else can't take the existing user over.
                string sub = claims["sub"] == null ? "" : claims["sub"].ToString();
                if (sub.Length == 0) throw new UserFacingException("The sign-in token has no 'sub' claim.", "The identity provider must send one; ask your admin.");
                string account = s.Issuer + " " + sub, boundTo = null;
                lock (St.Sync)
                {
                    if (t.OidcNames == null) t.OidcNames = new Dictionary<string, string>();
                    if (t.OidcSubs == null) t.OidcSubs = new Dictionary<string, string>();
                    if (t.OidcNames.TryGetValue(user, out owner) && owner == full) owner = null;
                    if (owner == null && t.OidcSubs.TryGetValue(user, out boundTo) && boundTo == account) boundTo = null;
                    if (owner == null && boundTo == null) { t.OidcNames[user] = full; t.OidcSubs[user] = account; }
                }
                if (owner != null) throw new UserFacingException("The Keyway user name '" + user + "' already belongs to " + owner + ", so " + full + " can't sign in with it.", "Two accounts map to the same name. Ask your admin.");
                if (boundTo != null) throw new UserFacingException("The Keyway user '" + user + "' belongs to a different account at the identity provider (its 'sub' changed), so this sign-in is refused.", "If the account was really replaced, an admin removes the old binding with: keyway-server sso unbind " + user);
                if (unverified) Audit.Append(pend.Tenant, user, "oidc.unverified", full, "ok", O("hint", "admitted by allowedEmails without email_verified because emailVerifiedOptional is set"));
                Audit.Append(pend.Tenant, user, "oidc.admit", full, "ok", O("by", admittedBy));
                if (ScimDeactivated(t, user)) throw new UserFacingException("The account " + user + " is deactivated.", "Ask your admin.");
                List<string> groups = Oidc.GroupsFromClaims(claims, s);
                if (s.GroupsClaim != null && claims[s.GroupsClaim] == null)   // found with real Okta: a missing claim gave no groups, silently
                    Audit.Append(pend.Tenant, user, "oidc.groups", s.GroupsClaim, "missing", O("hint", "the ID token has no '" + s.GroupsClaim + "' claim, so IdP groups give no access; configure the identity provider to send it", "claimsReceived", string.Join(",", claims.Select(kv => kv.Key))));   // names only, never values
                lock (St.Sync) { if (t.IdpGroups == null) t.IdpGroups = new Dictionary<string, List<string>>(); t.IdpGroups[user] = groups; }
                if (pend.Browser) return BrowserSignedIn(pend, req, user, groups);
                if (pend.WebPanel) return WebSignedIn(pend, req, user, groups);
                Policy pol = PolicyFor(pend.Tenant);
                long exp = KeyExpiry(pol, s.SessionDays);
                Node existing = St.NodeByFp(pend.PeerFp);
                Node n;
                if (existing != null)
                {
                    if (!TryRenew(existing, pend.Tenant, user, exp, "oidc", user)) throw new UserFacingException("This device key belongs to another account.", "Use a fresh key (a new --home folder).");
                    n = existing;
                }
                else
                {
                    n = new Node();
                    n.Id = Store.NewId("n"); n.TenantId = pend.Tenant; n.Kind = "user"; n.User = user; n.Name = pend.Name;
                    n.PublicKey = pend.PeerKey; n.Fingerprint = pend.PeerFp; n.CreatedAt = Clock.Unix(); n.Version = pend.Version;
                    n.KeyExpiresAt = exp; n.Via = "oidc";
                    AnomalyNewDevice(t, pol, user, n.Name);
                    lock (St.Sync) St.D.Nodes.Add(n);
                    St.Save();
                    Audit.Append(n.TenantId, user, "enroll", n.Id, "ok", O("kind", "user", "name", n.Name, "via", "oidc", "fingerprint", n.Fingerprint, "groups", string.Join(",", groups)));
                    RecordEligibility(new string[] { n.TenantId }, "sso sign-in");
                }
                St.Save();
                pend.Result = EnrollResult(n);
                return Page(200, "Signed in to Keyway as " + user + ". You can close this tab and go back to the terminal.");
            }
            catch (UserFacingException e)
            {
                pend.Error = e.Message; pend.Hint = e.Hint;
                Audit.Append(pend.Tenant, pend.PeerFp, "oidc.callback", null, "denied", O("reason", e.Message));
                return Page(403, e.Message + " " + e.Hint);
            }
            catch (Exception e)
            {
                pend.Error = "The sign-in failed: " + e.GetBaseException().Message; pend.Hint = "Try again.";
                Audit.Append(pend.Tenant, pend.PeerFp, "oidc.callback", null, "failed", O("error", e.GetBaseException().Message));
                return Page(502, pend.Error);
            }
        }

        /// Keyway's own pages on the API listener (/oidc/callback, /b/), with the AGPL-3.0 source offer (vote 8).
        HttpResp Page(int status, string text)
        {
            string esc = WebUtility.HtmlEncode(text);
            return HttpResp.Text(status, "text/html; charset=utf-8", "<!doctype html><meta charset=utf-8><title>Keyway</title><p style=\"font:16px sans-serif;margin:3em\">" + esc + "</p>" + SourceFooterHtml());
        }

        // ------------------------------------------------------------------ A8 SCIM 2.0

        const string ScimUserSchema = "urn:ietf:params:scim:schemas:core:2.0:User";
        const string ScimGroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group";

        static HttpResp ScimJson(int status, JsonNode body)
        {
            HttpResp r = HttpResp.Json(status, body == null ? "" : body.ToJsonString());
            r.ContentType = "application/scim+json; charset=utf-8";
            return r;
        }

        static HttpResp ScimError(int status, string detail)
        {
            JsonObject o = new JsonObject();
            JsonArray sch = new JsonArray(); sch.Add("urn:ietf:params:scim:api:messages:2.0:Error"); o["schemas"] = sch;
            o["status"] = status.ToString(); o["detail"] = detail;
            return ScimJson(status, o);
        }

        static string ScimUserName(string userName)
        {
            string u = (userName ?? "").Trim().ToLowerInvariant();
            int at = u.IndexOf('@');
            if (at > 0) u = u.Substring(0, at);
            u = Regex.Replace(u, "[^a-z0-9._-]", "-");
            return NameRe.IsMatch(u) ? u : null;
        }

        JsonObject ScimUserJson(ScimUser u)
        {
            JsonObject o = new JsonObject();
            JsonArray sch = new JsonArray(); sch.Add(ScimUserSchema); o["schemas"] = sch;
            o["id"] = u.Id; o["userName"] = u.UserName; o["active"] = u.Active;
            if (u.ExternalId != null) o["externalId"] = u.ExternalId;
            if (u.DisplayName != null) o["displayName"] = u.DisplayName;
            o["meta"] = O("resourceType", "User", "created", Day(u.Created), "lastModified", Day(u.Modified));
            o["urn:keyway:user"] = u.User;
            return o;
        }

        JsonObject ScimGroupJson(Tenant t, ScimGroup g)
        {
            JsonObject o = new JsonObject();
            JsonArray sch = new JsonArray(); sch.Add(ScimGroupSchema); o["schemas"] = sch;
            o["id"] = g.Id; o["displayName"] = g.DisplayName;
            if (g.ExternalId != null) o["externalId"] = g.ExternalId;
            JsonArray m = new JsonArray();
            foreach (string id in g.Members) { ScimUser u = t.ScimUsers.FirstOrDefault(x => x.Id == id); m.Add(O("value", id, "display", u == null ? null : u.UserName)); }
            o["members"] = m;
            o["meta"] = O("resourceType", "Group");
            return o;
        }

        static JsonObject ListResponse(IEnumerable<JsonObject> items)
        {
            JsonArray a = new JsonArray();
            foreach (JsonObject x in items) a.Add(x);
            JsonObject o = new JsonObject();
            JsonArray sch = new JsonArray(); sch.Add("urn:ietf:params:scim:api:messages:2.0:ListResponse"); o["schemas"] = sch;
            o["totalResults"] = a.Count; o["startIndex"] = 1; o["itemsPerPage"] = a.Count; o["Resources"] = a;
            return o;
        }

        /// SCIM base URL: <api>/scim/v2/<tenant>/ ; Authorization: Bearer <token from `keyway-server scim token`>.
        HttpResp Scim(HttpReq req, string tenant, string rest)
        {
            Tenant t = St.Tenant(tenant);
            string auth = req.Header("Authorization") ?? "";
            if (t == null || t.ScimTokenHash == null || !auth.StartsWith("Bearer ") ||
                !Bin.Eq(Bin.Utf8(t.ScimTokenHash), Bin.Utf8(Bin.Hex(Bin.Sha256(Bin.Utf8(auth.Substring(7).Trim()))))))
            {
                if (t != null) AuthFailure(tenant, "scim.auth", req.RemoteIp == null ? null : req.RemoteIp.ToString(), "missing or wrong token");
                return ScimError(401, "SCIM token missing or wrong");
            }
            lock (St.Sync) { if (t.ScimUsers == null) t.ScimUsers = new List<ScimUser>(); if (t.ScimGroups == null) t.ScimGroups = new List<ScimGroup>(); }
            JsonObject body = null;
            if (req.Body.Length > 0) { try { body = JsonNode.Parse(Bin.Str(req.Body)) as JsonObject; } catch (Exception) { return ScimError(400, "invalid JSON"); } }
            string[] seg = rest.Trim('/').Split('/');
            string kind = seg[0], id = seg.Length > 1 ? seg[1] : null;
            try
            {
                if (kind == "ServiceProviderConfig")
                    return ScimJson(200, JsonNode.Parse("{\"schemas\":[\"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig\"],\"patch\":{\"supported\":true},\"bulk\":{\"supported\":false},\"filter\":{\"supported\":true,\"maxResults\":1000},\"changePassword\":{\"supported\":false},\"sort\":{\"supported\":false},\"etag\":{\"supported\":false},\"authenticationSchemes\":[{\"type\":\"oauthbearertoken\",\"name\":\"Bearer token\"}]}"));
                if (kind == "Users") return ScimUsers(req, t, id, body);
                if (kind == "Groups") return ScimGroups(req, t, id, body);
                return ScimError(404, "unknown SCIM resource");
            }
            catch (UserFacingException e) { return ScimError(400, e.Message); }
        }

        static string FilterValue(string filter, string attr)
        {
            if (filter == null) return null;
            Match m = Regex.Match(filter, "^\\s*" + attr + "\\s+eq\\s+\"([^\"]*)\"\\s*$", RegexOptions.IgnoreCase);
            if (!m.Success) throw new UserFacingException("Only '" + attr + " eq \"...\"' filters are supported.", "");
            return m.Groups[1].Value;
        }

        HttpResp ScimUsers(HttpReq req, Tenant t, string id, JsonObject body)
        {
            ScimUser u = null;
            if (id != null) { lock (St.Sync) u = t.ScimUsers.FirstOrDefault(x => x.Id == id); if (u == null) return ScimError(404, "no such user"); }
            switch (req.Method)
            {
                case "GET":
                    if (u != null) return ScimJson(200, ScimUserJson(u));
                    {
                        string f = req.Q("filter");
                        string want = f == null ? null : FilterValue(f, "userName");
                        List<ScimUser> all; lock (St.Sync) all = t.ScimUsers.Where(x => want == null || string.Equals(x.UserName, want, StringComparison.OrdinalIgnoreCase)).ToList();
                        return ScimJson(200, ListResponse(all.Select(x => ScimUserJson(x))));
                    }
                case "POST":
                    {
                        if (body == null) return ScimError(400, "body required");
                        string un = body["userName"] == null ? null : body["userName"].ToString();
                        string kw = ScimUserName(un);
                        if (kw == null) return ScimError(400, "userName can't be mapped to a Keyway user name");
                        lock (St.Sync) if (t.ScimUsers.Any(x => x.User == kw)) return ScimError(409, "user exists");
                        u = new ScimUser(); u.Id = Store.NewId("su"); u.UserName = un; u.User = kw; u.Created = u.Modified = Clock.Unix();
                        u.Active = body["active"] == null || body["active"].ToString() != "false";
                        u.ExternalId = body["externalId"] == null ? null : body["externalId"].ToString();
                        u.DisplayName = body["displayName"] == null ? null : body["displayName"].ToString();
                        lock (St.Sync) t.ScimUsers.Add(u);
                        St.Save();
                        Audit.Append(t.Id, "scim", "scim.user.create", u.User, "ok", O("active", u.Active));
                        if (!u.Active) ScimDeactivate(t, u);
                        return ScimJson(201, ScimUserJson(u));
                    }
                case "PUT":
                case "PATCH":
                    {
                        if (u == null || body == null) return ScimError(400, "user id and body required");
                        bool? active = null;
                        if (req.Method == "PUT") { if (body["active"] != null) active = body["active"].ToString() != "false"; if (body["displayName"] != null) u.DisplayName = body["displayName"].ToString(); }
                        else
                        {
                            JsonArray ops = body["Operations"] as JsonArray;
                            if (ops == null) return ScimError(400, "Operations required");
                            foreach (JsonNode on in ops)
                            {
                                JsonObject op = on as JsonObject; if (op == null) continue;
                                string path = op["path"] == null ? null : op["path"].ToString();
                                JsonNode v = op["value"];
                                if (path != null && path.Equals("active", StringComparison.OrdinalIgnoreCase) && v != null) active = !v.ToString().Equals("false", StringComparison.OrdinalIgnoreCase);
                                else if (path == null && v is JsonObject && ((JsonObject)v)["active"] != null) active = ((JsonObject)v)["active"].ToString() != "false";
                            }
                        }
                        u.Modified = Clock.Unix();
                        if (active.HasValue && active.Value != u.Active)
                        {
                            u.Active = active.Value;
                            Audit.Append(t.Id, "scim", u.Active ? "scim.user.activate" : "scim.user.deactivate", u.User, "ok", null);
                            if (!u.Active) ScimDeactivate(t, u);
                        }
                        St.Save();
                        return ScimJson(200, ScimUserJson(u));
                    }
                case "DELETE":
                    {
                        if (u == null) return ScimError(400, "user id required");
                        u.Active = false;
                        ScimDeactivate(t, u);
                        // keep a deactivated record so the name can't come back through an old token or SSO
                        St.Save();
                        Audit.Append(t.Id, "scim", "scim.user.delete", u.User, "ok", null);
                        return ScimJson(204, null);
                    }
            }
            return ScimError(405, "method not allowed");
        }

        void ScimDeactivate(Tenant t, ScimUser u)
        {
            List<Node> devs;
            lock (St.Sync) devs = St.D.Nodes.Where(x => x.TenantId == t.Id && x.Kind == "user" && x.User == u.User && !x.Revoked).ToList();
            foreach (Node d in devs)
            {
                d.Revoked = true;
                Disconnect(d.Id);
                foreach (LiveSession s in Sessions.Where(z => z.ClientNode == d.Id)) KillSession(s.Sid, "scim", "user " + u.User + " was deactivated");
                Audit.Append(t.Id, "scim", "nodes.revoke", d.Id, "ok", O("name", d.Name, "user", d.User, "why", "scim deactivate"));
            }
            St.Save();
        }

        HttpResp ScimGroups(HttpReq req, Tenant t, string id, JsonObject body)
        {
            ScimGroup g = null;
            if (id != null) { lock (St.Sync) g = t.ScimGroups.FirstOrDefault(x => x.Id == id); if (g == null) return ScimError(404, "no such group"); }
            switch (req.Method)
            {
                case "GET":
                    if (g != null) return ScimJson(200, ScimGroupJson(t, g));
                    {
                        string f = req.Q("filter");
                        string want = f == null ? null : FilterValue(f, "displayName");
                        List<ScimGroup> all; lock (St.Sync) all = t.ScimGroups.Where(x => want == null || x.DisplayName == want).ToList();
                        return ScimJson(200, ListResponse(all.Select(x => ScimGroupJson(t, x))));
                    }
                case "POST":
                    {
                        if (body == null || body["displayName"] == null) return ScimError(400, "displayName required");
                        string dn = body["displayName"].ToString();
                        string gn = Regex.Replace(dn.ToLowerInvariant(), "[^a-z0-9._-]", "-");
                        if (!NameRe.IsMatch(gn)) return ScimError(400, "displayName can't be mapped to a group name");
                        lock (St.Sync) if (t.ScimGroups.Any(x => x.Group == gn)) return ScimError(409, "group exists");
                        g = new ScimGroup(); g.Id = Store.NewId("sg"); g.DisplayName = dn; g.Group = gn; g.Created = g.Modified = Clock.Unix();
                        g.ExternalId = body["externalId"] == null ? null : body["externalId"].ToString();
                        SetMembers(t, g, body["members"] as JsonArray, true);
                        lock (St.Sync) t.ScimGroups.Add(g);
                        St.Save();
                        Audit.Append(t.Id, "scim", "scim.group.create", g.Group, "ok", O("members", g.Members.Count));
                        return ScimJson(201, ScimGroupJson(t, g));
                    }
                case "PUT":
                    if (g == null || body == null) return ScimError(400, "group id and body required");
                    SetMembers(t, g, body["members"] as JsonArray, true);
                    g.Modified = Clock.Unix(); St.Save();
                    Audit.Append(t.Id, "scim", "scim.group.replace", g.Group, "ok", O("members", g.Members.Count));
                    return ScimJson(200, ScimGroupJson(t, g));
                case "PATCH":
                    {
                        if (g == null || body == null || !(body["Operations"] is JsonArray)) return ScimError(400, "group id and Operations required");
                        foreach (JsonNode on in (JsonArray)body["Operations"])
                        {
                            JsonObject op = on as JsonObject; if (op == null) continue;
                            string o = (op["op"] == null ? "" : op["op"].ToString()).ToLowerInvariant();
                            string path = op["path"] == null ? "" : op["path"].ToString();
                            JsonArray vals = op["value"] as JsonArray;
                            if (o == "add" && path == "members") SetMembers(t, g, vals, false);
                            else if (o == "replace" && path == "members") SetMembers(t, g, vals, true);
                            else if (o == "remove" && path.StartsWith("members"))
                            {
                                Match m = Regex.Match(path, "members\\[value eq \"([^\"]+)\"\\]");
                                if (m.Success) lock (St.Sync) g.Members.Remove(m.Groups[1].Value);
                                else if (vals != null) foreach (JsonNode v in vals) { JsonObject vo = v as JsonObject; if (vo != null && vo["value"] != null) lock (St.Sync) g.Members.Remove(vo["value"].ToString()); }
                                else lock (St.Sync) g.Members.Clear();
                            }
                        }
                        g.Modified = Clock.Unix(); St.Save();
                        Audit.Append(t.Id, "scim", "scim.group.patch", g.Group, "ok", O("members", g.Members.Count));
                        return ScimJson(200, ScimGroupJson(t, g));
                    }
                case "DELETE":
                    if (g == null) return ScimError(400, "group id required");
                    lock (St.Sync) t.ScimGroups.Remove(g);
                    St.Save();
                    Audit.Append(t.Id, "scim", "scim.group.delete", g.Group, "ok", null);
                    return ScimJson(204, null);
            }
            return ScimError(405, "method not allowed");
        }

        void SetMembers(Tenant t, ScimGroup g, JsonArray members, bool replace)
        {
            lock (St.Sync)
            {
                if (replace) g.Members.Clear();
                if (members == null) return;
                foreach (JsonNode m in members)
                {
                    JsonObject mo = m as JsonObject;
                    string v = mo == null || mo["value"] == null ? null : mo["value"].ToString();
                    if (v != null && t.ScimUsers.Any(x => x.Id == v) && !g.Members.Contains(v)) g.Members.Add(v);
                }
            }
        }

        // ------------------------------------------------------------------ F53 anomaly alerts

        static string Prefix(IPAddress ip)
        {
            if (ip == null) return null;
            ip = Cidr.Normalize(ip);
            byte[] b = ip.GetAddressBytes();
            if (b.Length == 4) { b[3] = 0; return new IPAddress(b) + "/24"; }
            for (int i = 6; i < 16; i++) b[i] = 0;
            return new IPAddress(b) + "/48";
        }

        AnomalyState AnomalyFor(Tenant t, string user)
        {
            if (t.Anomaly == null) t.Anomaly = new Dictionary<string, AnomalyState>();
            AnomalyState a;
            if (!t.Anomaly.TryGetValue(user, out a)) { a = new AnomalyState(); t.Anomaly[user] = a; }
            if (a.Hours == null || a.Hours.Length != 24) a.Hours = new int[24];
            return a;
        }

        void AnomalyNewDevice(Tenant t, Policy pol, string user, string device)
        {
            if (pol.Alerts == null || !pol.Alerts.Anomalies || t == null) return;
            bool had; lock (St.Sync) had = St.D.Nodes.Any(x => x.TenantId == t.Id && x.Kind == "user" && x.User == user && !x.Revoked);
            if (had) Alert(t.Id, "Anomaly: new device '" + device + "' enrolled for " + user, O("kind", "new-device", "user", user));
        }

        /// Called for every connect decision. Learns each user's network prefixes and hours; alerts on a new prefix,
        /// a connection at an hour never seen in 30+ samples, or 10+ refusals within 5 minutes (at most once per 30 min).
        public void AnomalyConnect(Tenant t, Policy pol, string user, IPAddress remote, bool allowed)
        {
            if (pol.Alerts == null || !pol.Alerts.Anomalies || t == null || user == null) return;
            long now = Clock.Unix();
            List<string> alerts = new List<string>();
            lock (St.Sync)
            {
                AnomalyState a = AnomalyFor(t, user);
                if (!allowed)
                {
                    a.Denials.Add(now);
                    a.Denials.RemoveAll(x => now - x > 300);
                    if (a.Denials.Count >= 10 && now - a.LastBurstAlert > 1800) { a.LastBurstAlert = now; alerts.Add(user + " was refused " + a.Denials.Count + " times in 5 minutes"); }
                }
                else
                {
                    string pf = Prefix(remote);
                    if (pf != null && !a.Prefixes.Contains(pf))
                    {
                        if (a.Prefixes.Count > 0) alerts.Add(user + " connected from a new network prefix " + pf + " (known: " + string.Join(", ", a.Prefixes.Take(5)) + ")");
                        a.Prefixes.Add(pf);
                        if (a.Prefixes.Count > 50) a.Prefixes.RemoveAt(0);
                    }
                    int h = Clock.Now().Hour;
                    if (a.Samples >= 30 && a.Hours[h] == 0) alerts.Add(user + " connected at " + h.ToString("00") + ":00 UTC, an hour never seen in " + a.Samples + " earlier connections");
                    a.Hours[h]++; a.Samples++;
                }
            }
            foreach (string x in alerts) Alert(t.Id, "Anomaly: " + x, O("kind", "anomaly", "user", user));
        }

        // ------------------------------------------------------------------ monitor: ephemeral devices

        void IdentityMonitor(Tenant t, Policy pol, long now)
        {
            int mins = pol.Devices.EffectiveEphemeralMinutes();
            List<Node> gone;
            lock (St.Sync) gone = St.D.Nodes.Where(x => x.TenantId == t.Id && x.Ephemeral && LiveMux(x.Id) == null && now - Math.Max(x.LastSeen, x.CreatedAt) > mins * 60L).ToList();
            foreach (Node n in gone)
            {
                foreach (LiveSession s in Sessions.Where(z => z.ClientNode == n.Id || z.ConnectorId == n.Id)) KillSession(s.Sid, "keyway", "ephemeral device removed");
                lock (St.Sync) St.D.Nodes.Remove(n);
                Audit.Append(t.Id, "keyway", "node.ephemeral-removed", n.Id, "ok", O("name", n.Name, "kind", n.Kind, "offlineMinutes", mins));
            }
            if (gone.Count > 0) St.Save();
        }

        // ------------------------------------------------------------------ F60 site-scoped admin roles

        /// The sites and abilities a non-admin user gets from policy roles; null = no role.
        Dictionary<string, HashSet<string>> RolesOf(Node an, Policy pol)
        {
            if (pol.Roles == null || pol.Roles.Count == 0) return null;
            Tenant t = St.Tenant(an.TenantId);
            HashSet<string> groups = new HashSet<string>(pol.GroupsOf(an.User, ExtraGroups(t, an.User)));
            Dictionary<string, HashSet<string>> r = new Dictionary<string, HashSet<string>>();   // ability -> sites
            foreach (PolicyRole ro in pol.Roles.Values)
            {
                if (!ro.Who.Any(w => w == "user:" + an.User || (w.StartsWith("group:") && groups.Contains(w.Substring(6))))) continue;
                foreach (string c in ro.Can) { HashSet<string> s; if (!r.TryGetValue(c, out s)) r[c] = s = new HashSet<string>(); foreach (string x in ro.Sites) s.Add(x); }
            }
            return r.Count == 0 ? null : r;
        }

        JsonNode ScopedAdminRpc(Node an, Policy pol, Dictionary<string, HashSet<string>> roles, string method, JsonObject p)
        {
            string tenant = an.TenantId, actor = an.User + "@" + an.Name + " (role)";
            Func<string, HashSet<string>> sites = delegate (string ability)
            {
                HashSet<string> s;
                if (!roles.TryGetValue(ability, out s)) throw new UserFacingException("Your admin role does not include '" + ability + "'.", "Ask a full admin.");
                return s;
            };
            Func<string, string> siteOfNode = delegate (string id) { Node x = St.NodeById(id); return x == null || x.TenantId != tenant ? null : x.Site; };
            Func<string, string> siteOfRes = delegate (string res) { PolicyResource r; return res != null && pol.Resources.TryGetValue(res, out r) ? r.Site : null; };
            switch (method)
            {
                case "whoami.roles":
                    {
                        JsonObject o = new JsonObject();
                        foreach (KeyValuePair<string, HashSet<string>> kv in roles) { JsonArray a = new JsonArray(); foreach (string s in kv.Value.OrderBy(x => x)) a.Add(s); o[kv.Key] = a; }
                        return o;
                    }
                case "sessions.list":
                    {
                        HashSet<string> s = sites("sessions");
                        JsonArray a = new JsonArray();
                        foreach (LiveSession x in Sessions.List(tenant, Clock.Unix())) if (s.Contains(siteOfNode(x.ConnectorId) ?? "")) a.Add(x.ToJson());
                        return a;
                    }
                case "sessions.kill":
                    {
                        HashSet<string> s = sites("sessions");
                        string sid = S(p, "sid");
                        LiveSession x = Sessions.Where(z => z.Tenant == tenant && z.Sid == sid).FirstOrDefault();
                        if (x == null || !s.Contains(siteOfNode(x.ConnectorId) ?? "")) throw new UserFacingException("No live session " + sid + " in your sites.", "List them with: keyway admin sessions");
                        KillSession(sid, actor, S(p, "reason") ?? "ended by a site admin");
                        return O("killed", 1);
                    }
                case "nodes.list":
                    {
                        HashSet<string> s = sites("nodes");
                        JsonArray all = (JsonArray)AdminRpc(tenant, actor, false, "nodes.list", p);
                        JsonArray a = new JsonArray();
                        foreach (JsonNode x in all) { JsonObject o = (JsonObject)x; if (o["site"] != null && s.Contains(o["site"].ToString())) a.Add(o.DeepClone()); }
                        return a;
                    }
                case "nodes.revoke":
                case "nodes.sign":
                case "drift.accept":
                    {
                        HashSet<string> s = sites("nodes");
                        if (!s.Contains(siteOfNode(S(p, "id")) ?? "")) throw new UserFacingException("That device is not a connector or agent in your sites.", "");
                        return AdminRpc(tenant, actor, false, method, p);
                    }
                case "runbook.run":
                    {
                        HashSet<string> s = sites("runbooks");
                        string target = S(p, "target") ?? "";
                        bool ok = (target.StartsWith("site:") && s.Contains(target.Substring(5))) || (target.StartsWith("node:") && s.Contains(siteOfNode(target.Substring(5)) ?? ""));
                        if (!ok) throw new UserFacingException("A site admin must target site:<one of " + string.Join(", ", s) + "> or node:<id> in those sites.", "");
                        return AdminRpc(tenant, actor, false, method, p);
                    }
                case "approvals.list":
                    {
                        HashSet<string> s = sites("approvals");
                        JsonArray all = (JsonArray)AdminRpc(tenant, actor, false, method, p);
                        JsonArray a = new JsonArray();
                        foreach (JsonNode x in all) { JsonObject o = (JsonObject)x; if (s.Contains(siteOfRes(o["resource"] == null ? null : o["resource"].ToString()) ?? "")) a.Add(o.DeepClone()); }
                        return a;
                    }
                case "approvals.decide":
                    {
                        HashSet<string> s = sites("approvals");
                        Approval ap; lock (St.Sync) ap = St.D.Approvals.FirstOrDefault(x => x.Id == S(p, "id") && x.TenantId == tenant);
                        if (ap == null || !s.Contains(siteOfRes(ap.Resource) ?? "")) throw new UserFacingException("No such request for a resource in your sites.", "");
                        return AdminRpc(tenant, actor, false, method, p);
                    }
                case "audit.list":
                    {
                        HashSet<string> s = sites("audit");
                        JsonArray all = (JsonArray)AdminRpc(tenant, actor, false, method, p);
                        JsonArray a = new JsonArray();
                        foreach (JsonNode x in all)
                        {
                            JsonObject o = (JsonObject)x;
                            string target = o["target"] == null ? null : o["target"].ToString();
                            if (s.Contains(siteOfRes(target) ?? siteOfNode(target ?? "") ?? "")) a.Add(o.DeepClone());
                        }
                        return a;
                    }
            }
            throw new UserFacingException("Site admins can use sessions, nodes, runbooks, approvals and audit for their sites only ('" + method + "' is not one of them).", "Ask a full admin.");
        }

        // ------------------------------------------------------------------ admin RPCs added by B1

        bool IdentityAdmin(Tenant t, string tenant, string actor, string method, JsonObject p, out JsonNode result)
        {
            result = null;
            switch (method)
            {
                case "nodes.tag":
                    {
                        Node x = St.NodeById(S(p, "id"));
                        if (x == null || x.TenantId != tenant) throw new UserFacingException("No such device in this tenant.", "");
                        x.Tags = ParseTags(S(p, "tags"));
                        St.Save();
                        Audit.Append(tenant, actor, "nodes.tag", x.Id, "ok", O("tags", string.Join(",", x.Tags)));
                        result = O("id", x.Id, "tags", string.Join(",", x.Tags));
                        return true;
                    }
                case "nodes.expiry":
                    {
                        Node x = St.NodeById(S(p, "id"));
                        if (x == null || x.TenantId != tenant) throw new UserFacingException("No such device in this tenant.", "");
                        int days = I(p, "days", 0);
                        if (days < 0 || days > 3650) throw new UserFacingException("days must be 0 (never expires) to 3650.", "");
                        x.KeyExpiresAt = days == 0 ? 0 : Clock.Unix() + days * 86400L;
                        St.Save();
                        Audit.Append(tenant, actor, "nodes.expiry", x.Id, "ok", O("until", x.KeyExpiresAt));
                        result = O("id", x.Id, "keyExpiresAt", x.KeyExpiresAt, "expires", Day(x.KeyExpiresAt));
                        return true;
                    }
                case "lock.attach":
                    {
                        // A11: stores a signature made OFFLINE with the lock key. The server can't create one; connectors
                        // with the lock pinned verify it themselves, so attaching a bad one only breaks that device.
                        Node x = St.NodeById(S(p, "id"));
                        if (x == null || x.TenantId != tenant) throw new UserFacingException("No such device in this tenant.", "");
                        x.LockSig = S(p, "sig");
                        St.Save();
                        Audit.Append(tenant, actor, "lock.attach", x.Id, "ok", O("name", x.Name));
                        result = O("id", x.Id, "fingerprint", x.Fingerprint, "tenant", tenant);
                        return true;
                    }
                case "scim.token":
                    {
                        string token = "kwscim_" + Bin.B64Url(Bin.Random(32));
                        t.ScimTokenHash = Bin.Hex(Bin.Sha256(Bin.Utf8(token)));
                        St.Save();
                        Audit.Append(tenant, actor, "scim.token", tenant, "ok", null);
                        result = O("token", token, "base", "/scim/v2/" + tenant + "/", "apiListening", api != null, "note", "Shown once. A new token replaces the old one.");
                        return true;
                    }
                case "scim.users":
                    {
                        JsonArray a = new JsonArray();
                        lock (St.Sync) if (t.ScimUsers != null) foreach (ScimUser u in t.ScimUsers) a.Add(O("id", u.Id, "userName", u.UserName, "user", u.User, "active", u.Active));
                        result = a;
                        return true;
                    }
            }
            return false;
        }

        static List<string> ParseTags(string s)
        {
            List<string> r = new List<string>();
            if (string.IsNullOrEmpty(s)) return r;
            foreach (string x in s.Split(','))
            {
                string tg = x.Trim().ToLowerInvariant();
                if (tg.StartsWith("tag:")) tg = tg.Substring(4);
                if (tg.Length == 0) continue;
                if (!NameRe.IsMatch(tg)) throw new UserFacingException("Tag '" + tg + "' is not valid (lowercase letters, digits, . _ -).", "");
                if (!r.Contains(tg)) r.Add(tg);
            }
            if (r.Count > 32) throw new UserFacingException("At most 32 tags per device.", "");
            return r;
        }
    }
}
