// SPDX-License-Identifier: AGPL-3.0-only
// A15 browser access (clientless) and F29 identity headers. A resource marked "browser": true is reachable at
// https://API-HOST/b/TENANT/NAME/ after an SSO sign-in in the browser. The server checks policy for every request and
// opens a normal connector session with its OWN key (KWP/1, post-quantum hybrid, experimental, unaudited), so the
// connector and its allow list, node lock and audit work exactly as for devices. Upstream requests carry
// X-Keyway-User, X-Keyway-Groups and X-Keyway-Assertion (a short-lived ticket signed by the server key that the
// application can verify); any such headers sent by the browser are removed first.
// Limits (documented): responses are buffered (max 32 MiB), no WebSockets or streaming, HTTP/1.1 to the upstream.
// D5 exception: the browser leg is classical TLS (the API listener's certificate).
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed partial class KeywayServer
    {
        sealed class BrowserSession { public string Tenant, User; public long Expires; public HashSet<string> Used = new HashSet<string>(); }
        readonly Dictionary<string, BrowserSession> browserSessions = new Dictionary<string, BrowserSession>();   // key: SHA-256 of the cookie
        public const int BrowserSessionHours = 8;
        public const int BrowserMaxResponse = 32 * 1024 * 1024;

        static string CookieValue(HttpReq req, string name)
        {
            string c = req.Header("Cookie");
            if (c == null) return null;
            foreach (string part in c.Split(';')) { string p = part.Trim(); if (p.StartsWith(name + "=")) return p.Substring(name.Length + 1); }
            return null;
        }

        string SecureFlag { get { return api != null && api.Tls ? "; Secure" : ""; } }

        static HttpResp Redirect(string to) { HttpResp r = HttpResp.Text(302, "text/plain", ""); r.ExtraHeaders.Add("Location: " + to); return r; }

        HttpResp BrowserAccess(HttpReq req)
        {
            string[] parts = req.Path.Substring(3).Split(new char[] { '/' }, 3);   // TENANT / NAME-or-login / rest
            if (parts.Length < 2 || St.Tenant(parts[0]) == null) return Page(404, "Unknown organization.");
            string tenant = parts[0];
            if (parts[1] == "login" && req.Method == "GET") return BrowserLogin(tenant, req.Q("to"));
            string res = parts[1];
            Policy pol = PolicyFor(tenant);
            PolicyResource r;
            if (!pol.Resources.TryGetValue(res, out r) || !r.Browser) return Page(404, "No browser resource '" + res + "'.");
            if (parts.Length == 2) return Redirect("/b/" + tenant + "/" + res + "/");
            BrowserSession bs = null;
            string cookie = CookieValue(req, "kwb");
            if (cookie != null)
            {
                string k = Bin.Hex(SHA256.HashData(Bin.Utf8(cookie)));
                lock (browserSessions) { browserSessions.TryGetValue(k, out bs); if (bs != null && (bs.Expires < Clock.Unix() || bs.Tenant != tenant)) { if (bs.Expires < Clock.Unix()) browserSessions.Remove(k); bs = null; } }
            }
            if (bs == null) return req.Method == "GET" ? Redirect("/b/" + tenant + "/login?to=" + Uri.EscapeDataString(res)) : Page(401, "Sign in first.");
            Tenant t = St.Tenant(tenant);
            if (ScimDeactivated(t, bs.User)) return Page(403, "The account " + bs.User + " is deactivated.");
            List<string> extra = ExtraGroups(t, bs.User).ToList();
            Subject s = new Subject(bs.User, pol.GroupsOf(bs.User, extra));
            s.Tags = new HashSet<string>(); s.ApprovedUntil = new Dictionary<string, long>(); s.LastUsed = new Dictionary<string, long>();
            lock (St.Sync)
                foreach (Approval a in St.D.Approvals)
                    if (a.TenantId == tenant && a.User == bs.User && a.Status == "approved" && a.Until > Clock.Unix()) s.ApprovedUntil[a.Resource] = a.Until;
            Decision d = pol.Evaluate(s, res);
            if (!d.Allowed)
            {
                Audit.Append(tenant, bs.User + "@browser", "connect", res, "denied", O("reason", d.Reason, "route", "browser"));
                return Page(403, d.Reason + " " + d.Hint);
            }
            bool first;
            lock (bs.Used) first = bs.Used.Add(res);
            try { return Forward(tenant, bs.User, s.Groups, pol, r, res, d, "/" + parts[2], req, first); }
            catch (UserFacingException e) { return Page(502, e.Message + " " + e.Hint); }
            catch (Exception e) { return Page(502, "The resource did not answer: " + e.GetBaseException().Message); }
        }

        HttpResp BrowserLogin(string tenant, string to)
        {
            OidcSettings os = OidcFor(tenant);
            OidcProvider prov = Provider(tenant, os);
            PolicyResource r;
            if (to == null || !PolicyFor(tenant).Resources.TryGetValue(to, out r) || !r.Browser) return Page(404, "Say which resource: /b/" + tenant + "/login?to=NAME");
            OidcPending pend = new OidcPending();
            pend.State = Bin.B64Url(Bin.Random(24)); pend.Nonce = Bin.B64Url(Bin.Random(24)); pend.Verifier = Pkce.NewVerifier();
            pend.Tenant = tenant; pend.Created = Clock.Unix(); pend.Browser = true; pend.BrowserTo = to; pend.BrowserBind = Bin.B64Url(Bin.Random(24));
            pend.PeerFp = "browser";
            lock (oidcPending)
            {
                foreach (string k in oidcPending.Where(kv => Clock.Unix() - kv.Value.Created > OidcPendingSeconds).Select(kv => kv.Key).ToList()) oidcPending.Remove(k);
                if (oidcPending.Count > 10000) return Page(503, "Too many sign-ins in progress; try again in a few minutes.");
                oidcPending[pend.State] = pend;
            }
            HttpResp go = Redirect(Oidc.AuthorizeUrl(prov, os, pend.State, pend.Nonce, pend.Verifier));
            // Binds the callback to THIS browser (login CSRF / session fixation): the callback must carry the same cookie.
            go.ExtraHeaders.Add("Set-Cookie: kwbs=" + pend.BrowserBind + "; HttpOnly; SameSite=Lax; Path=/oidc/callback; Max-Age=" + OidcPendingSeconds + SecureFlag);
            return go;
        }

        HttpResp BrowserSignedIn(OidcPending pend, HttpReq req, string user, List<string> groups)
        {
            string bind = CookieValue(req, "kwbs");
            if (bind == null || !CryptographicOperations.FixedTimeEquals(Bin.Utf8(bind), Bin.Utf8(pend.BrowserBind)))
                throw new UserFacingException("This sign-in was started in another browser.", "Open the resource link again in this browser.");
            string id = Bin.B64Url(Bin.Random(32));
            BrowserSession bs = new BrowserSession(); bs.Tenant = pend.Tenant; bs.User = user; bs.Expires = Clock.Unix() + BrowserSessionHours * 3600L;
            lock (browserSessions)
            {
                foreach (string k in browserSessions.Where(kv => kv.Value.Expires < Clock.Unix()).Select(kv => kv.Key).ToList()) browserSessions.Remove(k);
                browserSessions[Bin.Hex(SHA256.HashData(Bin.Utf8(id)))] = bs;
            }
            pend.Result = new JsonObject();
            Audit.Append(pend.Tenant, user + "@browser", "browser.signin", pend.BrowserTo, "ok", O("groups", string.Join(",", groups), "hours", BrowserSessionHours));
            HttpResp go = Redirect("/b/" + pend.Tenant + "/" + pend.BrowserTo + "/");
            go.ExtraHeaders.Add("Set-Cookie: kwb=" + id + "; HttpOnly; SameSite=Lax; Path=/b/" + pend.Tenant + "/; Max-Age=" + (BrowserSessionHours * 3600) + SecureFlag);
            go.ExtraHeaders.Add("Set-Cookie: kwbs=; HttpOnly; Path=/oidc/callback; Max-Age=0" + SecureFlag);
            return go;
        }

        static readonly HashSet<string> HopHeaders = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "Host", "Connection", "Keep-Alive", "Proxy-Authorization", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade", "Content-Length", "Cookie" };

        /// Opens a session to the resource as the server itself and returns the connector stream (KWP/1 inside).
        Stream ServerSession(string tenant, string user, Policy pol, PolicyResource r, string res, Decision d, string route)
        {
            List<Node> cands;
            lock (St.Sync) cands = St.D.Nodes.Where(x => x.TenantId == tenant && x.Kind == "connector" && x.Site == r.Site && !x.Revoked).ToList();
            cands = cands.Where(x => LiveMux(x.Id) != null).ToList();
            if (cands.Count == 0) throw new UserFacingException("No connector for site '" + r.Site + "' is online.", "");
            Node conn = cands[RandomNumberGenerator.GetInt32(cands.Count)];
            string sid = Store.NewId("s");
            JsonObject tb = O("sid", sid, "tenant", tenant, "user", user, "client", Key.Public.Fingerprint, "connector", conn.Id, "resource", res,
                              "address", r.Address, "protocol", r.Protocol, "record", false, "rule", d.Rule, "account", d.Account, "via", "browser");
            tb["maxUntil"] = Clock.Unix() + 300;
            string ticket = Ticket.Issue(Key, "session", tb, 60);
            Stream s; IDisposable owner;
            if (!string.IsNullOrEmpty(conn.DirectAddr)) { TcpClient c = Wire.Dial(conn.DirectAddr, 5000); s = c.GetStream(); }
            else
            {
                RelayInfo relay = PickRelay(tenant, pol);
                string rt = Ticket.Issue(Key, "relay", O("sid", sid, "relay", relay.Name), 60);
                LiveMux(conn.Id).Notify("dial", O("sid", sid, "relay", relay.Address, "relayTicket", rt));
                s = Transport.Open(relay.Address, 10000, out owner);
                Wire.WriteFrame(s, Bin.Concat(Bin.Utf8("KWRL"), Bin.Lp(Bin.Utf8(sid), Bin.Utf8("client"), Bin.Utf8(rt))));
                string reply = Bin.Str(Wire.ReadFrame(s, 4096));
                if (reply != "OK") throw new UserFacingException("The relay refused: " + reply, "");
            }
            PublicKey ck = PublicKey.Parse(conn.PublicKey);
            SecureChannel ch = Wire.Connect(s, Key, "session", delegate (PublicKey k) { return k.Equals(ck); });
            ch.Send(Bin.Utf8(ticket));
            string v = Bin.Str(ch.Receive());
            if (v != "GO") { ch.Close(); throw new UserFacingException("The connector refused: " + (v.StartsWith("ERR") ? v.Substring(3) : v), ""); }
            return new ChannelStream(ch);
        }

        HttpResp Forward(string tenant, string user, HashSet<string> groups, Policy pol, PolicyResource r, string res, Decision d, string path, HttpReq req, bool first)
        {
            string prefix = "/b/" + tenant + "/" + res;
            Dictionary<string, string> inject = InjectFor(tenant, r);   // before any session: a missing secret refuses
            string host; int port; Wire.SplitHostPort(r.Address, out host, out port);
            using (Stream raw = ServerSession(tenant, user, pol, r, res, d, "browser"))
            {
                Stream up = raw;
                if (r.Protocol == "https")
                {
                    SslStream ssl = new SslStream(raw, false);
                    ssl.AuthenticateAsClient(host);   // the upstream certificate must be valid for the resource's host name
                    up = ssl;
                }
                StringBuilder h = new StringBuilder();
                h.Append(req.Method).Append(' ').Append(path).Append(string.IsNullOrEmpty(req.Query) ? "" : "?" + req.Query).Append(" HTTP/1.1\r\n");
                h.Append("Host: ").Append(port == 80 || port == 443 ? host : r.Address).Append("\r\n");
                foreach (KeyValuePair<string, string> kv in req.Headers)
                {
                    if (HopHeaders.Contains(kv.Key) || kv.Key.StartsWith("X-Keyway-", StringComparison.OrdinalIgnoreCase) || kv.Key.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase)) continue;
                    if (inject.Keys.Any(k => k.Equals(kv.Key, StringComparison.OrdinalIgnoreCase))) continue;   // the server's value wins
                    if (kv.Value.IndexOfAny(new char[] { '\r', '\n' }) >= 0) continue;
                    h.Append(kv.Key).Append(": ").Append(kv.Value).Append("\r\n");
                }
                string cookies = string.Join("; ", (req.Header("Cookie") ?? "").Split(';').Select(x => x.Trim()).Where(x => x.Length > 0 && !x.StartsWith("kwb=") && !x.StartsWith("kwbs=")));
                if (cookies.Length > 0) h.Append("Cookie: ").Append(cookies).Append("\r\n");
                foreach (KeyValuePair<string, string> ih in inject) h.Append(ih.Key).Append(": ").Append(ih.Value).Append("\r\n");
                // F29: who is asking, for the application (it must only trust these on connections from the connector).
                string g = string.Join(",", groups.OrderBy(x => x));
                h.Append("X-Keyway-User: ").Append(user).Append("\r\n");
                h.Append("X-Keyway-Groups: ").Append(g).Append("\r\n");
                h.Append("X-Keyway-Assertion: ").Append(Ticket.Issue(Key, "assertion", O("user", user, "groups", g, "resource", res, "tenant", tenant), 60)).Append("\r\n");
                h.Append("X-Forwarded-Proto: ").Append(api != null && api.Tls ? "https" : "http").Append("\r\nX-Forwarded-Prefix: ").Append(prefix).Append("\r\n");
                if (req.RemoteIp != null) h.Append("X-Forwarded-For: ").Append(req.RemoteIp).Append("\r\n");
                h.Append("Content-Length: ").Append(req.Body.Length).Append("\r\nConnection: close\r\n\r\n");
                byte[] hb = Encoding.UTF8.GetBytes(h.ToString());
                up.Write(hb, 0, hb.Length); up.Write(req.Body, 0, req.Body.Length); up.Flush();
                HttpResp resp = ReadUpstream(up, prefix);
                if (first) Audit.Append(tenant, user + "@browser", "connect", res, "allowed", O("rule", d.Rule, "route", "browser", "crypto", Suite.Id));
                return resp;
            }
        }

        static string Line(Stream s)
        {
            StringBuilder sb = new StringBuilder();
            while (true)
            {
                int b = s.ReadByte();
                if (b < 0) { if (sb.Length == 0) throw new EndOfStreamException("the resource closed the connection"); return sb.ToString(); }
                if (b == '\n') return sb.ToString().TrimEnd('\r');
                sb.Append((char)b);
                if (sb.Length > 16384) throw new ProtocolException("header line too long");
            }
        }

        static HttpResp ReadUpstream(Stream s, string prefix)
        {
            string status = Line(s);
            string[] sp = status.Split(' ');
            int code;
            if (sp.Length < 2 || !sp[0].StartsWith("HTTP/1.") || !int.TryParse(sp[1], out code)) throw new ProtocolException("not an HTTP response");
            HttpResp r = new HttpResp(); r.Status = code; r.Raw = true; r.ContentType = "application/octet-stream";
            long len = -1; bool chunked = false;
            for (int i = 0; i < 200; i++)
            {
                string x = Line(s);
                if (x.Length == 0) break;
                int k = x.IndexOf(':'); if (k <= 0) continue;
                string name = x.Substring(0, k).Trim(), val = x.Substring(k + 1).Trim();
                if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) { long.TryParse(val, out len); continue; }
                if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)) { chunked = val.ToLowerInvariant().Contains("chunked"); continue; }
                if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) { r.ContentType = val; continue; }
                if (HopHeaders.Contains(name)) continue;
                if (name.Equals("Location", StringComparison.OrdinalIgnoreCase) && val.StartsWith("/") && !val.StartsWith("//")) val = prefix + val;
                if (name.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase))
                {
                    // keep application cookies inside this resource's path, never on the whole server origin
                    List<string> attrs = val.Split(';').Select(a => a.Trim()).Where(a => !a.StartsWith("Path=", StringComparison.OrdinalIgnoreCase) && !a.StartsWith("Domain=", StringComparison.OrdinalIgnoreCase)).ToList();
                    if (attrs.Count == 0 || attrs[0].StartsWith("kwb")) continue;
                    val = string.Join("; ", attrs) + "; Path=" + prefix + "/";
                }
                r.ExtraHeaders.Add(name + ": " + val);
            }
            MemoryStream body = new MemoryStream();
            byte[] buf = new byte[65536];
            Action<long> copy = delegate (long n)
            {
                while (n > 0)
                {
                    int got = s.Read(buf, 0, (int)Math.Min(buf.Length, n));
                    if (got <= 0) throw new EndOfStreamException("response cut short");
                    body.Write(buf, 0, got); n -= got;
                    if (body.Length > BrowserMaxResponse) throw new ProtocolException("response larger than " + BrowserMaxResponse + " bytes");
                }
            };
            if (chunked)
            {
                while (true)
                {
                    string cl = Line(s).Split(';')[0].Trim();
                    long n = Convert.ToInt64(cl, 16);
                    if (n == 0) { while (Line(s).Length > 0) { } break; }
                    copy(n); Line(s);
                }
            }
            else if (len >= 0) copy(len);
            else
            {
                int got;
                while ((got = s.Read(buf, 0, buf.Length)) > 0) { body.Write(buf, 0, got); if (body.Length > BrowserMaxResponse) throw new ProtocolException("response too large"); }
            }
            r.Body = body.ToArray();
            return r;
        }
    }
}
