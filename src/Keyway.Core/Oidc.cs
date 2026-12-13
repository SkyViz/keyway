// SPDX-License-Identifier: Apache-2.0
// A7: OpenID Connect relying party (authorization code + PKCE). BCL only: ID tokens are checked with RSA (RS256)
// or ECDSA P-256 (ES256) keys from the issuer's JWKS. alg "none" and HMAC algorithms are always refused; iss must
// match exactly, aud must contain our client id, nonce is single-use, exp/iat/nbf are checked with 120 s skew.
// D5 exception: OIDC/JWT is classical (RSA/ECDSA) by standard. It only signs a user in; every Keyway channel stays
// post-quantum hybrid (experimental, unaudited).
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Keyway.Core
{
    public sealed class OidcSettings
    {
        public string Issuer { get; set; }            // e.g. https://login.example.com/realms/acme (exact match with "iss")
        public string ClientId { get; set; }
        public string ClientSecretEnv { get; set; }   // name of the server environment variable that holds the secret (optional for public clients)
        public string RedirectUri { get; set; }       // where the IdP sends the browser back: https://keyway.example.com/oidc/callback
        public string UserClaim { get; set; }         // "email" (default) or "preferred_username"
        public List<string> AllowedDomains { get; set; }   // for email: only these domains may sign in
        public List<string> AllowedEmails { get; set; }    // R5: for email: these exact addresses may sign in (lower case); needs email_verified = true
        public bool EmailVerifiedOptional { get; set; }     // R5: UNSAFE where users can edit their own e-mail: admit allowedEmails without email_verified
        public string GroupsClaim { get; set; }       // optional: claim with group names, e.g. "groups"
        public int SessionDays { get; set; }          // device key lifetime for SSO devices (0 = devices.keyExpiryDays)
        public string TokenAuth { get; set; }         // how the server sends the client secret: "basic" (HTTP Basic, the default every IdP supports) or "post"

        public List<string> Validate()
        {
            List<string> e = new List<string>();
            Uri u;
            if (string.IsNullOrEmpty(Issuer) || !Uri.TryCreate(Issuer, UriKind.Absolute, out u) || (u.Scheme != "https" && !u.IsLoopback)) e.Add("issuer must be an https URL (http only for localhost)");
            if (string.IsNullOrEmpty(ClientId)) e.Add("clientId is required");
            if (string.IsNullOrEmpty(RedirectUri) || !Uri.TryCreate(RedirectUri, UriKind.Absolute, out u) || (u.Scheme != "https" && !u.IsLoopback) || !u.AbsolutePath.EndsWith("/oidc/callback"))
                e.Add("redirectUri must be https://<your server>/oidc/callback (http only for localhost)");
            if (UserClaim != null && UserClaim != "email" && UserClaim != "preferred_username") e.Add("userClaim must be email or preferred_username");
            if ((UserClaim ?? "email") == "email" && (AllowedDomains == null || AllowedDomains.Count == 0) && (AllowedEmails == null || AllowedEmails.Count == 0)) e.Add("allowedDomains or allowedEmails is required when users sign in by email");
            if (AllowedEmails != null) foreach (string m in AllowedEmails)
                    if (m == null || m != m.Trim().ToLowerInvariant() || !Regex.IsMatch(m, "^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}$")) e.Add("allowedEmails: '" + m + "' must be a lower-case e-mail address");
            if (AllowedDomains != null) foreach (string d in AllowedDomains)
                    if (d == null || d.Trim().Length == 0 || d.Contains("@")) e.Add("allowedDomains: '" + d + "' must be a domain such as example.com");
            if (ClientSecretEnv != null && !Regex.IsMatch(ClientSecretEnv, "^[A-Z_][A-Z0-9_]{0,63}$")) e.Add("clientSecretEnv must be an environment variable name");
            if (SessionDays < 0 || SessionDays > 365) e.Add("sessionDays must be 0 to 365");
            if (TokenAuth != null && TokenAuth != "basic" && TokenAuth != "post") e.Add("tokenAuth must be basic or post");
            return e;
        }
    }

    public static class Pkce
    {
        public static string NewVerifier() { return Bin.B64Url(Bin.Random(32)); }
        public static string Challenge(string verifier) { return Bin.B64Url(Bin.Sha256(Bin.Utf8(verifier))); }
    }

    public sealed class OidcProvider
    {
        public string AuthorizationEndpoint, TokenEndpoint, JwksUri;
        public List<string> TokenAuthMethods = new List<string>();   // token_endpoint_auth_methods_supported (empty if not listed)
        public JsonArray Keys;
        public long FetchedAt;
    }

    public static class Oidc
    {
        /// GET a URL and return the body; replaceable in tests. Only https (or http to loopback) is fetched.
        public static Func<string, string> Get = RealGet;
        /// POST a form and return the body; replaceable in tests.
        public static Func<string, Dictionary<string, string>, string, string> PostForm = RealPostForm;   // url, form, Basic credentials (or null)

        static readonly HttpClient http = MakeClient();
        static HttpClient MakeClient() { HttpClient c = new HttpClient(); c.Timeout = TimeSpan.FromSeconds(15); return c; }

        static void CheckUrl(string url)
        {
            Uri u;
            if (!Uri.TryCreate(url, UriKind.Absolute, out u) || (u.Scheme != "https" && !(u.Scheme == "http" && u.IsLoopback)))
                throw new UserFacingException("Refusing to contact " + url + " for sign-in.", "OIDC endpoints must be https.");
        }

        static string RealGet(string url) { CheckUrl(url); return http.GetStringAsync(url).GetAwaiter().GetResult(); }

        static string RealPostForm(string url, Dictionary<string, string> form, string basic)
        {
            CheckUrl(url);
            using (FormUrlEncodedContent c = new FormUrlEncodedContent(form))
            using (HttpRequestMessage m = new HttpRequestMessage(HttpMethod.Post, url))
            {
                m.Content = c;
                if (basic != null) m.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", basic);
                using (HttpResponseMessage r = http.SendAsync(m).GetAwaiter().GetResult())
                    return r.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            }
        }

        /// Discovery: the endpoints and the JWKS, only from the configured issuer (issuer in the document must match).
        public static OidcProvider Discover(OidcSettings s)
        {
            string iss = s.Issuer.TrimEnd('/');
            JsonObject d = JsonNode.Parse(Get(iss + "/.well-known/openid-configuration")) as JsonObject;
            if (d == null || (string)d["issuer"] != s.Issuer) throw new UserFacingException("The identity provider's discovery document names a different issuer.", "Check identity.oidc.issuer (it must match exactly, including a trailing slash).");
            OidcProvider p = new OidcProvider();
            p.AuthorizationEndpoint = (string)d["authorization_endpoint"]; p.TokenEndpoint = (string)d["token_endpoint"]; p.JwksUri = (string)d["jwks_uri"];
            if (d["token_endpoint_auth_methods_supported"] is JsonArray) foreach (JsonNode m in (JsonArray)d["token_endpoint_auth_methods_supported"]) if (m != null) p.TokenAuthMethods.Add((string)m);
            foreach (string u in new[] { p.AuthorizationEndpoint, p.TokenEndpoint, p.JwksUri }) CheckUrl(u);
            JsonObject jwks = JsonNode.Parse(Get(p.JwksUri)) as JsonObject;
            p.Keys = jwks == null ? null : jwks["keys"] as JsonArray;
            if (p.Keys == null) throw new UserFacingException("The identity provider published no signing keys.", "");
            p.FetchedAt = Clock.Unix();
            return p;
        }

        public static string AuthorizeUrl(OidcProvider p, OidcSettings s, string state, string nonce, string verifier)
        {
            return p.AuthorizationEndpoint + (p.AuthorizationEndpoint.Contains("?") ? "&" : "?") +
                "response_type=code&scope=" + Uri.EscapeDataString("openid email profile" + (s.GroupsClaim != null ? " groups" : "")) +
                "&client_id=" + Uri.EscapeDataString(s.ClientId) + "&redirect_uri=" + Uri.EscapeDataString(s.RedirectUri) +
                "&state=" + Uri.EscapeDataString(state) + "&nonce=" + Uri.EscapeDataString(nonce) +
                "&code_challenge=" + Pkce.Challenge(verifier) + "&code_challenge_method=S256";
        }

        /// Exchanges the code for tokens and returns the verified ID token claims.
        public static JsonObject Redeem(OidcProvider p, OidcSettings s, string code, string verifier, string expectedNonce, long now)
        {
            Dictionary<string, string> form = new Dictionary<string, string>();
            form["grant_type"] = "authorization_code"; form["code"] = code; form["redirect_uri"] = s.RedirectUri;
            form["code_verifier"] = verifier;
            string secret = s.ClientSecretEnv == null ? null : Environment.GetEnvironmentVariable(s.ClientSecretEnv);
            if (s.ClientSecretEnv != null && string.IsNullOrEmpty(secret))
                throw new UserFacingException("The server's environment variable " + s.ClientSecretEnv + " (identity.oidc.clientSecretEnv) is empty, so it cannot prove itself to the identity provider.", "Start keyway-server with that variable set to the client secret.");
            string basic = null;
            if (secret == null) form["client_id"] = s.ClientId;   // public client (PKCE only)
            else if (TokenAuthFor(p, s) == "post") { form["client_id"] = s.ClientId; form["client_secret"] = secret; }
            else basic = Convert.ToBase64String(Bin.Utf8(System.Net.WebUtility.UrlEncode(s.ClientId) + ":" + System.Net.WebUtility.UrlEncode(secret)));   // RFC 6749 2.3.1
            JsonObject tok = JsonNode.Parse(PostForm(p.TokenEndpoint, form, basic)) as JsonObject;
            if (tok == null || tok["id_token"] == null) throw new UserFacingException("The identity provider did not return an ID token" + (tok != null && tok["error"] != null ? " (" + tok["error"] + (tok["error_description"] != null ? ": " + tok["error_description"] : "") + ")" : "") + ".",
                tok != null && (string)tok["error"] == "invalid_client" ? "The identity provider did not accept the server's client ID or secret: check identity.oidc.clientId and the secret in " + (s.ClientSecretEnv ?? "clientSecretEnv") + "." : "Try signing in again.");
            return VerifyIdToken((string)tok["id_token"], p.Keys, s, expectedNonce, now);
        }

        /// RFC 6749 requires IdPs to accept HTTP Basic, so it is the default; an IdP that lists only client_secret_post gets post.
        /// Found with a real Okta app: Okta refuses the secret in the body when the app is registered for Basic (invalid_client).
        public static string TokenAuthFor(OidcProvider p, OidcSettings s)
        {
            if (s.TokenAuth != null) return s.TokenAuth;
            if (p.TokenAuthMethods.Count > 0 && !p.TokenAuthMethods.Contains("client_secret_basic") && p.TokenAuthMethods.Contains("client_secret_post")) return "post";
            return "basic";
        }

        public static JsonObject VerifyIdToken(string jwt, JsonArray keys, OidcSettings s, string expectedNonce, long now)
        {
            string[] parts = (jwt ?? "").Split('.');
            if (parts.Length != 3) throw new UserFacingException("The sign-in token is malformed.", "");
            JsonObject h = JsonNode.Parse(Bin.Str(Bin.FromB64Url(parts[0]))) as JsonObject;
            JsonObject c = JsonNode.Parse(Bin.Str(Bin.FromB64Url(parts[1]))) as JsonObject;
            if (h == null || c == null) throw new UserFacingException("The sign-in token is malformed.", "");
            string alg = (string)h["alg"], kid = h["kid"] == null ? null : (string)h["kid"];
            if (alg != "RS256" && alg != "ES256") throw new UserFacingException("The sign-in token uses algorithm '" + alg + "', which Keyway does not accept.", "Configure the IdP to sign ID tokens with RS256 or ES256.");
            byte[] signed = Bin.Utf8(parts[0] + "." + parts[1]);
            byte[] sig = Bin.FromB64Url(parts[2]);
            bool ok = false;
            foreach (JsonNode kn in keys)
            {
                JsonObject k = kn as JsonObject;
                if (k == null) continue;
                if (kid != null && k["kid"] != null && (string)k["kid"] != kid) continue;
                if (k["use"] != null && (string)k["use"] != "sig") continue;
                if (k["alg"] != null && (string)k["alg"] != alg) continue;
                try
                {
                    if (alg == "RS256" && (string)k["kty"] == "RSA")
                    {
                        RSAParameters rp = new RSAParameters(); rp.Modulus = Bin.FromB64Url((string)k["n"]); rp.Exponent = Bin.FromB64Url((string)k["e"]);
                        if (rp.Modulus.Length < 256) continue;   // at least 2048-bit
                        using (RSA rsa = RSA.Create()) { rsa.ImportParameters(rp); ok = rsa.VerifyData(signed, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); }
                    }
                    else if (alg == "ES256" && (string)k["kty"] == "EC" && (string)k["crv"] == "P-256")
                    {
                        ECParameters ep = new ECParameters(); ep.Curve = ECCurve.NamedCurves.nistP256;
                        ep.Q.X = Bin.FromB64Url((string)k["x"]); ep.Q.Y = Bin.FromB64Url((string)k["y"]);
                        using (ECDsa ec = ECDsa.Create(ep)) ok = sig.Length == 64 && ec.VerifyData(signed, sig, HashAlgorithmName.SHA256);
                    }
                }
                catch (CryptographicException) { ok = false; }
                if (ok) break;
            }
            if (!ok) throw new UserFacingException("The sign-in token's signature is not valid.", "Try again; if it keeps failing, the IdP keys may have changed (the server refreshes them hourly).");
            if ((string)c["iss"] != s.Issuer) throw new UserFacingException("The sign-in token is from a different issuer.", "");
            bool audOk = false;
            JsonNode aud = c["aud"];
            if (aud is JsonArray) { foreach (JsonNode a in (JsonArray)aud) if (a != null && a.ToString() == s.ClientId) audOk = true; if (((JsonArray)aud).Count > 1 && (c["azp"] == null || (string)c["azp"] != s.ClientId)) audOk = false; }
            else audOk = aud != null && aud.ToString() == s.ClientId;
            if (!audOk) throw new UserFacingException("The sign-in token was issued for a different application.", "");
            long exp = Num(c, "exp"), iat = Num(c, "iat"), nbf = Num(c, "nbf");
            if (exp == 0 || now > exp + 120) throw new UserFacingException("The sign-in token has expired.", "Sign in again.");
            if (iat > now + 120 || (nbf > 0 && nbf > now + 120)) throw new UserFacingException("The sign-in token is not valid yet (check the server clock).", "");
            if (expectedNonce == null || c["nonce"] == null || !Bin.Eq(Bin.Utf8((string)c["nonce"]), Bin.Utf8(expectedNonce))) throw new UserFacingException("The sign-in token does not match this sign-in (nonce).", "Start the sign-in again.");
            return c;
        }

        static long Num(JsonObject c, string k) { JsonNode n = c[k]; long v; return n != null && long.TryParse(n.ToString(), out v) ? v : 0; }

        /// Maps verified claims to a Keyway user name, or throws a plain refusal.
        public static string UserFromClaims(JsonObject c, OidcSettings s)
        {
            string by; bool unverified;
            return UserFromClaims(c, s, out by, out unverified);
        }

        /// R5: admittedBy is "allowedDomains", "allowedEmails" or "username"; unverified is true when allowedEmails admitted an
        /// address without email_verified = true because emailVerifiedOptional is set (the caller audits that).
        public static string UserFromClaims(JsonObject c, OidcSettings s, out string admittedBy, out bool unverified)
        {
            admittedBy = "username"; unverified = false;
            string claim = s.UserClaim ?? "email";
            string v = c[claim] == null ? null : c[claim].ToString().Trim();
            if (string.IsNullOrEmpty(v)) throw new UserFacingException("Your sign-in did not include '" + claim + "'.", "Ask your admin to release that claim to Keyway.");
            string user;
            if (claim == "email")
            {
                JsonNode ev = c["email_verified"];
                if (ev != null && ev.ToString().ToLowerInvariant() == "false") throw new UserFacingException("Your e-mail address is not verified at the identity provider.", "Verify it there, then sign in again.");
                bool verified = ev != null && ev.ToString().ToLowerInvariant() == "true";   // a JSON true, or the string "true" some IdPs send
                int at = v.LastIndexOf('@');
                if (at <= 0) throw new UserFacingException("'" + v + "' is not an e-mail address.", "");
                string domain = v.Substring(at + 1).ToLowerInvariant(), full = v.ToLowerInvariant();
                if (s.AllowedDomains != null && s.AllowedDomains.Any(d => string.Equals((d ?? "").Trim(), domain, StringComparison.OrdinalIgnoreCase)))
                    admittedBy = "allowedDomains";
                else if (s.AllowedEmails != null && s.AllowedEmails.Any(m => string.Equals((m ?? "").Trim(), full, StringComparison.OrdinalIgnoreCase)))
                {
                    // R5: an exact address is only as good as the IdP's proof that the user owns it; a missing claim is unverified.
                    if (!verified && !s.EmailVerifiedOptional)
                        throw new UserFacingException("The identity provider did not mark your e-mail address as verified (email_verified), so the allow-list can't admit it.", "Verify the address at the identity provider, or ask your admin.");
                    admittedBy = "allowedEmails"; unverified = !verified;
                }
                else if (s.AllowedEmails != null && s.AllowedEmails.Count > 0)
                    throw new UserFacingException(full + " isn't allowed to sign in to this organization.", "Use your work account, or ask your admin to add you.");
                else throw new UserFacingException("Accounts from " + domain + " can't sign in to this organization.", "Use your work account.");
                user = v.Substring(0, at).ToLowerInvariant();
            }
            else user = v.ToLowerInvariant();
            user = Regex.Replace(user, "[^a-z0-9._-]", "-");
            if (!Regex.IsMatch(user, "^[a-z0-9][a-z0-9._-]{0,62}$")) throw new UserFacingException("Your user name '" + v + "' can't be used as a Keyway user name.", "Ask your admin.");
            return user;
        }

        public static List<string> GroupsFromClaims(JsonObject c, OidcSettings s)
        {
            List<string> g = new List<string>();
            if (s.GroupsClaim == null) return g;
            JsonNode raw = c[s.GroupsClaim];
            if (raw == null) return g;
            // Real Okta test: an expression claim with one group may arrive as a string, not a list. Accept both.
            JsonArray a = raw as JsonArray;
            if (a == null) { a = new JsonArray(); foreach (string part in raw.ToString().Split(',')) if (part.Trim().Length > 0) a.Add(part.Trim()); }
            foreach (JsonNode n in a)
            {
                if (n == null) continue;
                string x = Regex.Replace(n.ToString().ToLowerInvariant().TrimStart('/'), "[^a-z0-9._-]", "-");
                if (Regex.IsMatch(x, "^[a-z0-9][a-z0-9._-]{0,62}$")) g.Add(x);
            }
            return g.Take(200).ToList();
        }
    }
}
