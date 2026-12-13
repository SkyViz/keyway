// SPDX-License-Identifier: Apache-2.0
// How the server proves itself to the IdP's token endpoint. Found with a real Okta app (2026-12-12).
using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Tests
{
    public static class OidcClientAuthTests
    {
        static Dictionary<string, string> lastForm; static string lastBasic;

        static OidcSettings Settings(string env, string tokenAuth)
        {
            OidcSettings s = new OidcSettings();
            s.Issuer = "https://idp.example"; s.ClientId = "0oa client"; s.RedirectUri = "http://localhost:7481/oidc/callback";
            s.ClientSecretEnv = env; s.TokenAuth = tokenAuth; s.AllowedDomains = new List<string> { "example.com" };
            return s;
        }

        static string Redeem(OidcSettings s, params string[] methods)
        {
            OidcProvider p = new OidcProvider(); p.TokenEndpoint = "https://idp.example/token"; p.Keys = new JsonArray();
            foreach (string m in methods) p.TokenAuthMethods.Add(m);
            Func<string, Dictionary<string, string>, string, string> old = Oidc.PostForm;
            Oidc.PostForm = delegate (string url, Dictionary<string, string> f, string basic) { lastForm = f; lastBasic = basic; return "{\"error\":\"invalid_client\",\"error_description\":\"bad secret\"}"; };
            try { return Assert.Throws<UserFacingException>(delegate { Oidc.Redeem(p, s, "code", "verifier", "nonce", 0); }, "the fake IdP refuses").Message; }
            finally { Oidc.PostForm = old; }
        }

        [Test]
        public static void SecretGoesInBasicByDefault()
        {
            Environment.SetEnvironmentVariable("KW_TEST_OIDC_SECRET", "s3cr:et+/=");
            try
            {
                string msg = Redeem(Settings("KW_TEST_OIDC_SECRET", null));
                Assert.Equal(Convert.ToBase64String(Encoding.UTF8.GetBytes("0oa+client:s3cr%3Aet%2B%2F%3D")), lastBasic, "RFC 6749 2.3.1: form-encoded id:secret in HTTP Basic");
                Assert.False(lastForm.ContainsKey("client_secret"), "no secret in the body as well");
                Assert.False(lastForm.ContainsKey("client_id"), "one authentication method only");
                Assert.True(msg.Contains("bad secret"), "the IdP's error_description is shown: " + msg);

                Redeem(Settings("KW_TEST_OIDC_SECRET", "post"));
                Assert.True(lastBasic == null && lastForm["client_secret"] == "s3cr:et+/=" && lastForm["client_id"] == "0oa client", "tokenAuth post");

                Redeem(Settings("KW_TEST_OIDC_SECRET", null), "client_secret_post");
                Assert.True(lastBasic == null && lastForm.ContainsKey("client_secret"), "an IdP that lists only post gets post");
            }
            finally { Environment.SetEnvironmentVariable("KW_TEST_OIDC_SECRET", null); }
        }

        [Test]
        public static void PublicClientAndMissingSecret()
        {
            Redeem(Settings(null, null));
            Assert.True(lastBasic == null && lastForm["client_id"] == "0oa client" && !lastForm.ContainsKey("client_secret"), "public client: PKCE and client_id only");

            OidcProvider p = new OidcProvider(); p.TokenEndpoint = "https://idp.example/token"; p.Keys = new JsonArray();
            UserFacingException e = Assert.Throws<UserFacingException>(delegate { Oidc.Redeem(p, Settings("KW_TEST_UNSET_SECRET", null), "c", "v", "n", 0); }, "an empty secret variable is an error, not a silent public client");
            Assert.True(e.Message.Contains("KW_TEST_UNSET_SECRET"), e.Message);

            OidcSettings bad = Settings(null, "jwt");
            Assert.True(bad.Validate().Contains("tokenAuth must be basic or post"), "tokenAuth validated");
        }
    }
}

namespace Keyway.Tests
{
    public static class OidcGroupsClaimTests
    {
        [Test]
        public static void GroupsAsListOrString()
        {
            OidcSettings s = new OidcSettings(); s.GroupsClaim = "keyway_groups";
            JsonObject list = (JsonObject)JsonNode.Parse("{\"keyway_groups\":[\"keyway-staff\",\"Ops Team\"]}");
            JsonObject one = (JsonObject)JsonNode.Parse("{\"keyway_groups\":\"keyway-staff\"}");
            Assert.Equal("keyway-staff,ops-team", string.Join(",", Oidc.GroupsFromClaims(list, s)), "a list");
            Assert.Equal("keyway-staff", string.Join(",", Oidc.GroupsFromClaims(one, s)), "real Okta: one group as a plain string");
            Assert.Equal("", string.Join(",", Oidc.GroupsFromClaims((JsonObject)JsonNode.Parse("{}"), s)), "missing claim");
        }
    }
}
