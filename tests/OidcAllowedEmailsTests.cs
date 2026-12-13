// SPDX-License-Identifier: Apache-2.0
// R5: identity.oidc.allowedEmails, an exact allow-list for personal addresses (gap found in the real Okta test).
using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Tests
{
    public static class OidcAllowedEmailsTests
    {
        static OidcSettings Settings(List<string> domains, List<string> emails)
        {
            OidcSettings s = new OidcSettings();
            s.Issuer = "https://idp.example"; s.ClientId = "keyway"; s.RedirectUri = "http://localhost:7481/oidc/callback";
            s.AllowedDomains = domains; s.AllowedEmails = emails;
            return s;
        }

        static JsonObject Claims(string email, string verified)
        {
            JsonObject c = new JsonObject(); c["sub"] = "1"; c["email"] = email;
            if (verified == "true") c["email_verified"] = true;
            else if (verified == "false") c["email_verified"] = false;
            else if (verified != null) c["email_verified"] = verified;   // some IdPs send a string
            return c;
        }

        static string Refusal(JsonObject c, OidcSettings s)
        {
            return Assert.Throws<UserFacingException>(delegate { Oidc.UserFromClaims(c, s); }, "refused").Message;
        }

        [Test]
        public static void ExactAddressNeedsVerifiedClaim()
        {
            OidcSettings s = Settings(null, new List<string> { "owner@mail.example" });
            string by; bool unverified;
            Assert.Equal("owner", Oidc.UserFromClaims(Claims("  Owner@Mail.Example ", "true"), s, out by, out unverified), "trimmed, case-insensitive match");
            Assert.Equal("allowedEmails", by, "admitted by the exact list");
            Assert.False(unverified, "verified");
            Assert.Equal("owner", Oidc.UserFromClaims(Claims("owner@mail.example", "True"), s, out by, out unverified), "string \"True\" counts as verified");
            Assert.True(Refusal(Claims("owner@mail.example", null), s).Contains("email_verified"), "a missing email_verified is unverified");
            Assert.True(Refusal(Claims("owner@mail.example", "false"), s).Contains("not verified"), "explicit false refused");
            Assert.True(Refusal(Claims("other@mail.example", "true"), s).Contains("other@mail.example"), "another address at the same domain is refused");
        }

        [Test]
        public static void OptOutAdmitsButFlags()
        {
            OidcSettings s = Settings(null, new List<string> { "owner@mail.example" });
            s.EmailVerifiedOptional = true;
            string by; bool unverified;
            Assert.Equal("owner", Oidc.UserFromClaims(Claims("owner@mail.example", null), s, out by, out unverified), "opt-out admits without the claim");
            Assert.True(unverified, "and reports it, so the server audits oidc.unverified");
            Assert.True(Refusal(Claims("owner@mail.example", "false"), s).Contains("not verified"), "an explicit false is still refused");
        }

        [Test]
        public static void EitherListAdmitsAndValidation()
        {
            OidcSettings s = Settings(new List<string> { "corp.example" }, new List<string> { "owner@mail.example" });
            string by; bool unverified;
            Oidc.UserFromClaims(Claims("ann@corp.example", null), s, out by, out unverified);
            Assert.Equal("allowedDomains", by, "domain list keeps today's rule (only an explicit false is refused)");
            Oidc.UserFromClaims(Claims("owner@mail.example", "true"), s, out by, out unverified);
            Assert.Equal("allowedEmails", by, "exact list");
            Assert.Equal(0, s.Validate().Count, "valid: " + string.Join("; ", s.Validate()));
            Assert.True(string.Join("; ", Settings(null, null).Validate()).Contains("allowedDomains or allowedEmails is required"), "both lists empty is refused");
            Assert.True(string.Join("; ", Settings(null, new List<string> { "Owner@Mail.example" }).Validate()).Contains("lower-case"), "upper case entry refused");
            Assert.True(string.Join("; ", Settings(null, new List<string> { "not-an-address" }).Validate()).Contains("lower-case e-mail"), "malformed entry refused");
            Assert.True(string.Join("; ", Settings(new List<string> { "a@b.example" }, null).Validate()).Contains("must be a domain"), "an address in allowedDomains is refused");
        }
    }
}
