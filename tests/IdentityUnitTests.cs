// SPDX-License-Identifier: Apache-2.0
// B1 unit tests: posture parsing and checks, OIDC ID-token verification (negative cases), node-signing lock statements,
// policy validation of the new fields.
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Tests
{
    public static class IdentityUnitTests
    {
        const long Now = 1800000000;

        [Test]
        public static void PostureParsersReadRealOutputs()
        {
            Assert.Equal(true, PostureCollector.ParseBitLocker("1\r\n"), "BitLocker on");
            Assert.Equal(false, PostureCollector.ParseBitLocker("2"), "BitLocker off");
            Assert.True(PostureCollector.ParseBitLocker("") == null, "BitLocker unknown");
            string netsh = "Domain Profile Settings:\r\n----\r\nState                                 ON\r\n\r\nPrivate Profile Settings:\r\nState                                 ON\r\n\r\nPublic Profile Settings:\r\nState                                 OFF\r\nOk.";
            Assert.Equal(false, PostureCollector.ParseNetshFirewall(netsh), "one profile off = off");
            Assert.Equal(true, PostureCollector.ParseNetshFirewall(netsh.Replace("OFF", "ON")), "all on");
            Assert.True(PostureCollector.ParseNetshFirewall("access denied") == null, "unknown");
            Assert.Equal(true, PostureCollector.ParseWindowsScreenLock("    ScreenSaverIsSecure    REG_SZ    1"), "screen lock");
            Assert.Equal(true, PostureCollector.ParseLsblkCrypt("disk \npart /boot\ncrypt \nlvm /\n"), "LVM inside LUKS");
            Assert.Equal(true, PostureCollector.ParseLsblkCrypt("disk \ncrypt /\n"), "root on LUKS");
            Assert.Equal(false, PostureCollector.ParseLsblkCrypt("disk \npart /\npart /boot\n"), "plain partition");
            Assert.True(PostureCollector.ParseLsblkCrypt("disk \nlvm /\n") == null, "LVM alone: unknown");
            Assert.Equal("6.8.0", PostureCollector.KernelVersion("6.8.0-31-generic\n"), "kernel version");
        }

        [Test]
        public static void PostureRequirementFailsClosedWithPlainReasons()
        {
            PostureRequirement r = new PostureRequirement();
            r.MinOs = new Dictionary<string, string> { { "windows", "10.0.22000" }, { "linux", "5.15" } };
            r.DiskEncrypted = true; r.Firewall = true;
            Assert.True(r.Validate().Count == 0, "valid");
            PostureFacts f = new PostureFacts(); f.Os = "windows"; f.OsVersion = "10.0.26300"; f.DiskEncrypted = true; f.Firewall = true; f.At = Now;
            Assert.True(r.Check(f, Now + 60) == null, "compliant");
            Assert.True(r.Check(null, Now).Contains("not reported"), "no report");
            Assert.True(r.Check(f, Now + 61 * 60).Contains("older than 60"), "stale report");
            f.OsVersion = "10.0.19045";
            Assert.True(r.Check(f, Now).Contains("older than the required 10.0.22000"), "old OS: " + r.Check(f, Now));
            f.OsVersion = "10.0.26300"; f.DiskEncrypted = false;
            Assert.True(r.Check(f, Now).Contains("BitLocker"), "names BitLocker");
            f.DiskEncrypted = null;
            Assert.True(r.Check(f, Now).Contains("could not be checked"), "unknown = refused");
            f.DiskEncrypted = true; f.Os = "macos"; f.OsVersion = "14.5";
            Assert.True(r.Check(f, Now).Contains("not an allowed OS"), "OS not listed");
            f.Os = "linux"; f.OsVersion = "6.8.0"; f.Firewall = null;   // what PostureCollector reports on Linux
            Assert.True(r.Check(f, Now).Contains("firewall state could not be checked") && r.Check(f, Now).Contains("on Linux"), "Linux firewall unknown = refused, and says why: " + r.Check(f, Now));
            Assert.True(PostureRequirement.CompareVersions("5.15.0", "5.15") == 0 && PostureRequirement.CompareVersions("6.1", "5.15") > 0, "version compare");
            Assert.True(new PostureRequirement().Validate().Count > 0, "empty requirement rejected");
            PostureFacts bad = PostureFacts.FromJson((JsonObject)JsonNode.Parse("{\"os\":\"Windows; rm\",\"osVersion\":\"x\",\"diskEncrypted\":\"yes\"}"));
            Assert.True(bad.Os == null && bad.OsVersion == null && bad.DiskEncrypted == null, "junk facts are dropped, not trusted");
        }

        // ---------------- OIDC

        static string B64(byte[] b) { return Bin.B64Url(b); }

        public static string MakeJwt(RSA key, string alg, JsonObject claims, string kid)
        {
            JsonObject h = new JsonObject(); h["alg"] = alg; h["typ"] = "JWT"; if (kid != null) h["kid"] = kid;
            string si = B64(Bin.Utf8(h.ToJsonString())) + "." + B64(Bin.Utf8(claims.ToJsonString()));
            byte[] sig = alg == "none" ? new byte[0] : key.SignData(Bin.Utf8(si), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return si + "." + B64(sig);
        }

        public static JsonArray Jwks(RSA key, string kid)
        {
            RSAParameters p = key.ExportParameters(false);
            JsonObject k = new JsonObject(); k["kty"] = "RSA"; k["kid"] = kid; k["use"] = "sig"; k["alg"] = "RS256"; k["n"] = B64(p.Modulus); k["e"] = B64(p.Exponent);
            JsonArray a = new JsonArray(); a.Add(k); return a;
        }

        static OidcSettings Settings()
        {
            OidcSettings s = new OidcSettings();
            s.Issuer = "https://idp.example.com"; s.ClientId = "keyway"; s.RedirectUri = "https://kw.example.com/oidc/callback";
            s.AllowedDomains = new List<string> { "example.com" }; s.GroupsClaim = "groups";
            return s;
        }

        static JsonObject Claims()
        {
            return (JsonObject)JsonNode.Parse("{\"iss\":\"https://idp.example.com\",\"aud\":\"keyway\",\"sub\":\"1\",\"email\":\"Dana.Smith@Example.com\",\"email_verified\":true,\"nonce\":\"n1\",\"iat\":" + Now + ",\"exp\":" + (Now + 300) + ",\"groups\":[\"/Staff\",\"Ops Team\"]}");
        }

        [Test]
        public static void OidcAcceptsGoodTokenAndMapsUser()
        {
            using (RSA k = RSA.Create(2048))
            {
                OidcSettings s = Settings();
                Assert.True(s.Validate().Count == 0, "settings valid");
                JsonObject c = Oidc.VerifyIdToken(MakeJwt(k, "RS256", Claims(), "k1"), Jwks(k, "k1"), s, "n1", Now);
                Assert.Equal("dana.smith", Oidc.UserFromClaims(c, s), "user from email");
                List<string> g = Oidc.GroupsFromClaims(c, s);
                Assert.True(g.Contains("staff") && g.Contains("ops-team"), "groups normalized: " + string.Join(",", g));
            }
        }

        [Test]
        public static void OidcRefusesBadTokens()
        {
            using (RSA k = RSA.Create(2048))
            using (RSA other = RSA.Create(2048))
            {
                OidcSettings s = Settings();
                JsonArray jwks = Jwks(k, "k1");
                Func<JsonObject, string, string> refuse = delegate (JsonObject cl, string alg)
                {
                    UserFacingException e = Assert.Throws<UserFacingException>(delegate { Oidc.VerifyIdToken(MakeJwt(k, alg, cl, "k1"), jwks, s, "n1", Now); }, alg);
                    return e.Message;
                };
                Assert.True(refuse(Claims(), "none").Contains("does not accept"), "alg none");
                Assert.True(refuse(Claims(), "HS256").Contains("does not accept"), "HMAC");
                JsonObject c = Claims(); c["aud"] = "other-app"; Assert.True(refuse(c, "RS256").Contains("different application"), "aud");
                c = Claims(); c["iss"] = "https://evil.example.com"; Assert.True(refuse(c, "RS256").Contains("different issuer"), "iss");
                c = Claims(); c["exp"] = Now - 500; Assert.True(refuse(c, "RS256").Contains("expired"), "exp");
                c = Claims(); c["nonce"] = "n2"; Assert.True(refuse(c, "RS256").Contains("nonce"), "nonce");
                c = Claims(); c["aud"] = JsonNode.Parse("[\"keyway\",\"other\"]"); Assert.True(refuse(c, "RS256").Contains("different application"), "multi-aud without azp");
                Assert.Throws<UserFacingException>(delegate { Oidc.VerifyIdToken(MakeJwt(other, "RS256", Claims(), "k1"), jwks, s, "n1", Now); }, "wrong key");
                Assert.Throws<UserFacingException>(delegate { Oidc.VerifyIdToken(MakeJwt(k, "RS256", Claims(), "k1"), jwks, s, null, Now); }, "no expected nonce");
                c = Claims(); c["email"] = "mallory@evil.com";
                Assert.True(Assert.Throws<UserFacingException>(delegate { Oidc.UserFromClaims(c, s); }, "domain").Message.Contains("evil.com"), "domain refused");
                c = Claims(); c["email_verified"] = false;
                Assert.Throws<UserFacingException>(delegate { Oidc.UserFromClaims(c, s); }, "unverified email");
                OidcSettings bad = Settings(); bad.Issuer = "http://idp.example.com"; bad.AllowedDomains = null;
                Assert.True(bad.Validate().Count >= 2, "http issuer and missing domains rejected");
            }
        }

        [Test]
        public static void NodeLockStatementsVerifyOnlyWithThePinnedKey()
        {
            string dir = TestDir.New("lock");
            using (SigningKey lk = SigningKey.Generate(false))
            using (SigningKey other = SigningKey.Generate(false))
            using (SigningKey next = SigningKey.Generate(false))
            {
                string sig = NodeLock.SignDevice(lk, "acme", "kw1:dev");
                Assert.True(NodeLock.VerifyDevice(lk.Public, "acme", "kw1:dev", sig), "signed device");
                Assert.False(NodeLock.VerifyDevice(lk.Public, "acme", "kw1:other", sig), "another device");
                Assert.False(NodeLock.VerifyDevice(lk.Public, "evil", "kw1:dev", sig), "another tenant");
                Assert.False(NodeLock.VerifyDevice(other.Public, "acme", "kw1:dev", sig), "another lock key");
                Assert.False(NodeLock.VerifyDevice(lk.Public, "acme", "kw1:dev", null), "no signature");
                NodeLock.Pin(dir, "acme", lk.Public);
                Assert.Throws<UserFacingException>(delegate { NodeLock.Pin(dir, "acme", other.Public); }, "re-pin refused");
                Assert.Throws<UserFacingException>(delegate { NodeLock.Disable(dir, NodeLock.DisableStatement(other, "acme")); }, "off needs the pinned key");
                Assert.Throws<UserFacingException>(delegate { NodeLock.Rotate(dir, next.Public, NodeLock.RotateStatement(other, "acme", next.Public)); }, "rotate needs the pinned key");
                Assert.Throws<UserFacingException>(delegate { NodeLock.Rotate(dir, other.Public, NodeLock.RotateStatement(lk, "acme", next.Public)); }, "statement is for another new key");
                NodeLock.Rotate(dir, next.Public, NodeLock.RotateStatement(lk, "acme", next.Public));
                string t;
                Assert.Equal(next.Public.Fingerprint, NodeLock.Pinned(dir, out t).Fingerprint, "rotated");
                NodeLock.Disable(dir, NodeLock.DisableStatement(next, "acme"));
                Assert.True(NodeLock.Pinned(dir, out t) == null, "lock off");
            }
        }

        [Test]
        public static void PolicyValidatesIdentityFields()
        {
            string ok = @"{ ""version"": 1, ""groups"": { ""ops"": { ""users"": [""carol""] } }, ""sites"": { ""office"": {} },
  ""resources"": { ""box"": { ""site"": ""office"", ""address"": ""10.0.0.5:22"", ""protocol"": ""ssh"" } },
  ""rules"": [ { ""name"": ""ci"", ""who"": [""tag:ci""], ""to"": [""resource:box""], ""as"": ""{user}"",
                 ""ssh"": { ""forceCommand"": ""/usr/bin/backup"", ""noPty"": true, ""extraPrincipals"": [""{user}-sudo""], ""sourceAddress"": ""10.0.0.0/8"" },
                 ""require"": { ""posture"": { ""diskEncrypted"": true } } } ],
  ""devices"": { ""keyExpiryDays"": 90 },
  ""roles"": { ""office-ops"": { ""who"": [""group:ops""], ""sites"": [""office""], ""can"": [""sessions"", ""nodes""] } },
  ""alerts"": { ""anomalies"": true } }";
            Policy p = Policy.Parse(ok);
            Assert.Equal(90, p.Devices.KeyExpiryDays, "devices parsed");
            Subject s = new Subject("ci-runner", new string[0]); s.Tags = new HashSet<string> { "ci" };
            Decision d = p.Evaluate(s, "box");
            Assert.True(!d.Allowed && d.Reason.Contains("not reported"), "posture required: " + d.Reason);
            PostureFacts f = new PostureFacts(); f.Os = "linux"; f.OsVersion = "6.8"; f.DiskEncrypted = true; f.At = Clock.Unix();
            s.Posture = f;
            d = p.Evaluate(s, "box");
            Assert.True(d.Allowed && d.Account == "ci-runner" && d.Ssh.ForceCommand == "/usr/bin/backup", "tag rule, per-person account, ssh options");
            Assert.False(p.Evaluate(new Subject("ci-runner", new string[0]), "box").Allowed, "no tag, no access");
            string[] bad = {
                ok.Replace("\"tag:ci\"", "\"tag:CI!\""),
                ok.Replace("\"{user}\"", "\"root; rm\""),
                ok.Replace("\"/usr/bin/backup\"", "\"a\\nb\""),
                ok.Replace("\"sites\": [\"office\"]", "\"sites\": [\"paris\"]"),
                ok.Replace("\"nodes\"]", "\"everything\"]"),
                ok.Replace("90", "-1"),
                ok.Replace("\"diskEncrypted\": true", "\"maxAgeMinutes\": 5"),
            };
            foreach (string b in bad) Assert.Throws<UserFacingException>(delegate { Policy.Parse(b); }, "rejected: " + b.Substring(0, 30));
        }
    }
}
