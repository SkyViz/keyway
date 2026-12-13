// SPDX-License-Identifier: Apache-2.0
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Keyway.Core;
using Keyway.Node;
using Keyway.Server;

namespace Keyway.Tests
{
    public static class PolicyTests
    {
        public const string Sample = @"{
  ""version"": 1,
  ""groups"": { ""admins"": { ""users"": [""ann""] }, ""staff"": { ""users"": [""alice""] }, ""night"": { ""users"": [""nina""] } },
  ""sites"": { ""office"": {}, ""cloud"": {} },
  ""resources"": {
    ""rdp-office"": { ""site"": ""office"", ""address"": ""10.0.0.5:3389"", ""protocol"": ""rdp"", ""tags"": [""windows""] },
    ""db"":         { ""site"": ""cloud"", ""address"": ""10.1.0.9:5432"", ""protocol"": ""db"" },
    ""prod-ssh"":   { ""site"": ""cloud"", ""address"": ""10.1.0.10:22"", ""protocol"": ""ssh"" }
  },
  ""rules"": [
    { ""name"": ""staff-windows"", ""who"": [""group:staff""], ""to"": [""tag:windows""], ""as"": ""alice-adm"" },
    { ""name"": ""db-jit"", ""who"": [""group:staff""], ""to"": [""resource:db""], ""jit"": { ""maxMinutes"": 60, ""approval"": true } },
    { ""name"": ""prod-mfa"", ""who"": [""user:alice""], ""to"": [""resource:prod-ssh""], ""require"": { ""mfaWithinMinutes"": 15 } },
    { ""name"": ""night-only"", ""who"": [""group:night""], ""to"": [""resource:rdp-office""], ""hours"": { ""days"": ""Mon-Fri"", ""from"": ""22:00"", ""to"": ""06:00"" } }
  ],
  ""crypto"": { ""requirePq"": true }
}";

        [Test]
        public static void ParsesAndDeniesByDefault()
        {
            Policy p = Policy.Parse(Sample);
            Decision d = p.Evaluate(new Subject("mallory", new string[0]), "rdp-office");
            Assert.False(d.Allowed, "stranger denied");
            Assert.True(d.Reason.Contains("No rule"), "explains: " + d.Reason);
            Assert.False(p.Evaluate(new Subject("alice", new[] { "staff" }), "nope").Allowed, "unknown resource denied");
        }

        [Test]
        public static void AllowsByGroupAndTagWithAccount()
        {
            Policy p = Policy.Parse(Sample);
            Decision d = p.Evaluate(new Subject("alice", p.GroupsOf("alice", null)), "rdp-office");
            Assert.True(d.Allowed, "alice via staff/tag");
            Assert.Equal("alice-adm", d.Account, "per-rule account");
        }

        [Test]
        public static void StrictParsingRejectsUnknownFieldsAndBadRefs()
        {
            Assert.Throws<UserFacingException>(delegate { Policy.Parse(Sample.Replace("\"version\": 1,", "\"version\": 1, \"surprise\": true,")); }, "unknown field");
            UserFacingException e = Assert.Throws<UserFacingException>(delegate { Policy.Parse(Sample.Replace("group:staff\"], \"to\": [\"tag:windows", "group:ghosts\"], \"to\": [\"tag:windows")); }, "bad group");
            Assert.True(e.Message.Contains("unknown group 'ghosts'"), e.Message);
            Assert.Throws<UserFacingException>(delegate { Policy.Parse(Sample.Replace("\"requirePq\": true", "\"requirePq\": false")); }, "PQ cannot be disabled");
            Assert.Throws<UserFacingException>(delegate { Policy.Parse(new string(' ', Policy.MaxBytes + 1)); }, "size cap");
        }

        [Test]
        public static void JitAndMfaAreConditionalWithReasons()
        {
            Policy p = Policy.Parse(Sample);
            Subject s = new Subject("alice", p.GroupsOf("alice", null));
            Decision db = p.Evaluate(s, "db");
            Assert.True(!db.Allowed && db.NeedsApproval && db.Hint.Contains("keyway request db"), "jit needs request");
            s.ApprovedUntil = new Dictionary<string, long> { { "db", Clock.Unix() + 600 } };
            Assert.True(p.Evaluate(s, "db").Allowed, "approved jit allowed");
            Decision ssh = p.Evaluate(s, "prod-ssh");
            Assert.True(!ssh.Allowed && ssh.NeedsMfa, "mfa needed");
            s.MfaAt = Clock.Unix() - 60;
            Assert.True(p.Evaluate(s, "prod-ssh").Allowed, "fresh mfa allowed");
            s.MfaAt = Clock.Unix() - 3600;
            Assert.False(p.Evaluate(s, "prod-ssh").Allowed, "stale mfa denied");
            List<Decision> ls = p.Discover(new Subject("alice", p.GroupsOf("alice", null)));
            Assert.Equal(3, ls.Count, "discovery lists reachable and conditional resources");
        }

        [Test]
        public static void HoursWrapAroundMidnight()
        {
            Policy p = Policy.Parse(Sample);
            Subject s = new Subject("nina", p.GroupsOf("nina", null));
            Func<DateTime> saved = Clock.Now;
            try
            {
                Clock.Now = delegate { return new DateTime(2026, 12, 8, 23, 0, 0, DateTimeKind.Utc); };   // Tuesday 23:00
                Assert.True(p.Evaluate(s, "rdp-office").Allowed, "inside window");
                Clock.Now = delegate { return new DateTime(2026, 12, 8, 12, 0, 0, DateTimeKind.Utc); };
                Decision d = p.Evaluate(s, "rdp-office");
                Assert.True(!d.Allowed && d.Reason.Contains("22:00-06:00"), "outside window explained: " + d.Reason);
                Clock.Now = delegate { return new DateTime(2026, 12, 12, 23, 0, 0, DateTimeKind.Utc); };  // Saturday
                Assert.False(p.Evaluate(s, "rdp-office").Allowed, "weekend denied");
            }
            finally { Clock.Now = saved; }
        }

        [Test]
        public static void WhoCanReachReport()
        {
            Policy p = Policy.Parse(Sample);
            List<string> r = p.WhoCanReach("prod-ssh", new[] { "alice", "ann", "nina" }, delegate (string u) { return new string[0]; });
            Assert.Equal("alice", string.Join(",", r), "only alice can reach prod-ssh");
        }

        [Test]
        public static void ShippedExamplePolicyIsValid()
        {
            string f = Path.Combine(Root(), "policy", "examples", "org.json");
            Policy p = Policy.Parse(File.ReadAllText(f));
            Assert.True(p.Rules.Count > 0, "example has rules");
        }

        public static string Root()
        {
            string d = AppContext.BaseDirectory;
            while (d != null && !File.Exists(Path.Combine(d, "README.md"))) d = Path.GetDirectoryName(d.TrimEnd('\\', '/'));
            return d;
        }
    }

    public static class FeatureUnitTests
    {
        [Test]
        public static void TotpMatchesRfc6238Vector()
        {
            byte[] secret = Bin.Utf8("12345678901234567890");
            Assert.Equal("94287082", Totp.Code(secret, Totp.Counter(59), 8), "RFC 6238 T=59");
            Assert.Equal("07081804", Totp.Code(secret, Totp.Counter(1111111109), 8), "RFC 6238 T=1111111109");
            Assert.Equal(Totp.Counter(1000), Totp.Verify(secret, Totp.Code(secret, Totp.Counter(1000), 6), 1000), "verify current");
            Assert.Equal(-1L, Totp.Verify(secret, "000000x", 1000), "garbage rejected");
            Assert.True(Bin.Eq(secret, Totp.FromBase32(Totp.Base32(secret))), "base32 round trip");
        }

        [Test]
        public static void TicketsAreBoundToKindKeyAndTime()
        {
            using (SigningKey k = SigningKey.Generate(false))
            using (SigningKey other = SigningKey.Generate(false))
            {
                JsonObject b = new JsonObject(); b["sid"] = "s1";
                string t = Ticket.Issue(k, "session", b, 60);
                Assert.Equal("s1", Ticket.Verify(t, "session", k.Public).Get("sid"), "valid");
                Assert.Throws<ProtocolException>(delegate { Ticket.Verify(t, "relay", k.Public); }, "kind bound");
                Assert.Throws<ProtocolException>(delegate { Ticket.Verify(t, "session", other.Public); }, "key bound");
                string[] parts = t.Split('.');
                JsonObject forged = (JsonObject)JsonNode.Parse(Bin.Str(Bin.FromB64Url(parts[1]))); forged["sid"] = "s2";
                Assert.Throws<ProtocolException>(delegate { Ticket.Verify(parts[0] + "." + Bin.B64Url(Bin.Utf8(forged.ToJsonString())) + "." + parts[2], "session", k.Public); }, "body bound");
                Func<DateTime> saved = Clock.Now;
                try
                {
                    Clock.Now = delegate { return DateTime.UtcNow.AddMinutes(5); };
                    Assert.Throws<ProtocolException>(delegate { Ticket.Verify(t, "session", k.Public); }, "expired");
                }
                finally { Clock.Now = saved; }
            }
        }

        [Test]
        public static void AuditChainDetectsTampering()
        {
            string dir = TestDir.New("audit");
            string f = Path.Combine(dir, "audit.jsonl");
            using (SigningKey k = SigningKey.Generate(false))
            {
                AuditLog a = new AuditLog(f, k);
                for (int i = 0; i < 5; i++) a.Append("t", "alice", "connect", "rdp", i % 2 == 0 ? "allowed" : "denied", null);
                long n;
                Assert.True(AuditLog.Verify(f, k.Public, out n) == null && n == 5, "intact chain verifies");
                AuditLog again = new AuditLog(f, k);   // reopening continues the chain
                again.Append("t", "bob", "connect", "db", "denied", null);
                Assert.True(AuditLog.Verify(f, k.Public, out n) == null && n == 6, "continued chain verifies");
                string[] lines = File.ReadAllLines(f);
                File.WriteAllLines(f, lines.Select(l => l.Replace("denied", "allowed")).ToArray());
                Assert.True(AuditLog.Verify(f, k.Public, out n) != null, "edited entry detected");
                File.WriteAllLines(f, lines.Where((l, i) => i != 2).ToArray());
                Assert.True(AuditLog.Verify(f, k.Public, out n) != null, "deleted entry detected");
            }
        }

        [Test]
        public static void SshCertificateAcceptedByOpenSsh()
        {
            using (ECDsa ca = ECDsa.Create(ECCurve.NamedCurves.nistP384))
            using (ECDsa user = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                ECParameters up = user.ExportParameters(false);
                MemoryStream m = new MemoryStream();
                Action<byte[]> str = delegate (byte[] b) { m.Write(Bin.U32((uint)b.Length), 0, 4); m.Write(b, 0, b.Length); };
                str(Bin.Utf8("ecdsa-sha2-nistp256")); str(Bin.Utf8("nistp256")); str(Bin.Concat(new byte[] { 4 }, up.Q.X, up.Q.Y));
                string pub = "ecdsa-sha2-nistp256 " + Convert.ToBase64String(m.ToArray()) + " test";
                string cert = SshCert.SignUser(ca, pub, "keyway:test", new[] { "ops" }, 30, 42);
                Assert.True(cert.StartsWith("ecdsa-sha2-nistp256-cert-v01@openssh.com "), "cert type");
                string keygen = new[] { @"C:\Windows\System32\OpenSSH\ssh-keygen.exe", @"C:\Program Files\Git\usr\bin\ssh-keygen.exe", "/usr/bin/ssh-keygen" }.FirstOrDefault(File.Exists);
                if (keygen == null) { Console.WriteLine("     (ssh-keygen not found; skipped OpenSSH cross-check)"); return; }
                string dir = TestDir.New("sshcert");
                string cf = Path.Combine(dir, "id-cert.pub");
                File.WriteAllText(cf, cert + "\n");
                ProcessStartInfo psi = new ProcessStartInfo(keygen);
                psi.ArgumentList.Add("-L"); psi.ArgumentList.Add("-f"); psi.ArgumentList.Add(cf);
                psi.UseShellExecute = false; psi.RedirectStandardOutput = true; psi.RedirectStandardError = true;
                using (Process p = Process.Start(psi))
                {
                    string o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
                    p.WaitForExit();
                    Assert.True(p.ExitCode == 0, "ssh-keygen -L accepts the certificate: " + o);
                    Assert.True(o.Contains("ops") && o.Contains("ECDSA") && o.Contains("keyway:test"), "principal, CA type and key id shown: " + o);
                }
                // A corrupted CA signature must be rejected by OpenSSH.
                byte[] raw = Convert.FromBase64String(cert.Split(' ')[1]);
                raw[raw.Length - 5] ^= 0x55;
                File.WriteAllText(cf, "ecdsa-sha2-nistp256-cert-v01@openssh.com " + Convert.ToBase64String(raw) + "\n");
                using (Process p = Process.Start(psi)) { p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd(); p.WaitForExit(); Assert.True(p.ExitCode != 0, "tampered certificate rejected by ssh-keygen"); }
            }
        }

        [Test]
        public static void GitHubSyncAndFailClosed()
        {
            Policy p = Policy.Parse(@"{""version"":1,""groups"":{""devs"":{""githubTeam"":""acme/devs""}},""crypto"":{""requirePq"":true}}");
            Dictionary<string, List<string>> r = GitHubSync.Fetch(p, delegate (string url)
            {
                Assert.True(url.Contains("/orgs/acme/teams/devs/members"), "team url");
                return "[{\"login\":\"Carol\"},{\"login\":\"dave\"}]";
            });
            Assert.Equal("carol,dave", string.Join(",", r["devs"]), "members lowercased");
            Tenant t = new Tenant(); t.SyncedGroups = r; t.SyncedAt = Clock.Unix();
            Assert.True(GitHubSync.GroupsFor(t, "carol").Contains("devs"), "fresh sync applies");
            t.SyncedAt = Clock.Unix() - 8 * 86400;
            Assert.False(GitHubSync.GroupsFor(t, "carol").Contains("devs"), "stale sync ignored (fail closed)");
        }

        [Test]
        public static void WakeOnLanPacket()
        {
            byte[] pkt = Connector.MagicPacket("00:11:22:33:44:55");
            Assert.Equal(102, pkt.Length, "length");
            Assert.True(pkt.Take(6).All(b => b == 0xff), "sync stream");
            Assert.Equal((byte)0x55, pkt[101], "last MAC byte");
        }

        [Test]
        public static void KeyFileIsNotPlaintext()
        {
            string dir = TestDir.New("keyfile");
            string f = Path.Combine(dir, "k.key");
            using (SigningKey k = SigningKey.Generate(false))
            {
                KeyFile.SaveSigning(f, k);
                string raw = File.ReadAllText(f);
                Assert.False(raw.Contains("mldsaSeed"), "no plaintext JSON on disk");
                using (SigningKey k2 = KeyFile.LoadSigning(f)) Assert.Equal(k.Public.Fingerprint, k2.Public.Fingerprint, "round trip");
            }
        }

        [Test]
        public static void WebhookOnlyHttpsOrLoopback()
        {
            Assert.True(Webhook.AllowedUrl("https://hooks.example.com/x"), "https ok");
            Assert.True(Webhook.AllowedUrl("http://127.0.0.1:9000/x"), "loopback http ok");
            Assert.False(Webhook.AllowedUrl("http://hooks.example.com/x"), "plain http to the internet refused");
        }
    }

    public static class TestDir
    {
        public static string New(string name)
        {
            string d = Path.Combine(Path.GetTempPath(), "keyway-tests", name + "-" + Bin.Hex(Bin.Random(4)));
            Directory.CreateDirectory(d);
            return d;
        }
    }
}
