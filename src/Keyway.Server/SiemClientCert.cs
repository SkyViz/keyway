// SPDX-License-Identifier: AGPL-3.0-only
// Vote 13: the client certificate Keyway shows a SIEM collector on relps:// and tls://, so the collector (rsyslog imrelp
// with tls.authmode="fingerprint" and tls.permittedPeer) accepts only this server's export for this organization.
// One per organization: with a shared certificate, one organization's export could reach another's collector.
// The name is random (vote 15); `siem client-cert show`, `status` and the signed audit log map it back to the organization.
// Files, in the organization's folder (deleted and backed up with it):
//   siem-client.pem / siem-client.key            the active certificate (PEM, plain) and its key (KeyFile: DPAPI on
//   siem-client-next.pem / siem-client-next.key  Windows, 0600 elsewhere); the staged one from `rotate`, until `activate`
// The key is never printed, and is never made again without being asked: a data folder restored on another host
// (where DPAPI cannot unlock it) fails loudly, and the operator rotates and re-pins.
// OS crypto only (CertificateRequest), so the no-SDK build has it too.
using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed class SiemClientCert
    {
        public const int ValidDays = 730;
        readonly string dir, tenant;
        public SiemClientCert(string tenantDir, string tenant) { dir = tenantDir; this.tenant = tenant; }

        string P(bool next, string ext) { return Path.Combine(dir, (next ? "siem-client-next" : "siem-client") + ext); }

        public bool HasActive { get { return File.Exists(P(false, ".pem")); } }
        public bool HasPending { get { return File.Exists(P(true, ".pem")); } }

        /// The public certificate only (no key), or null.
        public X509Certificate2 Read(bool next)
        {
            string pem = P(next, ".pem");
            return File.Exists(pem) ? X509Certificate2.CreateFromPem(File.ReadAllText(pem)) : null;
        }

        /// Makes a key and a self-signed certificate: ECDSA P-256, CN=keyway-siem-<8 random hex> (vote 15: new for each
        /// certificate, from the CSPRNG, never from the org id, so TLS 1.2 does not show the org name), clientAuth, digitalSignature,
        /// valid from an hour ago (clock skew) for ValidDays.
        void Make(bool next)
        {
            Directory.CreateDirectory(dir);
            using (ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                CertificateRequest req = new CertificateRequest(new X500DistinguishedName("CN=keyway-siem-" + Convert.ToHexString(Bin.Random(4)).ToLowerInvariant()), key, HashAlgorithmName.SHA256);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
                OidCollection eku = new OidCollection(); eku.Add(new Oid("1.3.6.1.5.5.7.3.2", "Client Authentication"));
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, false));
                req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
                DateTimeOffset now = new DateTimeOffset(DateTime.SpecifyKind(Clock.Now(), DateTimeKind.Utc));
                using (X509Certificate2 c = req.CreateSelfSigned(now.AddHours(-1), now.AddDays(ValidDays)))
                {
                    byte[] der = key.ExportPkcs8PrivateKey();
                    JsonObject secret = new JsonObject(); secret["pkcs8"] = Convert.ToBase64String(der);
                    Array.Clear(der, 0, der.Length);
                    KeyFile.Write(P(next, ".key"), secret.ToJsonString());   // key first: a PEM never exists without its key
                    Files.WriteAtomicText(P(next, ".pem"), c.ExportCertificatePem() + "\n");
                }
            }
        }

        /// Creates the active certificate if there is none. Returns true when it did.
        public bool Ensure()
        {
            if (HasActive) return false;
            if (File.Exists(P(false, ".key"))) throw new UserFacingException("The SIEM client key exists without its certificate (" + P(false, ".pem") + ").",
                "Restore siem-client.pem from the same backup, or run `keyway-server siem client-cert rotate` then `activate` and re-pin the collector.");
            Make(false);
            return true;
        }

        /// Stages a new certificate next to the active one (replacing an earlier staged one).
        public void Rotate() { if (!HasActive) Make(false); else Make(true); }

        /// The staged certificate becomes the active one; the old key file is replaced.
        public void Activate()
        {
            if (!HasPending) throw new UserFacingException("There is no staged SIEM client certificate.", "Run `keyway-server siem client-cert rotate` first.");
            // Key first, then the certificate, each an atomic rename. If this stops after the key, the staged certificate is
            // still there and running activate again finishes it (LoadForTls says so meanwhile).
            if (File.Exists(P(true, ".key"))) File.Move(P(true, ".key"), P(false, ".key"), true);
            File.Move(P(true, ".pem"), P(false, ".pem"), true);
        }

        /// The active certificate with its private key, for SslStream. On Windows SChannel cannot use an ephemeral key, so
        /// the key goes through a PKCS#12 import without PersistKeySet: Windows removes it again when the certificate is
        /// disposed. Throws when the key cannot be read (for example a data folder restored on another Windows host).
        public X509Certificate2 LoadForTls()
        {
            X509Certificate2 pub = Read(false);
            if (pub == null) throw new UserFacingException("No SIEM client certificate yet.", "Run `keyway-server siem client-cert` and pin it on the collector.");
            byte[] pkcs8;
            try { pkcs8 = Convert.FromBase64String((string)JsonNode.Parse(KeyFile.Read(P(false, ".key")))["pkcs8"]); }
            catch (Exception ex)
            {
                pub.Dispose();
                throw new UserFacingException("Cannot unlock the SIEM client key (" + ex.GetBaseException().Message + ").",
                    "If the data folder came from another host, run `keyway-server siem client-cert rotate`, pin the new fingerprint on the collector, then `activate`.");
            }
            using (pub)
            using (ECDsa key = ECDsa.Create())
            {
                int read;
                key.ImportPkcs8PrivateKey(pkcs8, out read);
                Array.Clear(pkcs8, 0, pkcs8.Length);
                X509Certificate2 withKey;
                try { withKey = pub.CopyWithPrivateKey(key); }
                catch (ArgumentException)
                {
                    throw new UserFacingException("The SIEM client key does not belong to its certificate.",
                        HasPending ? "An `activate` was interrupted: run `keyway-server siem client-cert activate` again." : "Run `keyway-server siem client-cert rotate`, pin the new fingerprint on the collector, then `activate`.");
                }
                if (!OperatingSystem.IsWindows()) return withKey;
                using (withKey)
                {
                    string pw = Bin.B64Url(Bin.Random(18));
                    byte[] pfx = withKey.Export(X509ContentType.Pkcs12, pw);
                    try { return X509CertificateLoader.LoadPkcs12(pfx, pw, KeyFile.MachineScope ? X509KeyStorageFlags.MachineKeySet : X509KeyStorageFlags.UserKeySet); }
                    finally { Array.Clear(pfx, 0, pfx.Length); }
                }
            }
        }

        public static string Sha1(X509Certificate2 c) { return Colons(c.GetCertHash(HashAlgorithmName.SHA1)); }
        public static string Sha256(X509Certificate2 c) { return Colons(c.GetCertHash(HashAlgorithmName.SHA256)); }
        static string Colons(byte[] h)
        {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < h.Length; i++) { if (i > 0) sb.Append(':'); sb.Append(h[i].ToString("X2")); }
            return sb.ToString();
        }

        /// The imrelp line to paste: librelp's fingerprint mode compares SHA-1 ("SHA1:XX:..."), checked by tools/relp-interop.sh.
        public static string PermittedPeer(params X509Certificate2[] certs)
        {
            StringBuilder sb = new StringBuilder("tls.permittedPeer=[");
            bool first = true;
            foreach (X509Certificate2 c in certs) { if (c == null) continue; if (!first) sb.Append(','); sb.Append("\"SHA1:").Append(Sha1(c)).Append('"'); first = false; }
            return sb.Append(']').ToString();
        }

        public static long DaysLeft(X509Certificate2 c)
        {
            long notAfter = new DateTimeOffset(c.NotAfter.ToUniversalTime()).ToUnixTimeSeconds();
            return (long)Math.Floor((notAfter - Clock.Unix()) / 86400.0);
        }

        public static JsonObject Describe(X509Certificate2 c)
        {
            if (c == null) return null;
            JsonObject o = new JsonObject();
            o["subject"] = c.Subject; o["sha1"] = Sha1(c); o["sha256"] = Sha256(c);
            long notAfter = new DateTimeOffset(c.NotAfter.ToUniversalTime()).ToUnixTimeSeconds();
            o["notAfter"] = notAfter;
            o["daysLeft"] = DaysLeft(c);
            o["pem"] = c.ExportCertificatePem();
            return o;
        }
    }
}
