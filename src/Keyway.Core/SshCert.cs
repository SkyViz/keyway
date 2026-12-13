// SPDX-License-Identifier: Apache-2.0
// Short-lived OpenSSH user certificates (F: SSH certificate authority), signed by an ECDSA P-384 CA.
// Note: OpenSSH has no post-quantum signature type yet, so this certificate is classical. It only authenticates the
// inner SSH session, which runs inside a KWP/1 (post-quantum) tunnel. Recorded as a legacy exception in decision 0006.
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Keyway.Core
{
    public static class SshCert
    {
        static void Str(MemoryStream m, byte[] b) { byte[] l = Bin.U32((uint)b.Length); m.Write(l, 0, 4); m.Write(b, 0, b.Length); }
        static void Str(MemoryStream m, string s) { Str(m, Encoding.UTF8.GetBytes(s)); }
        static void U32(MemoryStream m, uint v) { m.Write(Bin.U32(v), 0, 4); }
        static void U64(MemoryStream m, ulong v) { m.Write(Bin.U64(v), 0, 8); }

        static byte[] Mpint(byte[] unsignedBigEndian)
        {
            int i = 0;
            while (i < unsignedBigEndian.Length - 1 && unsignedBigEndian[i] == 0) i++;
            byte[] v = Bin.Slice(unsignedBigEndian, i, unsignedBigEndian.Length - i);
            if (v.Length == 1 && v[0] == 0) return new byte[0];
            if ((v[0] & 0x80) != 0) v = Bin.Concat(new byte[] { 0 }, v);
            return v;
        }

        public static byte[] CaPublicBlob(ECDsa ca)
        {
            ECParameters p = ca.ExportParameters(false);
            MemoryStream m = new MemoryStream();
            Str(m, "ecdsa-sha2-nistp384"); Str(m, "nistp384"); Str(m, Bin.Concat(new byte[] { 4 }, p.Q.X, p.Q.Y));
            return m.ToArray();
        }

        /// The line to put in sshd's TrustedUserCAKeys file.
        public static string CaPublicLine(ECDsa ca) { return "ecdsa-sha2-nistp384 " + Convert.ToBase64String(CaPublicBlob(ca)) + " keyway-ssh-ca"; }

        static readonly Dictionary<string, string> CertTypes = new Dictionary<string, string> {
            { "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com" },
            { "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256-cert-v01@openssh.com" },
            { "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384-cert-v01@openssh.com" },
            { "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521-cert-v01@openssh.com" },
            { "ssh-rsa", "ssh-rsa-cert-v01@openssh.com" } };

        /// Signs a user certificate for `publicKeyLine` ("ssh-ed25519 AAAA... comment"), valid for `minutes`.
        public static string SignUser(ECDsa ca, string publicKeyLine, string keyId, string[] principals, int minutes, ulong serial)
        { return SignUser(ca, publicKeyLine, keyId, principals, minutes, serial, null, true, null); }

        /// F23: forceCommand becomes the "force-command" critical option; allowPty=false drops "permit-pty";
        /// sourceAddress (comma-separated CIDRs) becomes "source-address". Critical options are sorted by name.
        public static string SignUser(ECDsa ca, string publicKeyLine, string keyId, string[] principals, int minutes, ulong serial,
                                      string forceCommand, bool allowPty, string sourceAddress)
        {
            string[] parts = (publicKeyLine ?? "").Trim().Split(' ');
            if (parts.Length < 2 || !CertTypes.ContainsKey(parts[0]))
                throw new UserFacingException("Unsupported SSH public key.", "Use an ed25519, ECDSA or RSA public key (the .pub file).");
            byte[] blob = Convert.FromBase64String(parts[1]);
            uint tl = Bin.ReadU32(blob, 0);
            if (tl > 64 || Encoding.ASCII.GetString(blob, 4, (int)tl) != parts[0]) throw new UserFacingException("SSH public key is malformed.", "");
            byte[] keyFields = Bin.Slice(blob, 4 + (int)tl, blob.Length - 4 - (int)tl);

            MemoryStream m = new MemoryStream();
            Str(m, CertTypes[parts[0]]);
            Str(m, Bin.Random(32));
            m.Write(keyFields, 0, keyFields.Length);
            U64(m, serial);
            U32(m, 1); // user certificate
            Str(m, keyId);
            MemoryStream pr = new MemoryStream();
            foreach (string p in principals) Str(pr, p);
            Str(m, pr.ToArray());
            long now = Clock.Unix();
            U64(m, (ulong)(now - 300));               // 5 minutes of clock-skew allowance
            U64(m, (ulong)(now + minutes * 60L));
            MemoryStream crit = new MemoryStream();
            if (!string.IsNullOrEmpty(forceCommand)) { Str(crit, "force-command"); MemoryStream v = new MemoryStream(); Str(v, forceCommand); Str(crit, v.ToArray()); }
            if (!string.IsNullOrEmpty(sourceAddress)) { Str(crit, "source-address"); MemoryStream v = new MemoryStream(); Str(v, sourceAddress); Str(crit, v.ToArray()); }
            Str(m, crit.ToArray());
            MemoryStream ext = new MemoryStream();
            foreach (string e in new[] { "permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding", "permit-pty", "permit-user-rc" })
            {
                if (e == "permit-pty" && !allowPty) continue;
                if (!string.IsNullOrEmpty(forceCommand) && (e == "permit-port-forwarding" || e == "permit-agent-forwarding" || e == "permit-X11-forwarding" || e == "permit-user-rc")) continue;
                Str(ext, e); Str(ext, new byte[0]);
            }
            Str(m, ext.ToArray());
            Str(m, new byte[0]);                       // reserved
            Str(m, CaPublicBlob(ca));
            byte[] signed = m.ToArray();
            byte[] rs = ca.SignData(signed, HashAlgorithmName.SHA384);   // IEEE P1363: r || s
            MemoryStream sigInner = new MemoryStream();
            Str(sigInner, Mpint(Bin.Slice(rs, 0, 48)));
            Str(sigInner, Mpint(Bin.Slice(rs, 48, 48)));
            MemoryStream sig = new MemoryStream();
            Str(sig, "ecdsa-sha2-nistp384"); Str(sig, sigInner.ToArray());
            Str(m, sig.ToArray());
            return CertTypes[parts[0]] + " " + Convert.ToBase64String(m.ToArray()) + " " + keyId;
        }
    }
}
