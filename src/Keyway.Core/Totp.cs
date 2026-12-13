// SPDX-License-Identifier: Apache-2.0
// TOTP (RFC 6238, HMAC-SHA1, 30 s, 6 digits) for step-up MFA (F: MFA at connect time). Works with any authenticator app.
using System;
using System.Security.Cryptography;
using System.Text;

namespace Keyway.Core
{
    public static class Totp
    {
        const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

        public static byte[] NewSecret() { return Bin.Random(20); }

        public static string Base32(byte[] data)
        {
            StringBuilder sb = new StringBuilder();
            int buffer = 0, bits = 0;
            foreach (byte b in data)
            {
                buffer = (buffer << 8) | b; bits += 8;
                while (bits >= 5) { sb.Append(Alphabet[(buffer >> (bits - 5)) & 31]); bits -= 5; }
            }
            if (bits > 0) sb.Append(Alphabet[(buffer << (5 - bits)) & 31]);
            return sb.ToString();
        }

        public static byte[] FromBase32(string s)
        {
            s = s.Trim().TrimEnd('=').Replace(" ", "").ToUpperInvariant();
            byte[] r = new byte[s.Length * 5 / 8];
            int buffer = 0, bits = 0, o = 0;
            foreach (char c in s)
            {
                int v = Alphabet.IndexOf(c);
                if (v < 0) throw new FormatException("not base32");
                buffer = (buffer << 5) | v; bits += 5;
                if (bits >= 8) { r[o++] = (byte)(buffer >> (bits - 8)); bits -= 8; }
            }
            return r;
        }

        public static string Code(byte[] secret, long counter, int digits)
        {
            byte[] h;
            using (HMACSHA1 hm = new HMACSHA1(secret)) h = hm.ComputeHash(Bin.U64((ulong)counter));
            int o = h[h.Length - 1] & 0xf;
            int bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
            int mod = 1; for (int i = 0; i < digits; i++) mod *= 10;
            return (bin % mod).ToString().PadLeft(digits, '0');
        }

        public static long Counter(long unix) { return unix / 30; }

        /// Accepts the current step and one either side. Returns the matched counter, or -1.
        /// Callers must refuse a counter <= the last one used (replay protection).
        public static long Verify(byte[] secret, string code, long unix)
        {
            if (code == null) return -1;
            code = code.Trim();
            if (code.Length != 6) return -1;
            long c = Counter(unix);
            for (long d = -1; d <= 1; d++)
                if (Bin.Eq(Bin.Utf8(Code(secret, c + d, 6)), Bin.Utf8(code))) return c + d;
            return -1;
        }

        public static string Uri(string issuer, string account, byte[] secret)
        {
            return "otpauth://totp/" + System.Uri.EscapeDataString(issuer + ":" + account) + "?secret=" + Base32(secret) +
                   "&issuer=" + System.Uri.EscapeDataString(issuer) + "&algorithm=SHA1&digits=6&period=30";
        }
    }
}
