// SPDX-License-Identifier: Apache-2.0
// Small helpers. C# 5 language level (built with the Windows csc), targets .NET 10.
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Keyway.Core
{
    public static class Bin
    {
        public static byte[] Concat(params byte[][] parts)
        {
            int n = 0;
            foreach (byte[] p in parts) n += p.Length;
            byte[] r = new byte[n];
            int o = 0;
            foreach (byte[] p in parts) { Buffer.BlockCopy(p, 0, r, o, p.Length); o += p.Length; }
            return r;
        }

        public static byte[] Slice(byte[] a, int offset, int count)
        {
            if (offset < 0 || count < 0 || offset + count > a.Length) throw new ProtocolException("bad slice");
            byte[] r = new byte[count];
            Buffer.BlockCopy(a, offset, r, 0, count);
            return r;
        }

        public static byte[] U32(uint v) { return new byte[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v }; }
        public static uint ReadU32(byte[] b, int o) { return ((uint)b[o] << 24) | ((uint)b[o + 1] << 16) | ((uint)b[o + 2] << 8) | b[o + 3]; }
        public static byte[] U64(ulong v) { return Concat(U32((uint)(v >> 32)), U32((uint)v)); }

        public static string B64Url(byte[] b)
        {
            return Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        public static byte[] FromB64Url(string s)
        {
            if (s == null) throw new ProtocolException("missing base64 value");
            string t = s.Replace('-', '+').Replace('_', '/');
            while (t.Length % 4 != 0) t += "=";
            return Convert.FromBase64String(t);
        }

        public static string Hex(byte[] b) { return Convert.ToHexString(b).ToLowerInvariant(); }

        public static byte[] Utf8(string s) { return Encoding.UTF8.GetBytes(s ?? ""); }
        public static string Str(byte[] b) { return Encoding.UTF8.GetString(b); }

        public static byte[] Random(int n) { return RandomNumberGenerator.GetBytes(n); }

        public static bool Eq(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            return CryptographicOperations.FixedTimeEquals(a, b);
        }

        public static byte[] Sha384(byte[] data) { return SHA384.HashData(data); }
        public static byte[] Sha256(byte[] data) { return SHA256.HashData(data); }

        /// Length-prefixed encoding so concatenated fields can't be confused (used in transcripts and signed blobs).
        public static byte[] Lp(params byte[][] fields)
        {
            List<byte[]> l = new List<byte[]>();
            foreach (byte[] f in fields) { l.Add(U32((uint)f.Length)); l.Add(f); }
            return Concat(l.ToArray());
        }

        public static void ReadExactly(Stream s, byte[] buf, int offset, int count)
        {
            while (count > 0)
            {
                int n = s.Read(buf, offset, count);
                if (n <= 0) throw new EndOfStreamException("connection closed");
                offset += n; count -= n;
            }
        }
    }

    public class ProtocolException : Exception
    {
        public ProtocolException(string m) : base(m) { }
    }

    /// An error meant for people: what happened and what to do about it (F38).
    public class UserFacingException : Exception
    {
        public string Hint { get; private set; }
        public UserFacingException(string message, string hint) : base(message) { Hint = hint; }
    }

    /// Reconnect delays with jitter (panel R7.1): after a control-plane restart, thousands of nodes must not reconnect
    /// in the same second. "Equal jitter": half the backoff fixed, half random.
    public static class Backoff
    {
        public static int JitterMs(int seconds)
        {
            int ms = Math.Max(1, seconds) * 1000;
            return ms / 2 + System.Security.Cryptography.RandomNumberGenerator.GetInt32(ms / 2 + 1);
        }
    }

    public static class Clock
    {
        /// Overridable for tests.
        public static Func<DateTime> Now = delegate { return DateTime.UtcNow; };
        public static long Unix() { return new DateTimeOffset(Now()).ToUnixTimeSeconds(); }
    }

    public static class Files
    {
        /// Atomic write: temp file in the same folder, flushed, then replaced.
        public static void WriteAtomic(string path, byte[] data)
        {
            // Everything Keyway writes is private to its user: 0600 files in 0700 folders on Unix, from creation.
            string dir = Path.GetDirectoryName(Path.GetFullPath(path));
            Os.CreatePrivateDir(dir);
            string tmp = path + ".tmp-" + Bin.Hex(Bin.Random(4));
            using (FileStream f = Os.CreatePrivateFile(tmp))
            {
                f.Write(data, 0, data.Length);
                f.Flush(true);
            }
            if (File.Exists(path)) File.Replace(tmp, path, null);
            else File.Move(tmp, path);
        }

        public static void WriteAtomicText(string path, string text) { WriteAtomic(path, Bin.Utf8(text)); }
    }
}
