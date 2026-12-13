// SPDX-License-Identifier: Apache-2.0
// A23 split DNS, answer side only (C5): answers names under .keyway, REFUSED for anything else, never forwards,
// never recurses. Parsing is strict and bounded; anything odd gets FORMERR or no reply.
using System;
using System.Collections.Generic;
using System.Net;
using System.Text;

namespace Keyway.Core
{
    public static class DnsLite
    {
        public const string Zone = "keyway";
        public const int NoError = 0, FormErr = 1, NxDomain = 3, NotImp = 4, Refused = 5;

        /// Builds the reply for one UDP query. lookup(name without ".keyway") returns the address, or null when the name is
        /// not one of yours (NXDOMAIN). Returns null for packets that are not queries (no reply at all).
        public static byte[] Answer(byte[] q, int len, Func<string, IPAddress> lookup, out string name, out int rcode)
        {
            name = null; rcode = FormErr;
            if (len < 12 || len > 512) return null;
            if ((q[2] & 0x80) != 0) return null;                       // a response, not a query: ignore
            int opcode = (q[2] >> 3) & 0xF;
            int qd = q[4] << 8 | q[5], an = q[6] << 8 | q[7], ns = q[8] << 8 | q[9];
            int pos = 12;
            StringBuilder sb = new StringBuilder();
            int qtype = 0, qend = 12;
            bool ok = qd == 1 && an == 0 && ns == 0;
            if (ok)
            {
                while (true)
                {
                    if (pos >= len) { ok = false; break; }
                    int l = q[pos++];
                    if (l == 0) break;
                    if (l > 63 || pos + l > len || sb.Length + l > 253) { ok = false; break; }   // no compression in questions
                    if (sb.Length > 0) sb.Append('.');
                    for (int i = 0; i < l; i++)
                    {
                        char c = (char)q[pos + i];
                        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) { ok = false; break; }
                        sb.Append(c);
                    }
                    if (!ok) break;
                    pos += l;
                }
                if (ok && pos + 4 <= len) { qtype = q[pos] << 8 | q[pos + 1]; int qclass = q[pos + 2] << 8 | q[pos + 3]; pos += 4; qend = pos; if (qclass != 1) ok = false; }
                else ok = false;
            }
            IPAddress addr = null;
            if (!ok) rcode = FormErr;
            else if (opcode != 0) rcode = NotImp;
            else
            {
                name = sb.ToString();
                if (name == Zone || !name.EndsWith("." + Zone)) rcode = Refused;
                else
                {
                    addr = lookup(name.Substring(0, name.Length - Zone.Length - 1));
                    rcode = addr == null ? NxDomain : NoError;
                }
            }
            bool answer = rcode == NoError && qtype == 1 && addr != null && addr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
            int qlen = ok ? qend - 12 : 0;
            byte[] r = new byte[12 + qlen + (answer ? 16 : 0)];
            r[0] = q[0]; r[1] = q[1];
            r[2] = (byte)(0x80 | (opcode << 3) | (rcode == NoError || rcode == NxDomain ? 0x04 : 0) | (q[2] & 0x01));   // QR, AA for our zone, RD copied
            r[3] = (byte)rcode;                                                                                     // RA = 0: we never recurse
            if (ok) { r[5] = 1; Buffer.BlockCopy(q, 12, r, 12, qlen); }
            if (answer)
            {
                r[7] = 1;
                int p = 12 + qlen;
                r[p++] = 0xC0; r[p++] = 12;                 // pointer to the question name
                r[p++] = 0; r[p++] = 1; r[p++] = 0; r[p++] = 1;   // A, IN
                r[p++] = 0; r[p++] = 0; r[p++] = 0; r[p++] = 30; // TTL 30 s
                r[p++] = 0; r[p++] = 4;
                Buffer.BlockCopy(addr.GetAddressBytes(), 0, r, p, 4);
            }
            return r;
        }

        /// Builds a query (tests and `keyway dns --check`).
        public static byte[] Query(ushort id, string name, int qtype)
        {
            List<byte> b = new List<byte> { (byte)(id >> 8), (byte)id, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
            foreach (string label in name.TrimEnd('.').Split('.')) { byte[] l = Encoding.ASCII.GetBytes(label); b.Add((byte)l.Length); b.AddRange(l); }
            b.Add(0); b.Add((byte)(qtype >> 8)); b.Add((byte)qtype); b.Add(0); b.Add(1);
            return b.ToArray();
        }
    }
}
