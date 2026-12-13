// SPDX-License-Identifier: Apache-2.0
// Signed, short-lived authorizations that let a connector or relay act without asking the control plane again.
//   Session ticket   : control -> client -> connector. "this client key may reach this address once, until exp"
//   Relay ticket     : control -> both ends -> relay. "pair these two connections for session sid"
//   Break-glass grant: org ROOT key -> client -> connector, used when the control plane is down (F: break-glass)
// Encoding: "kwt1." + b64url(json) + "." + b64url(hybrid signature over the json bytes, context "ticket/<kind>").
using System;
using System.IO;
using System.Text.Json.Nodes;

namespace Keyway.Core
{
    public sealed class Ticket
    {
        public JsonObject Body { get; private set; }
        public string Kind { get { return (string)Body["kind"]; } }
        public string Get(string k) { JsonNode n = Body[k]; return n == null ? null : n.ToString(); }
        public long Exp { get { return (long)Body["exp"]; } }

        Ticket(JsonObject b) { Body = b; }

        public static string Issue(SigningKey key, string kind, JsonObject body, int ttlSeconds)
        {
            JsonObject b = (JsonObject)body.DeepClone();
            b["kind"] = kind;
            b["exp"] = Clock.Unix() + ttlSeconds;
            b["iss"] = key.Public.Fingerprint;
            byte[] json = Bin.Utf8(b.ToJsonString());
            return "kwt1." + Bin.B64Url(json) + "." + Bin.B64Url(key.Sign("ticket/" + kind, json));
        }

        /// The ticket type WITHOUT verifying anything (to choose which key to verify with).
        public static string KindOf(string token)
        {
            try { string[] p = token.Split('.'); JsonObject b = JsonNode.Parse(Bin.Str(Bin.FromB64Url(p[1]))) as JsonObject; return b == null ? null : (string)b["kind"]; }
            catch (Exception) { return null; }
        }

        /// Verifies against any of the trusted keys. Throws ProtocolException with a clear reason.
        public static Ticket Verify(string token, string expectedKind, params PublicKey[] trusted)
        {
            if (token == null || token.Length > 64 * 1024) throw new ProtocolException("missing or oversized ticket");
            string[] p = token.Split('.');
            if (p.Length != 3 || p[0] != "kwt1") throw new ProtocolException("not a Keyway ticket");
            byte[] json = Bin.FromB64Url(p[1]), sig = Bin.FromB64Url(p[2]);
            JsonObject b = JsonNode.Parse(Bin.Str(json)) as JsonObject;
            if (b == null) throw new ProtocolException("bad ticket body");
            string kind = (string)b["kind"];
            if (kind != expectedKind) throw new ProtocolException("ticket is a '" + kind + "', expected '" + expectedKind + "'");
            bool ok = false;
            foreach (PublicKey k in trusted)
                if (k != null && k.Verify("ticket/" + kind, json, sig)) { ok = true; break; }
            if (!ok) throw new ProtocolException("ticket signature is not from a trusted key");
            Ticket t = new Ticket(b);
            if (t.Exp < Clock.Unix()) throw new ProtocolException("ticket expired");
            return t;
        }
    }

    /// Adapts a SecureChannel to a Stream (for piping TCP through it).
    public sealed class ChannelStream : Stream
    {
        readonly SecureChannel ch;
        byte[] cur; int off;
        bool eof;
        public ChannelStream(SecureChannel ch) { this.ch = ch; }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (eof) return 0;
            while (cur == null || off >= cur.Length)
            {
                try { cur = ch.Receive(); off = 0; }
                catch (Exception) { eof = true; return 0; }
                if (cur.Length == 0) { eof = true; return 0; }   // empty record = orderly close
            }
            int n = Math.Min(count, cur.Length - off);
            Buffer.BlockCopy(cur, off, buffer, offset, n);
            off += n;
            return n;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            while (count > 0)
            {
                int n = Math.Min(count, Mux.Chunk);
                ch.Send(Bin.Slice(buffer, offset, n));
                offset += n; count -= n;
            }
        }

        protected override void Dispose(bool disposing)
        {
            try { if (!ch.IsClosed) ch.Send(new byte[0]); } catch (Exception) { }
            ch.Close();
            base.Dispose(disposing);
        }

        public override bool CanRead { get { return true; } }
        public override bool CanWrite { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override void Flush() { }
        public override long Seek(long o, SeekOrigin so) { throw new NotSupportedException(); }
        public override void SetLength(long v) { throw new NotSupportedException(); }
    }
}
