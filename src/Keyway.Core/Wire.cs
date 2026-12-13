// SPDX-License-Identifier: Apache-2.0
// KWP/1: Keyway's authenticated, post-quantum hybrid transport. EXPERIMENTAL, UNAUDITED. Spec: docs/PROTOCOL.md
//
//   I -> R  M1 (clear)   "KWP1" | Lp(suite, purpose, kemPubI, nonceI)
//   R -> I  M2 (clear)   Lp(kemRespR, nonceR, pubR, sigR(T1))          T1 = SHA384(Lp(M1, kemRespR, nonceR, pubR))
//   keys = HKDF-SHA384(ikm = ssKEM || ssECDH, salt = T1) -> i2r/r2i key+iv
//   I -> R  M3 (sealed)  Lp(pubI, sigI(T2))                             T2 = SHA384(Lp(T1, pubI))
//   R -> I  M4 (sealed)  "OK" or "ERR" + reason (a human-readable refusal, F38)
// Then sealed application frames. Suite is fixed (no negotiation, no downgrade): anything else is refused.
using System;
using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Keyway.Core
{
    public static class Wire
    {
        public const int MaxFrame = 1024 * 1024 + 64;
        static readonly byte[] Magic = Bin.Utf8("KWP1");

        public static void WriteFrame(Stream s, byte[] payload)
        {
            if (payload.Length > MaxFrame) throw new ProtocolException("frame too large");
            byte[] buf = Bin.Concat(Bin.U32((uint)payload.Length), payload);
            s.Write(buf, 0, buf.Length);
            s.Flush();
        }

        public static byte[] ReadFrame(Stream s, int max)
        {
            byte[] h = new byte[4];
            Bin.ReadExactly(s, h, 0, 4);
            uint n = Bin.ReadU32(h, 0);
            if (n > (uint)max) throw new ProtocolException("frame length " + n + " exceeds limit " + max);
            byte[] b = new byte[n];
            Bin.ReadExactly(s, b, 0, (int)n);
            return b;
        }

        /// Splits a buffer made with Bin.Lp into exactly `count` fields, each at most `maxField` bytes.
        public static byte[][] SplitLp(byte[] buf, int count, int maxField)
        {
            byte[][] r = new byte[count][];
            int o = 0;
            for (int i = 0; i < count; i++)
            {
                if (o + 4 > buf.Length) throw new ProtocolException("truncated field");
                uint n = Bin.ReadU32(buf, o); o += 4;
                if (n > (uint)maxField || o + n > buf.Length) throw new ProtocolException("field too long");
                r[i] = Bin.Slice(buf, o, (int)n); o += (int)n;
            }
            if (o != buf.Length) throw new ProtocolException("trailing bytes");
            return r;
        }

        static byte[][] DeriveKeys(byte[] secret, byte[] t1)
        {
            byte[] prk = HKDF.Extract(HashAlgorithmName.SHA384, secret, t1);
            CryptographicOperations.ZeroMemory(secret);
            return new byte[][] {
                HKDF.Expand(HashAlgorithmName.SHA384, prk, 32, Bin.Utf8("kwp1 i2r key")),
                HKDF.Expand(HashAlgorithmName.SHA384, prk, 12, Bin.Utf8("kwp1 i2r iv")),
                HKDF.Expand(HashAlgorithmName.SHA384, prk, 32, Bin.Utf8("kwp1 r2i key")),
                HKDF.Expand(HashAlgorithmName.SHA384, prk, 12, Bin.Utf8("kwp1 r2i iv")),
                HKDF.Expand(HashAlgorithmName.SHA384, prk, 32, Bin.Utf8("kwp1 exporter")) };
        }

        /// Client side. `expectServer` decides whether the responder's key is the one we pinned (F51).
        public static SecureChannel Connect(Stream s, SigningKey me, string purpose, Func<PublicKey, bool> expectServer)
        {
            using (KemInitiator kem = new KemInitiator())
            {
                byte[] nonceI = Bin.Random(32);
                byte[] m1 = Bin.Concat(Magic, Bin.Lp(Bin.Utf8(Suite.Id), Bin.Utf8(purpose), kem.PublicBlob, nonceI));
                WriteFrame(s, m1);
                byte[] m2 = ReadFrame(s, 64 * 1024);
                if (m2.Length >= 3 && Bin.Str(Bin.Slice(m2, 0, 3)) == "ERR")
                    throw new UserFacingException("The other side refused the connection: " + Bin.Str(Bin.Slice(m2, 3, m2.Length - 3)), "Check that both sides run a compatible Keyway version.");
                byte[][] f = SplitLp(m2, 4, 16 * 1024);
                PublicKey pubR = PublicKey.Parse(Bin.Str(f[2]));
                byte[] t1 = Bin.Sha384(Bin.Lp(m1, f[0], f[1], f[2]));
                if (!pubR.Verify("kwp1-server-hs", t1, f[3])) throw new ProtocolException("server handshake signature invalid");
                if (!expectServer(pubR))
                    throw new UserFacingException("The server's identity is not the one this device trusts (" + pubR.Fingerprint + ").",
                        "Possible interception or a reinstalled server. Don't continue; ask your Keyway admin to confirm the fingerprint.");
                byte[][] k = DeriveKeys(kem.Decapsulate(f[0]), t1);
                SecureChannel ch = new SecureChannel(s, new RecordCipher(k[0], k[1]), new RecordCipher(k[2], k[3]), k[4], pubR, purpose);
                byte[] t2 = Bin.Sha384(Bin.Lp(t1, Bin.Utf8(me.Public.Encode())));
                ch.Send(Bin.Lp(Bin.Utf8(me.Public.Encode()), me.Sign("kwp1-client-hs", t2)));
                byte[] m4 = ch.Receive();
                string verdict = Bin.Str(m4);
                if (verdict != "OK")
                {
                    ch.Close();
                    string reason = verdict.StartsWith("ERR") ? verdict.Substring(3) : verdict;
                    throw new UserFacingException("Access refused: " + reason, "Run `keyway status` to see this device's state, or ask your Keyway admin.");
                }
                return ch;
            }
        }

        /// Server side. `authorize` sees the purpose and the client's key and returns null to accept or a reason to refuse.
        public static SecureChannel Accept(Stream s, SigningKey me, Func<string, PublicKey, string> authorize)
        {
            byte[] m1 = ReadFrame(s, 64 * 1024);
            if (m1.Length < 4 || !Bin.Eq(Bin.Slice(m1, 0, 4), Magic)) throw new ProtocolException("not a Keyway connection");
            byte[][] f = SplitLp(Bin.Slice(m1, 4, m1.Length - 4), 4, 8192);
            string suite = Bin.Str(f[0]);
            if (suite != Suite.Id)
            {
                WriteFrame(s, Bin.Utf8("ERRunsupported crypto suite '" + suite + "'; this server requires " + Suite.Id + " (no downgrade)"));
                throw new ProtocolException("client offered unsupported suite " + suite);
            }
            string purpose = Bin.Str(f[1]);
            if (purpose.Length > 512) throw new ProtocolException("purpose too long");
            byte[][] enc = KemResponder.Encapsulate(f[2]);
            byte[] nonceR = Bin.Random(32);
            byte[] pubR = Bin.Utf8(me.Public.Encode());
            byte[] t1 = Bin.Sha384(Bin.Lp(m1, enc[0], nonceR, pubR));
            WriteFrame(s, Bin.Lp(enc[0], nonceR, pubR, me.Sign("kwp1-server-hs", t1)));
            byte[][] k = DeriveKeys(enc[1], t1);
            SecureChannel ch = new SecureChannel(s, new RecordCipher(k[2], k[3]), new RecordCipher(k[0], k[1]), k[4], null, purpose);
            byte[][] m3 = SplitLp(ch.Receive(), 2, 16 * 1024);
            PublicKey pubI = PublicKey.Parse(Bin.Str(m3[0]));
            byte[] t2 = Bin.Sha384(Bin.Lp(t1, m3[0]));
            if (!pubI.Verify("kwp1-client-hs", t2, m3[1])) { ch.Close(); throw new ProtocolException("client handshake signature invalid"); }
            string refusal = authorize(purpose, pubI);
            if (refusal != null)
            {
                try { ch.Send(Bin.Utf8("ERR" + refusal)); } catch (Exception) { }
                ch.Close();
                throw new ProtocolException("refused " + pubI.Fingerprint + ": " + refusal);
            }
            ch.Peer = pubI;
            ch.Send(Bin.Utf8("OK"));
            return ch;
        }

        public static TcpClient Dial(string hostPort, int timeoutMs)
        {
            string host; int port;
            SplitHostPort(hostPort, out host, out port);
            TcpClient c = new TcpClient();
            c.NoDelay = true;
            if (!c.ConnectAsync(host, port).Wait(timeoutMs))
            {
                c.Dispose();
                throw new UserFacingException("Timed out connecting to " + hostPort + ".", "Check the address and that the service is running.");
            }
            return c;
        }

        public static void SplitHostPort(string hp, out string host, out int port)
        {
            int i = hp.LastIndexOf(':');
            if (i <= 0 || !int.TryParse(hp.Substring(i + 1), out port) || port < 0 || port > 65535)
                throw new UserFacingException("'" + hp + "' is not host:port.", "Example: 127.0.0.1:7443");
            host = hp.Substring(0, i).Trim('[', ']');
        }
    }

    /// An established KWP/1 channel. Send is thread-safe; Receive must be called from one thread.
    public sealed class SecureChannel : IDisposable
    {
        readonly Stream s; readonly RecordCipher tx, rx; readonly object wlock = new object();
        public PublicKey Peer { get; internal set; }
        public string Purpose { get; private set; }
        /// Secret bound to this session, usable for channel binding (e.g. tickets).
        public byte[] Exporter { get; private set; }
        volatile bool closed;

        internal SecureChannel(Stream s, RecordCipher tx, RecordCipher rx, byte[] exporter, PublicKey peer, string purpose)
        {
            this.s = s; this.tx = tx; this.rx = rx; Exporter = exporter; Peer = peer; Purpose = purpose;
        }

        public void Send(byte[] msg)
        {
            lock (wlock)
            {
                if (closed) throw new IOException("channel closed");
                Wire.WriteFrame(s, tx.Seal(msg));
            }
        }

        public byte[] Receive() { return rx.Open(Wire.ReadFrame(s, Wire.MaxFrame)); }

        public bool IsClosed { get { return closed; } }

        public void Close()
        {
            if (closed) return;
            closed = true;
            try { s.Dispose(); } catch (Exception) { }
        }

        public void Dispose() { Close(); tx.Dispose(); rx.Dispose(); }
    }
}
