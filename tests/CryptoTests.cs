// SPDX-License-Identifier: Apache-2.0
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using Keyway.Core;

namespace Keyway.Tests
{
    public static class CryptoTests
    {
        [Test]
        public static void PlatformHasPostQuantumCrypto() { Assert.True(Suite.PlatformSupported(), "ML-KEM and ML-DSA available"); }

        [Test]
        public static void HybridSignatureRoundTripAndContextSeparation()
        {
            using (SigningKey k = SigningKey.Generate(false))
            {
                byte[] data = Bin.Utf8("hello");
                byte[] sig = k.Sign("test", data);
                Assert.True(k.Public.Verify("test", data, sig), "valid signature verifies");
                Assert.False(k.Public.Verify("other-context", data, sig), "context is bound");
                Assert.False(k.Public.Verify("test", Bin.Utf8("hellO"), sig), "data is bound");
                byte[] bad = (byte[])sig.Clone(); bad[10] ^= 1;
                Assert.False(k.Public.Verify("test", data, bad), "tampered ML-DSA part rejected");
                byte[] bad2 = (byte[])sig.Clone(); bad2[bad2.Length - 3] ^= 1;
                Assert.False(k.Public.Verify("test", data, bad2), "tampered ECDSA part rejected (hybrid = AND)");
            }
        }

        [Test]
        public static void RootKeyUsesMlDsa87()
        {
            using (SigningKey k = SigningKey.Generate(true))
            {
                Assert.Equal(Suite.RootSigAlg, k.Public.Alg, "root alg");
                Assert.True(k.Public.Verify("r", new byte[] { 1 }, k.Sign("r", new byte[] { 1 })), "root verify");
            }
        }

        [Test]
        public static void SigningKeyExportImportKeepsIdentity()
        {
            using (SigningKey k = SigningKey.Generate(false))
            using (SigningKey k2 = SigningKey.ImportPrivate(k.ExportPrivate()))
            {
                Assert.Equal(k.Public.Fingerprint, k2.Public.Fingerprint, "fingerprint");
                Assert.True(k.Public.Verify("x", new byte[] { 2 }, k2.Sign("x", new byte[] { 2 })), "imported key signs for same identity");
                PublicKey parsed = PublicKey.Parse(k.Public.Encode());
                Assert.True(parsed.Equals(k.Public), "public key text round trip");
            }
        }

        [Test]
        public static void SealOpenRoundTripAndTamper()
        {
            using (SealKey sk = SealKey.Generate())
            using (SealKey sk2 = SealKey.ImportPrivate(sk.ExportPrivate()))
            {
                byte[] env = SealKey.Seal(sk.PublicBlob, Bin.Utf8("secret"), "cred");
                Assert.Equal("secret", Bin.Str(sk2.Open(env, "cred")), "opened by re-imported key");
                Assert.Throws<ProtocolException>(delegate { sk.Open(env, "other-label"); }, "label is bound");
                byte[] bad = (byte[])env.Clone(); bad[bad.Length - 1] ^= 1;
                Assert.Throws<ProtocolException>(delegate { sk.Open(bad, "cred"); }, "tamper detected");
            }
        }

        [Test]
        public static void RecordCipherDetectsReorderAndRekeys()
        {
            byte[] key = Bin.Random(32), iv = Bin.Random(12);
            using (RecordCipher tx = new RecordCipher(key, (byte[])iv.Clone()))
            using (RecordCipher rx = new RecordCipher((byte[])key.Clone(), (byte[])iv.Clone()))
            {
                byte[] a = tx.Seal(Bin.Utf8("a")), b = tx.Seal(Bin.Utf8("b"));
                Assert.Throws<ProtocolException>(delegate { rx.Open(b); }, "out-of-order record rejected");
            }
            using (RecordCipher tx = new RecordCipher((byte[])key.Clone(), (byte[])iv.Clone()))
            using (RecordCipher rx = new RecordCipher((byte[])key.Clone(), (byte[])iv.Clone()))
            {
                for (ulong i = 0; i < RecordCipher.RekeyInterval + 5; i++)
                {
                    byte[] m = Bin.U64(i);
                    Assert.True(Bin.Eq(m, rx.Open(tx.Seal(m))), "record " + i);
                }
            }
        }

        static void Pair(Func<string, PublicKey, string> authorize, Func<PublicKey, bool> pin, SigningKey server, SigningKey client,
                         out SecureChannel cli, out SecureChannel srv, out Exception serverError)
        {
            TcpListener l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int port = ((IPEndPoint)l.LocalEndpoint).Port;
            SecureChannel s = null; Exception se = null;
            Thread t = new Thread(delegate ()
            {
                try { s = Wire.Accept(l.AcceptTcpClient().GetStream(), server, authorize); }
                catch (Exception e) { se = e; }
            });
            t.Start();
            TcpClient c = new TcpClient("127.0.0.1", port);
            cli = null;
            try { cli = Wire.Connect(c.GetStream(), client, "test", pin); }
            catch (Exception) { c.Close(); throw; }
            finally { t.Join(10000); l.Stop(); }
            srv = s; serverError = se;
        }

        [Test]
        public static void HandshakeMutualAuthAndEcho()
        {
            using (SigningKey sk = SigningKey.Generate(false))
            using (SigningKey ck = SigningKey.Generate(false))
            {
                SecureChannel c, s; Exception se;
                Pair(delegate (string p, PublicKey k) { return k.Equals(ck.Public) ? null : "unknown device"; },
                     delegate (PublicKey k) { return k.Equals(sk.Public); }, sk, ck, out c, out s, out se);
                Assert.True(se == null, "server accepted");
                Assert.Equal(ck.Public.Fingerprint, s.Peer.Fingerprint, "server sees client identity");
                c.Send(Bin.Utf8("ping"));
                Assert.Equal("ping", Bin.Str(s.Receive()), "client to server");
                s.Send(Bin.Utf8("pong"));
                Assert.Equal("pong", Bin.Str(c.Receive()), "server to client");
                Assert.True(Bin.Eq(c.Exporter, s.Exporter), "both sides derive the same exporter");
                c.Dispose(); s.Dispose();
            }
        }

        [Test]
        public static void HandshakeRejectsWrongServerPin()
        {
            using (SigningKey sk = SigningKey.Generate(false))
            using (SigningKey other = SigningKey.Generate(false))
            using (SigningKey ck = SigningKey.Generate(false))
            {
                SecureChannel c = null, s; Exception se = null;
                UserFacingException e = Assert.Throws<UserFacingException>(delegate
                {
                    Pair(delegate (string p, PublicKey k) { return null; }, delegate (PublicKey k) { return k.Equals(other.Public); }, sk, ck, out c, out s, out se);
                }, "pin mismatch");
                Assert.True(e.Message.Contains("not the one this device trusts"), "clear message");
            }
        }

        [Test]
        public static void HandshakeRefusalCarriesReason()
        {
            using (SigningKey sk = SigningKey.Generate(false))
            using (SigningKey ck = SigningKey.Generate(false))
            {
                SecureChannel c = null, s; Exception se = null;
                UserFacingException e = Assert.Throws<UserFacingException>(delegate
                {
                    Pair(delegate (string p, PublicKey k) { return "device revoked"; }, delegate (PublicKey k) { return true; }, sk, ck, out c, out s, out se);
                }, "refused");
                Assert.True(e.Message.Contains("device revoked"), "reason reaches the client: " + e.Message);
            }
        }

        [Test]
        public static void ServerRefusesOtherSuites()
        {
            using (SigningKey sk = SigningKey.Generate(false))
            {
                TcpListener l = new TcpListener(IPAddress.Loopback, 0);
                l.Start();
                int port = ((IPEndPoint)l.LocalEndpoint).Port;
                Exception se = null;
                Thread t = new Thread(delegate () { try { Wire.Accept(l.AcceptTcpClient().GetStream(), sk, delegate (string p, PublicKey k) { return null; }); } catch (Exception e) { se = e; } });
                t.Start();
                using (TcpClient c = new TcpClient("127.0.0.1", port))
                {
                    NetworkStream ns = c.GetStream();
                    Wire.WriteFrame(ns, Bin.Concat(Bin.Utf8("KWP1"), Bin.Lp(Bin.Utf8("classic-x25519"), Bin.Utf8("p"), new byte[10], new byte[32])));
                    string reply = Bin.Str(Wire.ReadFrame(ns, 4096));
                    Assert.True(reply.StartsWith("ERRunsupported crypto suite"), "downgrade refused with reason: " + reply);
                }
                t.Join(); l.Stop();
                Assert.True(se is ProtocolException, "server raised protocol error");
            }
        }

        [Test]
        public static void FramesAreBounded()
        {
            MemoryStream ms = new MemoryStream(Bin.U32(50 * 1024 * 1024));
            Assert.Throws<ProtocolException>(delegate { Wire.ReadFrame(ms, Wire.MaxFrame); }, "oversized length rejected before allocation");
        }
    }
}
