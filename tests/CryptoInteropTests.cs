// SPDX-License-Identifier: Apache-2.0
// The native (OS) and BouncyCastle providers must be interchangeable: a Windows server talks to a macOS client.
using System;
using Keyway.Core;
using Keyway.Crypto.Bc;

namespace Keyway.Tests
{
    public static class CryptoInteropTests
    {
        static IPqProvider Native() { IPqProvider p = Pq.Load("native"); Assert.True(p != null, "native provider available on this OS"); return p; }

        [Test]
        public static void SameSeedsGiveSamePublicKeys()
        {
            IPqProvider n = Native(), b = new BcProvider();
            byte[] ks = Pq.NewKemSeed(), ds = Pq.NewDsaSeed();
            Assert.True(Bin.Eq(n.KemPublic(ks), b.KemPublic(ks)), "ML-KEM-1024 public key identical");
            Assert.True(Bin.Eq(n.DsaPublic(false, ds), b.DsaPublic(false, ds)), "ML-DSA-65 public key identical");
            Assert.True(Bin.Eq(n.DsaPublic(true, ds), b.DsaPublic(true, ds)), "ML-DSA-87 public key identical");
        }

        [Test]
        public static void KemCrossProvider()
        {
            IPqProvider n = Native(), b = new BcProvider();
            byte[] seed = Pq.NewKemSeed();
            byte[][] e1 = b.KemEncapsulate(n.KemPublic(seed));
            Assert.True(Bin.Eq(e1[1], n.KemDecapsulate(seed, e1[0])), "BC encapsulates, native decapsulates");
            byte[][] e2 = n.KemEncapsulate(b.KemPublic(seed));
            Assert.True(Bin.Eq(e2[1], b.KemDecapsulate(seed, e2[0])), "native encapsulates, BC decapsulates");
        }

        [Test]
        public static void SignaturesCrossProvider()
        {
            IPqProvider n = Native(), b = new BcProvider();
            byte[] seed = Pq.NewDsaSeed(), data = Bin.Utf8("cross"), ctx = Bin.Utf8("keyway/x");
            foreach (bool root in new bool[] { false, true })
            {
                byte[] pub = n.DsaPublic(root, seed);
                Assert.True(n.DsaVerify(root, pub, data, b.DsaSign(root, seed, data, ctx), ctx), "native verifies BC signature");
                Assert.True(b.DsaVerify(root, pub, data, n.DsaSign(root, seed, data, ctx), ctx), "BC verifies native signature");
                Assert.False(b.DsaVerify(root, pub, data, n.DsaSign(root, seed, data, ctx), Bin.Utf8("keyway/y")), "BC binds the context");
            }
        }

        [Test]
        public static void WholeStackRunsOnBouncyCastleOnly()
        {
            // What a macOS/BSD node does: every PQ operation through BouncyCastle.
            IPqProvider saved = Pq.Provider;
            Pq.Provider = new BcProvider();
            try
            {
                using (SigningKey k = SigningKey.Generate(false))
                using (SealKey s = SealKey.Generate())
                {
                    byte[] sig = k.Sign("t", Bin.Utf8("m"));
                    Assert.True(k.Public.Verify("t", Bin.Utf8("m"), sig), "hybrid signature on BC");
                    byte[] env = SealKey.Seal(s.PublicBlob, Bin.Utf8("secret"), "l");
                    Assert.Equal("secret", Bin.Str(s.Open(env, "l")), "seal/open on BC");
                    // Keys made on BC load and verify on native (key files move between machines).
                    string exported = k.ExportPrivate();
                    Pq.Provider = Native();
                    using (SigningKey again = SigningKey.ImportPrivate(exported))
                        Assert.True(again.Public.Equals(k.Public) && again.Public.Verify("t", Bin.Utf8("m"), sig), "BC key and signature valid on native");
                }
            }
            finally { Pq.Provider = saved; }
        }
    }
}
