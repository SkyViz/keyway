// SPDX-License-Identifier: Apache-2.0
// BouncyCastle-backed ML-KEM-1024 / ML-DSA-65/87 for systems whose OS crypto lacks them (macOS, BSD, Linux with
// OpenSSL < 3.5). Same seeds and encodings as the native provider (FIPS 203/204), checked by CryptoInteropTests.
using System;
using Keyway.Core;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace Keyway.Crypto.Bc
{
    public sealed class BcProvider : IPqProvider
    {
        readonly SecureRandom rng = new SecureRandom();
        public string Name { get { return "BouncyCastle"; } }

        static MLDsaParameters P(bool root) { return root ? MLDsaParameters.ml_dsa_87 : MLDsaParameters.ml_dsa_65; }

        public byte[] KemPublic(byte[] seed64)
        {
            return MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_1024, seed64).GetPublicKeyEncoded();
        }

        public byte[][] KemEncapsulate(byte[] ek)
        {
            MLKemPublicKeyParameters pub = MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, ek);
            MLKemEncapsulator e = new MLKemEncapsulator(MLKemParameters.ml_kem_1024);
            e.Init(new ParametersWithRandom(pub, rng));
            byte[] ct = new byte[e.EncapsulationLength], ss = new byte[e.SecretLength];
            e.Encapsulate(ct, 0, ct.Length, ss, 0, ss.Length);
            return new byte[][] { ct, ss };
        }

        public byte[] KemDecapsulate(byte[] seed64, byte[] ct)
        {
            MLKemDecapsulator d = new MLKemDecapsulator(MLKemParameters.ml_kem_1024);
            d.Init(MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_1024, seed64));
            byte[] ss = new byte[d.SecretLength];
            d.Decapsulate(ct, 0, ct.Length, ss, 0, ss.Length);
            return ss;
        }

        public byte[] DsaPublic(bool root, byte[] seed32)
        {
            return MLDsaPrivateKeyParameters.FromSeed(P(root), seed32).GetPublicKeyEncoded();
        }

        public byte[] DsaSign(bool root, byte[] seed32, byte[] data, byte[] ctx)
        {
            MLDsaSigner s = new MLDsaSigner(P(root), false);   // hedged (randomized), like the native provider
            s.Init(true, new ParametersWithContext(new ParametersWithRandom(MLDsaPrivateKeyParameters.FromSeed(P(root), seed32), rng), ctx));
            s.BlockUpdate(data, 0, data.Length);
            return s.GenerateSignature();
        }

        public bool DsaVerify(bool root, byte[] pub, byte[] data, byte[] sig, byte[] ctx)
        {
            try
            {
                MLDsaSigner s = new MLDsaSigner(P(root), false);
                s.Init(false, new ParametersWithContext(MLDsaPublicKeyParameters.FromEncoding(P(root), pub), ctx));
                s.BlockUpdate(data, 0, data.Length);
                return s.VerifySignature(sig);
            }
            catch (Exception) { return false; }
        }
    }
}
