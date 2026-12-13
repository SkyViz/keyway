// SPDX-License-Identifier: Apache-2.0
// Keyway crypto profile "kw-pq-hybrid-v1" (decisions 0005 + 0006). EXPERIMENTAL, UNAUDITED.
//   Key exchange : ML-KEM-1024 + ECDH P-384 (both secrets fed to HKDF-SHA384 with the transcript)
//   Signatures   : ML-DSA-65 + ECDSA P-384 (both must verify); roots ML-DSA-87 + ECDSA P-384
//   Records      : AES-256-GCM, per-direction keys, counter nonces
// Post-quantum primitives come from Pq.Provider (OS crypto, or BouncyCastle where the OS lacks them); ECDH, ECDSA,
// HKDF and AES-GCM from .NET on every OS. Nothing is hand-rolled.
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json;

namespace Keyway.Core
{
    public static class Suite
    {
        public const string Id = "kw-pq-hybrid-v1";
        public const string SigAlg = "mldsa65-p384";
        public const string RootSigAlg = "mldsa87-p384";

        public static bool PlatformSupported()
        {
            return Pq.Provider != null;
        }

        public static void RequireSupported()
        {
            if (!PlatformSupported())
                throw new UserFacingException("This system has no post-quantum crypto support (ML-KEM / ML-DSA).",
                    "Use a Keyway package that includes Keyway.Crypto.Bc.dll (all official packages do), or run on Windows 11 24H2+ / Linux with OpenSSL 3.5+. Keyway never falls back to classical-only crypto.");
        }
    }

    /// P-384 public points are carried as uncompressed SEC1 points (0x04 || X || Y, 97 bytes).
    internal static class P384
    {
        public static byte[] Encode(ECParameters p) { return Bin.Concat(new byte[] { 4 }, p.Q.X, p.Q.Y); }

        public static ECParameters Decode(byte[] pt)
        {
            if (pt == null || pt.Length != 97 || pt[0] != 4) throw new ProtocolException("bad P-384 point");
            ECParameters p = new ECParameters();
            p.Curve = ECCurve.NamedCurves.nistP384;
            ECPoint q = new ECPoint();
            q.X = Bin.Slice(pt, 1, 48);
            q.Y = Bin.Slice(pt, 49, 48);
            p.Q = q;
            return p;
        }
    }

    /// Public half of a hybrid signing key.
    public sealed class PublicKey
    {
        public string Alg { get; private set; }
        public byte[] MlDsa { get; private set; }
        public byte[] Ec { get; private set; }

        public PublicKey(string alg, byte[] mldsa, byte[] ec)
        {
            if (alg != Suite.SigAlg && alg != Suite.RootSigAlg) throw new ProtocolException("unsupported signature algorithm " + alg);
            int expected = alg == Suite.SigAlg ? 1952 : 2592;
            if (mldsa == null || mldsa.Length != expected) throw new ProtocolException("bad ML-DSA public key length");
            P384.Decode(ec);
            Alg = alg; MlDsa = mldsa; Ec = ec;
        }

        bool IsRoot { get { return Alg == Suite.RootSigAlg; } }

        public string Encode() { return "kwpk1." + Alg + "." + Bin.B64Url(MlDsa) + "." + Bin.B64Url(Ec); }

        public static PublicKey Parse(string s)
        {
            if (s == null) throw new ProtocolException("missing public key");
            string[] p = s.Split('.');
            if (p.Length != 4 || p[0] != "kwpk1") throw new ProtocolException("not a Keyway public key");
            return new PublicKey(p[1], Bin.FromB64Url(p[2]), Bin.FromB64Url(p[3]));
        }

        /// Short, stable identifier people can compare ("kw1:..."). Pinned by clients (F51).
        public string Fingerprint
        {
            get { return "kw1:" + Bin.B64Url(Bin.Slice(Bin.Sha384(Bin.Lp(Bin.Utf8(Alg), MlDsa, Ec)), 0, 24)); }
        }

        public bool Verify(string context, byte[] data, byte[] signature)
        {
            if (signature == null || signature.Length < 8) return false;
            byte[] ml, ec;
            try
            {
                uint l1 = Bin.ReadU32(signature, 0);
                if (l1 > 8192 || 4 + l1 + 4 > signature.Length) return false;
                ml = Bin.Slice(signature, 4, (int)l1);
                uint l2 = Bin.ReadU32(signature, 4 + (int)l1);
                if (8 + l1 + l2 != signature.Length) return false;
                ec = Bin.Slice(signature, 8 + (int)l1, (int)l2);
            }
            catch (ProtocolException) { return false; }
            byte[] ctx = Bin.Utf8("keyway/" + context);
            bool okMl, okEc;
            Suite.RequireSupported();
            okMl = Pq.Provider.DsaVerify(IsRoot, MlDsa, data, ml, ctx);
            try
            {
                using (ECDsa e = ECDsa.Create(P384.Decode(Ec)))
                    okEc = e.VerifyData(Bin.Lp(ctx, data), ec, HashAlgorithmName.SHA384);
            }
            catch (CryptographicException) { okEc = false; }
            return okMl & okEc;   // hybrid means AND
        }

        public override bool Equals(object o) { PublicKey k = o as PublicKey; return k != null && k.Encode() == Encode(); }
        public override int GetHashCode() { return Encode().GetHashCode(); }
    }

    /// Hybrid signing key: ML-DSA (65 or 87) + ECDSA P-384.
    public sealed class SigningKey : IDisposable
    {
        byte[] mlSeed; ECDsa ec;
        public string Alg { get; private set; }
        public PublicKey Public { get; private set; }
        bool IsRoot { get { return Alg == Suite.RootSigAlg; } }

        SigningKey(string alg, byte[] mlSeed, ECDsa ec)
        {
            Suite.RequireSupported();
            if (mlSeed == null || mlSeed.Length != 32) throw new ProtocolException("bad ML-DSA seed");
            Alg = alg; this.mlSeed = mlSeed; this.ec = ec;
            Public = new PublicKey(alg, Pq.Provider.DsaPublic(IsRoot, mlSeed), P384.Encode(ec.ExportParameters(false)));
        }

        public static SigningKey Generate(bool root)
        {
            Suite.RequireSupported();
            string alg = root ? Suite.RootSigAlg : Suite.SigAlg;
            return new SigningKey(alg, Pq.NewDsaSeed(), ECDsa.Create(ECCurve.NamedCurves.nistP384));
        }

        public byte[] Sign(string context, byte[] data)
        {
            byte[] ctx = Bin.Utf8("keyway/" + context);
            byte[] a = Pq.Provider.DsaSign(IsRoot, mlSeed, data, ctx);
            byte[] b = ec.SignData(Bin.Lp(ctx, data), HashAlgorithmName.SHA384);
            return Bin.Lp(a, b);
        }

        /// Private key material as JSON (seed form). Callers store it encrypted (KeyFile).
        public string ExportPrivate()
        {
            ECParameters p = ec.ExportParameters(true);
            Dictionary<string, string> d = new Dictionary<string, string>();
            d["alg"] = Alg;
            d["mldsaSeed"] = Bin.B64Url(mlSeed);
            d["ecD"] = Bin.B64Url(p.D);
            d["ecPub"] = Bin.B64Url(P384.Encode(p));
            return JsonSerializer.Serialize(d);
        }

        public static SigningKey ImportPrivate(string json)
        {
            Dictionary<string, string> d = JsonSerializer.Deserialize<Dictionary<string, string>>(json);
            string alg = d["alg"];
            if (alg != Suite.SigAlg && alg != Suite.RootSigAlg) throw new ProtocolException("unsupported key algorithm " + alg);
            ECParameters p = P384.Decode(Bin.FromB64Url(d["ecPub"]));
            p.D = Bin.FromB64Url(d["ecD"]);
            return new SigningKey(alg, Bin.FromB64Url(d["mldsaSeed"]), ECDsa.Create(p));
        }

        public void Dispose() { CryptographicOperations.ZeroMemory(mlSeed); ec.Dispose(); }
    }

    /// Hybrid key encapsulation: ML-KEM-1024 + ECDH P-384.
    public sealed class KemInitiator : IDisposable
    {
        byte[] kemSeed; ECDiffieHellman dh;
        public byte[] PublicBlob { get; private set; }

        public KemInitiator()
        {
            Suite.RequireSupported();
            kemSeed = Pq.NewKemSeed();
            dh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
            PublicBlob = Bin.Lp(Pq.Provider.KemPublic(kemSeed), P384.Encode(dh.ExportParameters(false)));
        }

        /// Returns the combined secret (ML-KEM secret || ECDH secret); the caller runs it through HKDF with the transcript.
        public byte[] Decapsulate(byte[] responseBlob)
        {
            byte[][] f = Wire.SplitLp(responseBlob, 2, 4096);
            if (f[0].Length != 1568) throw new ProtocolException("bad ML-KEM ciphertext length");
            byte[] ssKem = Pq.Provider.KemDecapsulate(kemSeed, f[0]);
            byte[] ssDh;
            using (ECDiffieHellman peer = ECDiffieHellman.Create(P384.Decode(f[1])))
                ssDh = dh.DeriveRawSecretAgreement(peer.PublicKey);
            return Bin.Concat(ssKem, ssDh);
        }

        public void Dispose() { CryptographicOperations.ZeroMemory(kemSeed); dh.Dispose(); }
    }

    public static class KemResponder
    {
        /// Encapsulates to the initiator's public blob. Returns (responseBlob, combinedSecret).
        public static byte[][] Encapsulate(byte[] initiatorBlob)
        {
            Suite.RequireSupported();
            byte[][] f = Wire.SplitLp(initiatorBlob, 2, 4096);
            if (f[0].Length != 1568) throw new ProtocolException("bad ML-KEM encapsulation key length");
            byte[] ct, ssKem, ssDh, myPub;
            byte[][] enc = Pq.Provider.KemEncapsulate(f[0]);
            ct = enc[0]; ssKem = enc[1];
            using (ECDiffieHellman mine = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384))
            using (ECDiffieHellman peer = ECDiffieHellman.Create(P384.Decode(f[1])))
            {
                ssDh = mine.DeriveRawSecretAgreement(peer.PublicKey);
                myPub = P384.Encode(mine.ExportParameters(false));
            }
            return new byte[][] { Bin.Lp(ct, myPub), Bin.Concat(ssKem, ssDh) };
        }
    }

    /// Static KEM key for encrypting data at rest to a node (credentials, recordings, backups).
    public sealed class SealKey : IDisposable
    {
        byte[] kemSeed; ECDiffieHellman dh;

        SealKey(byte[] seed, ECDiffieHellman d)
        {
            Suite.RequireSupported();
            if (seed == null || seed.Length != 64) throw new ProtocolException("bad ML-KEM seed");
            kemSeed = seed; dh = d;
        }

        public static SealKey Generate()
        {
            Suite.RequireSupported();
            return new SealKey(Pq.NewKemSeed(), ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384));
        }

        public byte[] PublicBlob { get { return Bin.Lp(Pq.Provider.KemPublic(kemSeed), P384.Encode(dh.ExportParameters(false))); } }

        public string ExportPrivate()
        {
            ECParameters p = dh.ExportParameters(true);
            Dictionary<string, string> d = new Dictionary<string, string>();
            d["kemSeed"] = Bin.B64Url(kemSeed);
            d["ecD"] = Bin.B64Url(p.D);
            d["ecPub"] = Bin.B64Url(P384.Encode(p));
            return JsonSerializer.Serialize(d);
        }

        public static SealKey ImportPrivate(string json)
        {
            Dictionary<string, string> d = JsonSerializer.Deserialize<Dictionary<string, string>>(json);
            ECParameters p = P384.Decode(Bin.FromB64Url(d["ecPub"]));
            p.D = Bin.FromB64Url(d["ecD"]);
            return new SealKey(Bin.FromB64Url(d["kemSeed"]), ECDiffieHellman.Create(p));
        }

        /// Encrypts to a recipient's public blob: hybrid KEM -> HKDF -> AES-256-GCM. Output: "kws1" envelope.
        public static byte[] Seal(byte[] recipientBlob, byte[] plaintext, string label)
        {
            byte[][] r = KemResponder.Encapsulate(recipientBlob);
            byte[] key = HKDF.DeriveKey(HashAlgorithmName.SHA384, r[1], 32, Bin.Sha384(recipientBlob), Bin.Utf8("keyway seal " + label));
            byte[] nonce = Bin.Random(12);
            byte[] ct = new byte[plaintext.Length]; byte[] tag = new byte[16];
            using (AesGcm g = new AesGcm(key, 16)) g.Encrypt(nonce, plaintext, ct, tag, Bin.Utf8(label));
            CryptographicOperations.ZeroMemory(key);
            return Bin.Concat(Bin.Utf8("kws1"), Bin.Lp(r[0], nonce, ct, tag));
        }

        public byte[] Open(byte[] envelope, string label)
        {
            if (envelope.Length < 4 || Bin.Str(Bin.Slice(envelope, 0, 4)) != "kws1") throw new ProtocolException("not a sealed envelope");
            byte[][] f = Wire.SplitLp(Bin.Slice(envelope, 4, envelope.Length - 4), 4, 64 * 1024 * 1024);
            byte[][] split = Wire.SplitLp(f[0], 2, 4096);
            if (split[0].Length != 1568) throw new ProtocolException("bad ciphertext");
            byte[] ssKem = Pq.Provider.KemDecapsulate(kemSeed, split[0]);
            byte[] ssDh;
            using (ECDiffieHellman peer = ECDiffieHellman.Create(P384.Decode(split[1])))
                ssDh = dh.DeriveRawSecretAgreement(peer.PublicKey);
            byte[] key = HKDF.DeriveKey(HashAlgorithmName.SHA384, Bin.Concat(ssKem, ssDh), 32, Bin.Sha384(PublicBlob), Bin.Utf8("keyway seal " + label));
            byte[] pt = new byte[f[2].Length];
            try
            {
                using (AesGcm g = new AesGcm(key, 16)) g.Decrypt(f[1], f[2], f[3], pt, Bin.Utf8(label));
            }
            catch (CryptographicException) { throw new ProtocolException("sealed data failed authentication"); }
            finally { CryptographicOperations.ZeroMemory(key); }
            return pt;
        }

        public void Dispose() { CryptographicOperations.ZeroMemory(kemSeed); dh.Dispose(); }
    }

    /// AES-256-GCM with a counter nonce for one direction of a channel. Rekeys every RekeyInterval records.
    public sealed class RecordCipher : IDisposable
    {
        public const ulong RekeyInterval = 1UL << 16;
        byte[] key, iv; ulong seq; AesGcm gcm;

        public RecordCipher(byte[] key, byte[] iv) { this.key = key; this.iv = iv; gcm = new AesGcm(key, 16); }

        byte[] Nonce()
        {
            byte[] n = (byte[])iv.Clone();
            byte[] s = Bin.U64(seq);
            for (int i = 0; i < 8; i++) n[4 + i] ^= s[i];
            return n;
        }

        void Advance()
        {
            seq++;
            if (seq % RekeyInterval == 0)
            {
                byte[] nk = HKDF.DeriveKey(HashAlgorithmName.SHA384, key, 32, Bin.U64(seq), Bin.Utf8("kwp1 rekey"));
                CryptographicOperations.ZeroMemory(key);
                key = nk; gcm.Dispose(); gcm = new AesGcm(key, 16);
            }
        }

        public byte[] Seal(byte[] plaintext)
        {
            byte[] ct = new byte[plaintext.Length + 16];
            byte[] body = new byte[plaintext.Length]; byte[] tag = new byte[16];
            gcm.Encrypt(Nonce(), plaintext, body, tag, Bin.U64(seq));
            Buffer.BlockCopy(body, 0, ct, 0, body.Length);
            Buffer.BlockCopy(tag, 0, ct, body.Length, 16);
            Advance();
            return ct;
        }

        public byte[] Open(byte[] record)
        {
            if (record.Length < 16) throw new ProtocolException("record too short");
            byte[] body = Bin.Slice(record, 0, record.Length - 16);
            byte[] tag = Bin.Slice(record, record.Length - 16, 16);
            byte[] pt = new byte[body.Length];
            try { gcm.Decrypt(Nonce(), body, tag, pt, Bin.U64(seq)); }
            catch (CryptographicException) { throw new ProtocolException("record failed authentication (tampered or out of order)"); }
            Advance();
            return pt;
        }

        public void Dispose() { gcm.Dispose(); CryptographicOperations.ZeroMemory(key); }
    }
}
