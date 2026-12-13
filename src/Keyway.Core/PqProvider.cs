// SPDX-License-Identifier: Apache-2.0
// Post-quantum primitive providers. Private keys are always FIPS seeds (ML-KEM: 64-byte d||z, ML-DSA: 32-byte xi),
// so keys, signatures and ciphertexts are identical whichever provider made them (tested in CryptoInteropTests).
//   native : the OS crypto library through .NET (Windows CNG; Linux OpenSSL >= 3.5)
//   bc     : BouncyCastle (Keyway.Crypto.Bc), for macOS, BSD and Linux with an older OpenSSL
// Choice: KEYWAY_CRYPTO=native|bc, otherwise native when the OS supports it, else bc if it is installed.
using System;
using System.Reflection;
using System.Security.Cryptography;

namespace Keyway.Core
{
    public interface IPqProvider
    {
        string Name { get; }
        byte[] KemPublic(byte[] seed64);                        // ML-KEM-1024 encapsulation key (1568 bytes)
        byte[][] KemEncapsulate(byte[] encapsulationKey);       // { ciphertext (1568), shared secret (32) }
        byte[] KemDecapsulate(byte[] seed64, byte[] ciphertext);
        byte[] DsaPublic(bool root, byte[] seed32);             // ML-DSA-65 (1952) or, for roots, ML-DSA-87 (2592)
        byte[] DsaSign(bool root, byte[] seed32, byte[] data, byte[] context);
        bool DsaVerify(bool root, byte[] publicKey, byte[] data, byte[] signature, byte[] context);
    }

    public static class Pq
    {
        static IPqProvider current;
        static readonly object l = new object();

        public static IPqProvider Provider
        {
            get
            {
                lock (l)
                {
                    if (current == null) current = Choose();
                    return current;
                }
            }
            set { lock (l) current = value; }
        }

        public static bool NativeSupported { get { return MLKem.IsSupported && MLDsa.IsSupported; } }

        static IPqProvider Choose()
        {
            string want = Environment.GetEnvironmentVariable("KEYWAY_CRYPTO");
            if (want == "bc") return Load("bc");
            if (want == "native") return NativeSupported ? new NativePq() : null;
            if (NativeSupported) return new NativePq();
            return Load("bc");
        }

        /// Loads a provider by name; returns null if unavailable.
        public static IPqProvider Load(string name)
        {
            if (name == "native") return NativeSupported ? new NativePq() : null;
            if (name != "bc") return null;
            try
            {
                Assembly a = Assembly.Load(new AssemblyName("Keyway.Crypto.Bc"));
                Type t = a.GetType("Keyway.Crypto.Bc.BcProvider", true);
                return (IPqProvider)Activator.CreateInstance(t);
            }
            catch (Exception) { return null; }
        }

        public static byte[] NewKemSeed() { return RandomNumberGenerator.GetBytes(64); }
        public static byte[] NewDsaSeed() { return RandomNumberGenerator.GetBytes(32); }
    }

    public sealed class NativePq : IPqProvider
    {
        public string Name { get { return "native (" + (OperatingSystem.IsWindows() ? "Windows CNG" : "OpenSSL") + ")"; } }

        static MLDsaAlgorithm Alg(bool root) { return root ? MLDsaAlgorithm.MLDsa87 : MLDsaAlgorithm.MLDsa65; }

        public byte[] KemPublic(byte[] seed64)
        {
            using (MLKem k = MLKem.ImportPrivateSeed(MLKemAlgorithm.MLKem1024, seed64)) return k.ExportEncapsulationKey();
        }

        public byte[][] KemEncapsulate(byte[] ek)
        {
            byte[] ct, ss;
            using (MLKem k = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, ek)) k.Encapsulate(out ct, out ss);
            return new byte[][] { ct, ss };
        }

        public byte[] KemDecapsulate(byte[] seed64, byte[] ct)
        {
            using (MLKem k = MLKem.ImportPrivateSeed(MLKemAlgorithm.MLKem1024, seed64)) return k.Decapsulate(ct);
        }

        public byte[] DsaPublic(bool root, byte[] seed32)
        {
            using (MLDsa k = MLDsa.ImportMLDsaPrivateSeed(Alg(root), seed32)) return k.ExportMLDsaPublicKey();
        }

        public byte[] DsaSign(bool root, byte[] seed32, byte[] data, byte[] ctx)
        {
            using (MLDsa k = MLDsa.ImportMLDsaPrivateSeed(Alg(root), seed32)) return k.SignData(data, ctx);
        }

        public bool DsaVerify(bool root, byte[] pub, byte[] data, byte[] sig, byte[] ctx)
        {
            try { using (MLDsa k = MLDsa.ImportMLDsaPublicKey(Alg(root), pub)) return k.VerifyData(data, sig, ctx); }
            catch (CryptographicException) { return false; }
        }
    }
}
