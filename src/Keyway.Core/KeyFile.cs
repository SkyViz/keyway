// SPDX-License-Identifier: Apache-2.0
// Private keys at rest. On Windows they are encrypted with DPAPI for the current user (no plaintext key files);
// elsewhere the file is created with mode 0600. Never logged, never sent anywhere.
using System;
using System.IO;
using System.Runtime.InteropServices;

namespace Keyway.Core
{
    public static class KeyFile
    {
        const string DpapiPrefix = "kwkey-dpapi1:";
        const string DpapiMachinePrefix = "kwkey-dpapim1:";
        const string PlainPrefix = "kwkey-file1:";

        /// Set for machine-wide installs (services). Windows: DPAPI machine scope, and the folder is limited to SYSTEM and
        /// Administrators (Os.CreateMachineDir). Unix: same 0600 files, owned by root in a 0700 folder.
        public static bool MachineScope;

        [StructLayout(LayoutKind.Sequential)]
        struct DATA_BLOB { public int cbData; public IntPtr pbData; }

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool CryptProtectData(ref DATA_BLOB pDataIn, string szDataDescr, IntPtr pOptionalEntropy, IntPtr pvReserved, IntPtr pPromptStruct, int dwFlags, ref DATA_BLOB pDataOut);

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool CryptUnprotectData(ref DATA_BLOB pDataIn, IntPtr ppszDataDescr, IntPtr pOptionalEntropy, IntPtr pvReserved, IntPtr pPromptStruct, int dwFlags, ref DATA_BLOB pDataOut);

        [DllImport("kernel32.dll")]
        static extern IntPtr LocalFree(IntPtr h);

        static byte[] Dpapi(byte[] data, bool protect) { return Dpapi(data, protect, false); }

        static byte[] Dpapi(byte[] data, bool protect, bool machine)
        {
            DATA_BLOB inp = new DATA_BLOB(), outp = new DATA_BLOB();
            inp.cbData = data.Length;
            inp.pbData = Marshal.AllocHGlobal(data.Length);
            try
            {
                Marshal.Copy(data, 0, inp.pbData, data.Length);
                bool ok = protect
                    ? CryptProtectData(ref inp, "keyway key", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, machine ? 5 : 1, ref outp)
                    : CryptUnprotectData(ref inp, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1, ref outp);
                if (!ok) throw new UserFacingException("Could not " + (protect ? "protect" : "unlock") + " a key file (DPAPI error " + Marshal.GetLastWin32Error() + ").",
                    "Key files can only be opened by the Windows account that created them.");
                byte[] r = new byte[outp.cbData];
                Marshal.Copy(outp.pbData, r, 0, outp.cbData);
                return r;
            }
            finally
            {
                Marshal.FreeHGlobal(inp.pbData);
                if (outp.pbData != IntPtr.Zero) LocalFree(outp.pbData);
            }
        }

        public static void Write(string path, string secretJson)
        {
            string body;
            if (OperatingSystem.IsWindows() && MachineScope) body = DpapiMachinePrefix + Convert.ToBase64String(Dpapi(Bin.Utf8(secretJson), true, true));
            else if (OperatingSystem.IsWindows()) body = DpapiPrefix + Convert.ToBase64String(Dpapi(Bin.Utf8(secretJson), true));
            else body = PlainPrefix + Convert.ToBase64String(Bin.Utf8(secretJson));
            Files.WriteAtomicText(path, body);   // 0600 on Unix from creation (Os.CreatePrivateFile)
        }

        public static string Read(string path)
        {
            if (!File.Exists(path)) throw new UserFacingException("Key file not found: " + path, "Run the matching `init` or `enroll` command first.");
            string body = File.ReadAllText(path).Trim();
            if (body.StartsWith(DpapiMachinePrefix)) return Bin.Str(Dpapi(Convert.FromBase64String(body.Substring(DpapiMachinePrefix.Length)), false));
            if (body.StartsWith(DpapiPrefix)) return Bin.Str(Dpapi(Convert.FromBase64String(body.Substring(DpapiPrefix.Length)), false));
            if (body.StartsWith(PlainPrefix)) return Bin.Str(Convert.FromBase64String(body.Substring(PlainPrefix.Length)));
            throw new UserFacingException("Unrecognized key file format: " + path, "");
        }

        public static SigningKey LoadSigning(string path) { return SigningKey.ImportPrivate(Read(path)); }
        public static void SaveSigning(string path, SigningKey k) { Write(path, k.ExportPrivate()); }
    }
}
