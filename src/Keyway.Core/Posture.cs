// SPDX-License-Identifier: Apache-2.0
// A9 / F16 device posture. The device reports facts about itself; a rule can require some of them. The facts are
// SELF-REPORTED: a device under someone else's control can lie. Posture stops honest mistakes (encryption off,
// firewall off, old OS), not a determined attacker. Unknown facts fail closed.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Keyway.Core
{
    public sealed class PostureFacts
    {
        public string Os;              // windows | linux | macos | freebsd | ...
        public string OsVersion;       // e.g. 10.0.26300, 6.8.0, 14.5
        public bool? DiskEncrypted;    // null = unknown
        public bool? Firewall;
        public bool? ScreenLock;
        public long At;                // unix seconds when the device reported

        public JsonObject ToJson()
        {
            JsonObject o = new JsonObject();
            o["os"] = Os; o["osVersion"] = OsVersion; o["at"] = At;
            if (DiskEncrypted.HasValue) o["diskEncrypted"] = DiskEncrypted.Value;
            if (Firewall.HasValue) o["firewall"] = Firewall.Value;
            if (ScreenLock.HasValue) o["screenLock"] = ScreenLock.Value;
            return o;
        }

        public static PostureFacts FromJson(JsonObject o)
        {
            if (o == null) return null;
            PostureFacts f = new PostureFacts();
            f.Os = Str(o, "os"); f.OsVersion = Str(o, "osVersion");
            f.DiskEncrypted = Bool(o, "diskEncrypted"); f.Firewall = Bool(o, "firewall"); f.ScreenLock = Bool(o, "screenLock");
            long at; f.At = long.TryParse(Str(o, "at") ?? "0", out at) ? at : 0;
            if (f.Os != null && (f.Os.Length > 16 || !Regex.IsMatch(f.Os, "^[a-z]+$"))) f.Os = null;
            if (f.OsVersion != null && (f.OsVersion.Length > 32 || !Regex.IsMatch(f.OsVersion, "^[0-9][0-9.]*$"))) f.OsVersion = null;
            return f;
        }

        static string Str(JsonObject o, string k) { JsonNode n = o[k]; return n == null ? null : n.ToString(); }
        static bool? Bool(JsonObject o, string k) { JsonNode n = o[k]; if (n == null) return null; string s = n.ToString(); return s == "true" ? true : s == "false" ? (bool?)false : null; }
    }

    public sealed class PostureRequirement
    {
        /// Minimum OS version per OS, e.g. { "windows": "10.0.22000", "linux": "5.15", "macos": "13.0" }.
        /// An OS not listed is refused when minOs is given.
        public Dictionary<string, string> MinOs { get; set; }
        public bool DiskEncrypted { get; set; }
        public bool Firewall { get; set; }
        public bool ScreenLock { get; set; }
        /// The report must be at most this old (default 60 minutes).
        public int MaxAgeMinutes { get; set; }

        public List<string> Validate()
        {
            List<string> e = new List<string>();
            if (MaxAgeMinutes < 0 || MaxAgeMinutes > 7 * 24 * 60) e.Add("maxAgeMinutes must be 0 (default 60) to 10080");
            if (MinOs != null)
                foreach (KeyValuePair<string, string> kv in MinOs)
                {
                    if (!Regex.IsMatch(kv.Key ?? "", "^[a-z]{2,16}$")) e.Add("minOs keys are OS names like windows, linux, macos");
                    if (!Regex.IsMatch(kv.Value ?? "", "^[0-9]+(\\.[0-9]+){0,3}$")) e.Add("minOs." + kv.Key + " must be a version like 10.0.22000");
                }
            if (MinOs == null && !DiskEncrypted && !Firewall && !ScreenLock) e.Add("require at least one of minOs, diskEncrypted, firewall, screenLock");
            return e;
        }

        /// null = compliant; otherwise a plain reason naming the failed check.
        public string Check(PostureFacts f, long now)
        {
            int maxAge = MaxAgeMinutes > 0 ? MaxAgeMinutes : 60;
            if (f == null || f.At == 0) return "this device has not reported its posture yet";
            if (now - f.At > maxAge * 60L) return "the posture report is older than " + maxAge + " minutes";
            if (MinOs != null)
            {
                string min;
                if (f.Os == null || f.OsVersion == null) return "the OS version is unknown";
                if (!MinOs.TryGetValue(f.Os, out min)) return f.Os + " is not an allowed OS for this rule (allowed: " + string.Join(", ", MinOs.Keys) + ")";
                if (CompareVersions(f.OsVersion, min) < 0) return f.Os + " " + f.OsVersion + " is older than the required " + min + "; update the OS";
            }
            if (DiskEncrypted && f.DiskEncrypted != true)
                return f.DiskEncrypted == false ? "disk encryption is off on this device (" + EncName(f.Os) + "); turn it on" : "disk encryption could not be checked on this device";
            if (Firewall && f.Firewall != true)
                return f.Firewall == false ? "the firewall is off on this device; turn it on" : "the firewall state could not be checked on this device" + NotReadable(f.Os);
            if (ScreenLock && f.ScreenLock != true)
                return f.ScreenLock == false ? "the screen lock (password on wake) is off; turn it on" : "the screen lock could not be checked on this device" + NotReadable(f.Os);
            return null;
        }

        // Linux reports firewall and screen lock as unknown on purpose (ufw/nft state needs root; screen lockers vary),
        // so a rule that requires them always refuses Linux devices. Say so, so nobody hunts for a setting to change.
        static string NotReadable(string os) { return os == "linux" ? " (Keyway cannot read this on Linux, so a rule that requires it refuses Linux devices)" : ""; }

        static string EncName(string os) { return os == "windows" ? "BitLocker" : os == "macos" ? "FileVault" : os == "linux" ? "LUKS" : "full-disk encryption"; }

        public static int CompareVersions(string a, string b)
        {
            string[] x = a.Split('.'), y = b.Split('.');
            for (int i = 0; i < Math.Max(x.Length, y.Length); i++)
            {
                long u = 0, v = 0;
                if (i < x.Length) long.TryParse(x[i], out u);
                if (i < y.Length) long.TryParse(y[i], out v);
                if (u != v) return u < v ? -1 : 1;
            }
            return 0;
        }
    }

    /// Collects posture facts on this device. Each probe is best-effort and returns null (unknown) on any error, so a
    /// rule that needs it fails closed. `Run` is replaceable for tests.
    public static class PostureCollector
    {
        public static Func<string, string, string> Run = RunReal;   // (file, args) -> stdout or null
        public static Func<string, string> ReadFile = delegate (string p) { try { return File.Exists(p) ? File.ReadAllText(p) : null; } catch (Exception) { return null; } };

        static string RunReal(string file, string args)
        {
            try
            {
                ProcessStartInfo si = new ProcessStartInfo(file, args);
                si.RedirectStandardOutput = true; si.RedirectStandardError = true; si.UseShellExecute = false; si.CreateNoWindow = true;
                using (Process p = Process.Start(si))
                {
                    string o = p.StandardOutput.ReadToEnd();
                    if (!p.WaitForExit(15000)) { try { p.Kill(); } catch (Exception) { } return null; }
                    return o;
                }
            }
            catch (Exception) { return null; }
        }

        public static PostureFacts Collect(string os)
        {
            PostureFacts f = new PostureFacts();
            f.Os = os; f.At = Clock.Unix();
            Version v = Environment.OSVersion.Version;
            f.OsVersion = v.Build >= 0 ? v.Major + "." + v.Minor + "." + v.Build : v.Major + "." + v.Minor;
            if (os == "windows")
            {
                // BitLocker on the system drive, readable without admin rights through the shell property.
                string bl = Run("powershell", "-NoProfile -NonInteractive -Command \"(New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\\').Self.ExtendedProperty('System.Volume.BitLockerProtection')\"");
                f.DiskEncrypted = ParseBitLocker(bl);
                f.Firewall = ParseNetshFirewall(Run("netsh", "advfirewall show allprofiles state"));
                f.ScreenLock = ParseWindowsScreenLock(Run("reg", "query \"HKCU\\Control Panel\\Desktop\" /v ScreenSaverIsSecure"));
            }
            else if (os == "linux")
            {
                f.OsVersion = KernelVersion(ReadFile("/proc/sys/kernel/osrelease")) ?? f.OsVersion;
                f.DiskEncrypted = ParseLsblkCrypt(Run("lsblk", "-rno TYPE,MOUNTPOINT"));
                f.Firewall = null;   // ufw/nft state needs root on most distributions: unknown
                f.ScreenLock = null;
            }
            else if (os == "macos")
            {
                string sw = Run("sw_vers", "-productVersion");
                if (sw != null && Regex.IsMatch(sw.Trim(), "^[0-9.]+$")) f.OsVersion = sw.Trim();
                string fv = Run("fdesetup", "isactive");
                f.DiskEncrypted = fv == null ? (bool?)null : fv.Trim() == "true";
                string fw = Run("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate");
                f.Firewall = fw == null ? (bool?)null : fw.Contains("enabled") ? true : fw.Contains("disabled") ? false : (bool?)null;
            }
            return f;
        }

        // 1 = on, 3 = on and locked (encrypted); 2 = off; 0/empty = not applicable/unknown.
        public static bool? ParseBitLocker(string s)
        {
            if (s == null) return null;
            s = s.Trim();
            if (s == "1" || s == "3" || s == "5") return true;
            if (s == "2") return false;
            return null;
        }

        public static bool? ParseNetshFirewall(string s)
        {
            if (s == null) return null;
            MatchCollection m = Regex.Matches(s, "State\\s+(ON|OFF)", RegexOptions.IgnoreCase);
            if (m.Count == 0) return null;
            foreach (Match x in m) if (x.Groups[1].Value.ToUpperInvariant() != "ON") return false;   // every profile must be on
            return true;
        }

        public static bool? ParseWindowsScreenLock(string s)
        {
            if (s == null) return null;
            Match m = Regex.Match(s, "ScreenSaverIsSecure\\s+REG_SZ\\s+(\\d)");
            if (!m.Success) return null;
            return m.Groups[1].Value == "1";
        }

        public static bool? ParseLsblkCrypt(string s)
        {
            if (s == null) return null;
            bool anyCrypt = s.Split('\n').Any(l => l.Trim().StartsWith("crypt"));
            foreach (string line in s.Split('\n'))
            {
                string[] p = line.Trim().Split(' ');
                if (p.Length < 2 || p[1] != "/") continue;
                if (p[0] == "crypt") return true;
                if (p[0] == "lvm") return anyCrypt ? true : (bool?)null;   // LVM inside LUKS is common; LVM alone: unknown
                return anyCrypt ? (bool?)null : false;                      // a plain partition with no crypt device anywhere
            }
            return null;
        }

        public static string KernelVersion(string s)
        {
            if (s == null) return null;
            Match m = Regex.Match(s, "^(\\d+\\.\\d+(\\.\\d+)?)");
            return m.Success ? m.Groups[1].Value : null;
        }
    }
}
