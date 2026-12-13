// SPDX-License-Identifier: Apache-2.0
// Operating-system differences in one place: OS family, private files/folders, and starting the local viewer
// (RDP, VNC, browser) on Windows, macOS, Linux and the BSDs.
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

namespace Keyway.Core
{
    public static class Os
    {
        /// windows | macos | linux | freebsd | openbsd | netbsd | illumos | unix
        public static string Family
        {
            get
            {
                if (OperatingSystem.IsWindows()) return "windows";
                if (OperatingSystem.IsMacOS()) return "macos";
                if (OperatingSystem.IsLinux()) return "linux";
                if (OperatingSystem.IsFreeBSD()) return "freebsd";
                string d = RuntimeInformation.OSDescription.ToLowerInvariant();
                if (d.Contains("openbsd")) return "openbsd";
                if (d.Contains("netbsd")) return "netbsd";
                if (d.Contains("illumos") || d.Contains("sunos") || d.Contains("solaris")) return "illumos";
                return "unix";
            }
        }

        public static bool IsUnix { get { return !OperatingSystem.IsWindows(); } }

        /// How to run this program again from a config file: the native launcher of a packaged install, or "dotnet x.dll".
        public static string SelfCommand(string dllName)
        {
            string p = Environment.ProcessPath ?? "dotnet";
            string n = Path.GetFileNameWithoutExtension(p).ToLowerInvariant();
            if (n == "dotnet") return Quote(p) + " " + Quote(Path.Combine(AppContext.BaseDirectory, dllName));
            return Quote(p);
        }

        public static string Quote(string s) { return s.IndexOf(' ') >= 0 ? "\"" + s + "\"" : s; }

        const UnixFileMode Private = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        const UnixFileMode PrivateDir = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

        /// Creates a folder only the current user can open (0700 on Unix; Windows inherits the profile ACL).
        public static void CreatePrivateDir(string dir)
        {
            if (Directory.Exists(dir)) return;
            if (!OperatingSystem.IsWindows()) Directory.CreateDirectory(dir, PrivateDir);
            else Directory.CreateDirectory(dir);
        }

        /// Machine-wide state folder for services: C:\ProgramData\Keyway\x, /Library/Application Support/Keyway/x,
        /// /var/db/keyway/x on the BSDs, /var/lib/keyway/x elsewhere.
        public static string MachineDir(string program)
        {
            string p = program.StartsWith("keyway-") ? program.Substring(7) : program == "keyway" ? "client" : program;
            if (OperatingSystem.IsWindows())
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Keyway", p);
            if (OperatingSystem.IsMacOS()) return Path.Combine("/Library/Application Support/Keyway", p);
            string f = Family;
            if (f == "freebsd" || f == "openbsd" || f == "netbsd") return Path.Combine("/var/db/keyway", p);
            return Path.Combine("/var/lib/keyway", p);
        }

        /// Creates a machine-wide folder and limits it to the service account: on Windows SYSTEM and Administrators only
        /// (inheritance removed, set by SID so it works in every language); on Unix 0700 owned by the caller (root).
        public static void CreateMachineDir(string dir)
        {
            if (!OperatingSystem.IsWindows()) { CreatePrivateDir(dir); return; }
            Directory.CreateDirectory(dir);
            ProcessStartInfo p = new ProcessStartInfo("icacls.exe");
            foreach (string a in new string[] { dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F" })
                p.ArgumentList.Add(a);
            p.UseShellExecute = false; p.RedirectStandardOutput = true; p.RedirectStandardError = true;
            using (Process x = Process.Start(p))
            {
                string err = x.StandardError.ReadToEnd(); x.StandardOutput.ReadToEnd(); x.WaitForExit();
                if (x.ExitCode != 0)
                    throw new UserFacingException("Could not restrict " + dir + " to SYSTEM and Administrators: " + err.Trim(),
                        "Run this from an elevated (Run as administrator) prompt.");
            }
        }

        /// True when running as root (Unix) or elevated (Windows).
        public static bool IsAdmin
        {
            get
            {
                if (!OperatingSystem.IsWindows()) return Environment.UserName == "root";   // .NET resolves the effective uid
                try
                {
                    using (System.Security.Principal.WindowsIdentity id = System.Security.Principal.WindowsIdentity.GetCurrent())
                        return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
                }
                catch (Exception) { return false; }
            }
        }

        /// Opens a new file for writing that is 0600 from the moment it exists (no window where others can read it).
        public static FileStream CreatePrivateFile(string path)
        {
            FileStreamOptions o = new FileStreamOptions();
            o.Mode = FileMode.CreateNew; o.Access = FileAccess.Write; o.Share = FileShare.None;
            if (!OperatingSystem.IsWindows()) o.UnixCreateMode = Private;
            return new FileStream(path, o);
        }

        static bool Start(string file, string args, bool shell)
        {
            try
            {
                ProcessStartInfo p = new ProcessStartInfo(file, args);
                p.UseShellExecute = shell;
                Process.Start(p);
                return true;
            }
            catch (Exception) { return false; }
        }

        static bool StartFirst(string[][] candidates)
        {
            foreach (string[] c in candidates) if (OnPath(c[0]) && Start(c[0], c[1], false)) return true;
            return false;
        }

        public static bool OnPath(string exe)
        {
            if (Path.IsPathRooted(exe)) return File.Exists(exe);
            string path = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (string d in path.Split(Path.PathSeparator))
            {
                if (d.Length == 0) continue;
                if (File.Exists(Path.Combine(d, exe))) return true;
                if (!IsUnix && File.Exists(Path.Combine(d, exe + ".exe"))) return true;
            }
            return false;
        }

        /// Starts the local client for a forwarded port. kind: rdp | vnc | http | https. Returns a message for the user.
        /// Opens an http(s) URL in the default browser; false if nothing could be started.
        public static bool OpenUrl(string url)
        {
            if (url == null || !(url.StartsWith("https://") || url.StartsWith("http://"))) return false;
            if (OperatingSystem.IsWindows()) return Start(url, "", true);
            if (OperatingSystem.IsMacOS()) return Start("open", url, false);
            return StartFirst(new string[][] { new string[] { "xdg-open", url } });
        }

        public static string Launch(string kind, int port)
        {
            string hostPort = "127.0.0.1:" + port;
            bool ok = false;
            string what = kind;
            if (kind == "http" || kind == "https")
            {
                string url = kind + "://" + hostPort + "/";
                what = "browser at " + url;
                if (OperatingSystem.IsWindows()) ok = Start(url, "", true);
                else if (OperatingSystem.IsMacOS()) ok = Start("open", url, false);
                else ok = StartFirst(new string[][] { new string[] { "xdg-open", url }, new string[] { "firefox", url } });
            }
            else if (kind == "rdp")
            {
                what = "Remote Desktop to " + hostPort;
                if (OperatingSystem.IsWindows()) ok = Start("mstsc.exe", "/v:" + hostPort, false);
                // macOS: Windows App (formerly Microsoft Remote Desktop) handles rdp:// links.
                else if (OperatingSystem.IsMacOS()) ok = Start("open", "rdp://full%20address=s:" + hostPort, false);
                else ok = StartFirst(new string[][] {
                    new string[] { "xfreerdp3", "/v:" + hostPort + " /dynamic-resolution" },
                    new string[] { "xfreerdp", "/v:" + hostPort + " /dynamic-resolution" },
                    new string[] { "wlfreerdp", "/v:" + hostPort },
                    new string[] { "remmina", "-c rdp://" + hostPort },
                    new string[] { "krdc", "rdp://" + hostPort } });
            }
            else if (kind == "vnc")
            {
                what = "VNC viewer to " + hostPort;
                // macOS has a built-in VNC client (Screen Sharing) behind vnc:// links.
                if (OperatingSystem.IsMacOS()) ok = Start("open", "vnc://" + hostPort, false);
                else ok = StartFirst(new string[][] {
                    new string[] { "vncviewer", hostPort },
                    new string[] { "tvnviewer", hostPort },
                    new string[] { "remmina", "-c vnc://" + hostPort },
                    new string[] { "krdc", "vnc://" + hostPort } });
            }
            return ok ? "Started " + what + "." : "Could not find a local client for " + what + "; connect yours to " + hostPort + ".";
        }
    }
}
