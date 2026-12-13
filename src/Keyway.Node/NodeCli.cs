// SPDX-License-Identifier: Apache-2.0
// What keyway-server, keyway-connector and keyway-agent share on the command line: machine-wide installs
// (--machine), running under a service manager (--service on Windows), and the `service` subcommand.
using System;
using System.IO;
using System.Threading;
using Keyway.Core;

namespace Keyway.Node
{
    public static class NodeCli
    {
        public const string ServiceHelp = @"
Machine-wide (starts at boot, nobody signed in), from an elevated prompt / with sudo:
  enroll --machine ...                 keys in the machine folder (Windows: DPAPI machine scope, SYSTEM+Administrators only)
  service install [--machine] [run options]     register with systemd, OpenRC, launchd, rc.d or the Windows SCM
  service uninstall | status
  service print [--init systemd|openrc|launchd|freebsd|openbsd|netbsd|windows]   show the definition, change nothing";

        /// Resolves the state folder: --home, else --machine (system folder), else the user's folder.
        public static string Home(Args a, string program, string userDefault)
        {
            if (a.Has("machine"))
            {
                KeyFile.MachineScope = true;
                return a.Get("home", Os.MachineDir(program));
            }
            return a.Get("home", userDefault);
        }

        /// Creates the machine folder with the right owner and permissions before anything secret is written to it.
        public static void PrepareMachineHome(Args a, string home)
        {
            if (!a.Has("machine")) return;
            if (!Os.IsAdmin)
                throw new UserFacingException("--machine needs administrator rights (it writes to " + home + ").",
                    OperatingSystem.IsWindows() ? "Open PowerShell with \"Run as administrator\" and run the same command." : "Run the same command with sudo.");
            Os.CreateMachineDir(home);
        }

        /// Exit code of a node the control plane revoked (A10). Service definitions do not restart on it: systemd
        /// RestartPreventExitStatus=3; launchd restarts once, sees the marker and exits 0 (KEYWAY_REVOKED_EXIT=0, KeepAlive
        /// only on failure); OpenRC gives up after respawn_max; the Windows SCM sees a clean stop.
        public const int RevokedExitCode = 3;
        static readonly ManualResetEvent revoked = new ManualResetEvent(false);

        public static string RevokedMarker(string home) { return Path.Combine(home, "REVOKED"); }

        static int RevokedExit()
        {
            return Environment.GetEnvironmentVariable("KEYWAY_REVOKED_EXIT") == "0" ? 0 : RevokedExitCode;
        }

        /// Called by a connector or agent when the control plane says this device is revoked: records it on disk (so a
        /// service manager restart does not reconnect in a loop) and ends the run loop with exit code 3.
        public static void SignalRevoked(string home, string why)
        {
            try { Files.WriteAtomic(RevokedMarker(home), Bin.Utf8(Clock.Now().ToString("o") + " " + why + "\n")); }
            catch (Exception e) { Log.Info("could not write the revoked marker: " + e.Message); }
            Log.Info("this device was revoked by an admin: stopping (exit code " + RevokedExitCode + "). " + why);
            revoked.Set();
            if (WinService.Active) WinService.RequestStop();
        }

        /// Runs a long-lived node in the foreground, or under the Windows SCM when --service is given.
        public static int RunLoop(string serviceName, Args a, Action start, Action stop) { return RunLoop(serviceName, a, null, start, stop); }

        public static int RunLoop(string serviceName, Args a, string home, Action start, Action stop)
        {
            if (home != null && File.Exists(RevokedMarker(home)))
            {
                Console.Error.WriteLine("This device was revoked by an admin (" + RevokedMarker(home) + "), so it will not connect again.");
                Console.Error.WriteLine("To use this machine again: delete " + home + " and enroll with a new token.");
                if (a.Has("service") && OperatingSystem.IsWindows()) return WinService.Run(serviceName, delegate { WinService.RequestStop(); }, delegate { });
                return RevokedExit();
            }
            if (a.Has("service") && OperatingSystem.IsWindows()) return WinService.Run(serviceName, start, stop);
            start();
            Cli.WaitForever(revoked);
            stop();
            return revoked.WaitOne(0) ? RevokedExit() : 0;
        }

        /// `service install|uninstall|status|print`. runArgs are the options the service passes to `run`.
        public static int ServiceCmd(string program, string description, Args a, string home, string runArgs, bool hardened)
        {
            return ServiceCmd(program, description, a, home, runArgs, hardened, "home");
        }

        public static int ServiceCmd(string program, string description, Args a, string home, string runArgs, bool hardened, string homeOption)
        {
            string verb = a[1] ?? "help";
            if (verb == "help") { Console.WriteLine(ServiceHelp); return 0; }
            ServiceSpec s = new ServiceSpec();
            s.Name = program;
            s.Description = description;
            s.Command = Os.SelfCommand(program + ".dll");
            s.Home = home;
            s.Hardened = hardened;
            s.Args = runArgs + " --" + homeOption + " " + Os.Quote(home) + (KeyFile.MachineScope ? " --machine" : "");
            return Service.Cli(verb, s, a.Get("init"));
        }

        /// Copies the listed options from this command line into the service's `run` options.
        public static string PassThrough(Args a, params string[] names)
        {
            string r = "";
            foreach (string n in names) if (a.Has(n)) r += " --" + n + " " + Os.Quote(a.Get(n));
            return r;
        }
    }
}
