// SPDX-License-Identifier: Apache-2.0
// T3: start `keyway up` when you sign in. Per-user only (no admin, no system service). Local auth (C9): the owner
// check on Windows, the per-user secret everywhere else; never --no-local-auth. The mode is always printed.
using System;
using System.Collections.Generic;
using System.IO;
using System.Security;
using System.Text;

namespace Keyway.Node
{
    public sealed class AutostartPlan
    {
        public string File, Content, Mode, Enable, Disable;
    }

    public static class Autostart
    {
        /// argv: the program and its leading arguments (e.g. ["dotnet", "C:\x\keyway.dll"] or ["/usr/bin/keyway"]).
        public static AutostartPlan Plan(string family, string[] argv, string home, int port, string userHome, string appData)
        {
            AutostartPlan p = new AutostartPlan();
            p.Mode = family == "windows" ? "owner" : "secret";
            List<string> args = new List<string>(argv);
            args.AddRange(new string[] { "up", "--home", home, "--port", port.ToString(), "--local-auth", p.Mode });
            foreach (string a in args) if (a.IndexOfAny(new char[] { '\r', '\n', '"', '%' }) >= 0) throw new Core.UserFacingException("Paths with quotes, % or line breaks can't be used for autostart.", "Move Keyway or its home folder.");
            switch (family)
            {
                case "windows":
                    p.File = Path.Combine(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "Keyway up.cmd");
                    StringBuilder w = new StringBuilder("@echo off\r\nrem Keyway: per-user autostart of `keyway up` (local auth: owner check)\r\nstart \"Keyway\" /min");
                    foreach (string a in args) w.Append(" \"").Append(a).Append('"');
                    p.Content = w.Append("\r\n").ToString();
                    p.Enable = "It runs at your next sign-in (or run the file now).";
                    p.Disable = "keyway up --autostart remove";
                    break;
                case "linux":
                    p.File = Path.Combine(userHome, ".config", "systemd", "user", "keyway-up.service");
                    StringBuilder l = new StringBuilder("[Unit]\nDescription=Keyway local proxy (keyway up)\nAfter=network-online.target\n\n[Service]\nExecStart=");
                    for (int i = 0; i < args.Count; i++) l.Append(i == 0 ? "" : " ").Append('"').Append(args[i]).Append('"');
                    l.Append("\nRestart=on-failure\nRestartSec=5\nNoNewPrivileges=yes\n\n[Install]\nWantedBy=default.target\n");
                    p.Content = l.ToString();
                    p.Enable = "systemctl --user daemon-reload && systemctl --user enable --now keyway-up";
                    p.Disable = "systemctl --user disable --now keyway-up; keyway up --autostart remove";
                    break;
                case "macos":
                    p.File = Path.Combine(userHome, "Library", "LaunchAgents", "dev.keyway.up.plist");
                    StringBuilder m = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n  <key>Label</key><string>dev.keyway.up</string>\n  <key>ProgramArguments</key><array>\n");
                    foreach (string a in args) m.Append("    <string>").Append(SecurityElement.Escape(a)).Append("</string>\n");
                    m.Append("  </array>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n</dict></plist>\n");
                    p.Content = m.ToString();
                    p.Enable = "launchctl load -w " + p.File;
                    p.Disable = "launchctl unload -w " + p.File + "; keyway up --autostart remove";
                    break;
                default:
                    throw new Core.UserFacingException("Autostart is not set up automatically on " + family + ".", "Start `keyway up --local-auth secret` from your desktop session's startup mechanism (e.g. ~/.xprofile).");
            }
            return p;
        }
    }
}
