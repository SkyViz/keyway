// SPDX-License-Identifier: Apache-2.0
// B4 operations on the agent, all allow-listed in the agent's own agent.json (the control plane can only name them):
//   F41 hypervisor control  vm:start:NAME | vm:stop:NAME | vm:status:NAME   (Hyper-V, libvirt or VirtualBox)
//   F43 verified backups    backup   (run the backup, then a restore test, then compare a sample file's SHA-256)
//   F44 patching            patch    (the agent's configured patch command; the server rolls it out host by host)
//   F47 UPS                 a "ups" health check (NUT upsc or apcupsd apcaccess) and an optional local action when the
//                           battery runs low, decided ON the machine so it works with the internet down.
// Tests use a fake process runner (C7); on real machines these act on real hypervisors and UPSes and are untested here.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Keyway.Core;

namespace Keyway.Node
{
    public sealed class HypervisorConfig { public string Kind { get; set; } public List<string> Vms { get; set; } }
    public sealed class BackupConfig { public Runbook Command { get; set; } public Runbook RestoreTest { get; set; } public string SampleFile { get; set; } public string RestoredFile { get; set; } }
    public sealed class PatchConfig { public Runbook Command { get; set; } public string Preset { get; set; } }
    public sealed class UpsConfig { public string Kind { get; set; } public string Name { get; set; } public int LowPercent { get; set; } public Runbook OnLow { get; set; } }

    public sealed partial class Agent
    {
        static readonly Regex VmName = new Regex("^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$");
        bool upsLowFired;

        static void Result(JsonObject res, string status, int exit, string output) { res["status"] = status; res["exit"] = exit; res["output"] = output; }

        /// Handles the built-in operations; false when `name` is not one of them (then agent.json runbooks apply).
        bool Ops(string name, JsonObject res)
        {
            if (name == null) return false;
            if (name.StartsWith("vm:")) { Vm(name, res); return true; }
            if (name == "backup") { Backup(res); return true; }
            if (name == "patch")
            {
                List<Runbook> steps = Config.Patch == null ? null : Config.Patch.Command != null ? new List<Runbook> { Config.Patch.Command } : PatchCommands(Config.Patch.Preset);
                if (steps == null) { Result(res, "refused", -1, "patching is not configured on this agent (agent.json patch.command, or patch.preset apt|dnf|zypper|winget|brew|pkg)"); return true; }
                string o = ""; int x = 0; string st = "done";
                foreach (Runbook step in steps) { string so; st = RunProcess(step, out so, out x); o += so; if (st != "done") break; }
                if (File.Exists("/var/run/reboot-required")) o += "\n[reboot required]";
                L("patch: " + st); Result(res, st, x, o); return true;
            }
            return false;
        }

        /// F44: package-manager presets, run in order, stopping at the first failure. Null for an unknown preset.
        public static List<Runbook> PatchCommands(string preset)
        {
            string[][] cmds;
            switch (preset)
            {
                case "apt": cmds = new string[][] { new string[] { "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "update" }, new string[] { "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "upgrade" } }; break;   // no debconf prompt can stall a host
                case "dnf": cmds = new string[][] { new string[] { "dnf", "-y", "upgrade", "--refresh" } }; break;
                case "zypper": cmds = new string[][] { new string[] { "zypper", "--non-interactive", "update" } }; break;
                case "winget": cmds = new string[][] { new string[] { "winget", "upgrade", "--all", "--silent", "--accept-source-agreements", "--accept-package-agreements", "--disable-interactivity" } }; break;
                case "brew": cmds = new string[][] { new string[] { "brew", "update" }, new string[] { "brew", "upgrade" } }; break;
                case "pkg": cmds = new string[][] { new string[] { "pkg", "upgrade", "-y" } }; break;
                default: return null;
            }
            List<Runbook> l = new List<Runbook>();
            foreach (string[] c in cmds) { Runbook r = new Runbook(); r.File = c[0]; r.Args = c.Skip(1).ToList(); r.TimeoutSeconds = 3600; l.Add(r); }
            return l;
        }

        /// F47: NUT network protocol (upsd, TCP 3493): LIST VAR, answered as "key: value" lines for ParseUps.
        /// name is UPS@HOST[:PORT]; read-only, no login needed for LIST VAR on a default upsd.
        public static string NutQuery(string name, int timeoutMs)
        {
            string ups = name, host = "127.0.0.1"; int port = 3493;
            int at = name.IndexOf('@');
            if (at >= 0) { ups = name.Substring(0, at); string hp = name.Substring(at + 1); int c = hp.LastIndexOf(':'); if (c > 0 && hp.IndexOf(']') < c) { port = int.Parse(hp.Substring(c + 1), CultureInfo.InvariantCulture); hp = hp.Substring(0, c); } host = hp.Trim('[', ']'); }
            if (!Regex.IsMatch(ups, "^[A-Za-z0-9._-]{1,64}$")) throw new IOException("bad UPS name");
            using (System.Net.Sockets.TcpClient t = new System.Net.Sockets.TcpClient())
            {
                if (!t.ConnectAsync(host, port).Wait(timeoutMs)) throw new IOException("upsd at " + host + ":" + port + " did not answer");
                t.ReceiveTimeout = timeoutMs; t.SendTimeout = timeoutMs;
                StreamReader rd = new StreamReader(t.GetStream());
                StreamWriter wr = new StreamWriter(t.GetStream()); wr.NewLine = "\n";
                wr.WriteLine("LIST VAR " + ups); wr.Flush();
                System.Text.StringBuilder sb = new System.Text.StringBuilder();
                for (int i = 0; i < 500; i++)
                {
                    string line = rd.ReadLine();
                    if (line == null || line.StartsWith("END LIST")) break;
                    if (line.StartsWith("ERR")) throw new IOException("upsd: " + line);
                    Match m = Regex.Match(line, "^VAR \\S+ (\\S+) \"(.*)\"$");
                    if (m.Success) sb.Append(m.Groups[1].Value).Append(": ").Append(m.Groups[2].Value).Append('\n');
                }
                try { wr.WriteLine("LOGOUT"); wr.Flush(); } catch (Exception) { }
                return sb.ToString();
            }
        }

        public static Runbook VmCommand(string kind, string action, string vm)
        {
            Runbook r = new Runbook(); r.TimeoutSeconds = 300; r.Args = new List<string>();
            switch (kind)
            {
                case "hyperv":
                    r.File = "powershell.exe";
                    string cmd = action == "start" ? "Start-VM -Name '" + vm + "'" : action == "stop" ? "Stop-VM -Name '" + vm + "'" : "(Get-VM -Name '" + vm + "').State";
                    r.Args.AddRange(new string[] { "-NoProfile", "-NonInteractive", "-Command", cmd });
                    break;
                case "libvirt":
                    r.File = "virsh";
                    r.Args.AddRange(new string[] { action == "start" ? "start" : action == "stop" ? "shutdown" : "domstate", vm });
                    break;
                case "virtualbox":
                    r.File = "VBoxManage";
                    if (action == "start") r.Args.AddRange(new string[] { "startvm", vm, "--type", "headless" });
                    else if (action == "stop") r.Args.AddRange(new string[] { "controlvm", vm, "acpipowerbutton" });
                    else r.Args.AddRange(new string[] { "showvminfo", vm, "--machinereadable" });
                    break;
                default: return null;
            }
            return r;
        }

        void Vm(string name, JsonObject res)
        {
            string[] p = name.Split(new char[] { ':' }, 3);
            HypervisorConfig hc = Config.Hypervisor;
            if (p.Length != 3 || (p[1] != "start" && p[1] != "stop" && p[1] != "status")) { Result(res, "refused", -1, "use vm:start|stop|status:NAME"); return; }
            if (hc == null || hc.Vms == null || !hc.Vms.Contains(p[2]) || !VmName.IsMatch(p[2])) { Result(res, "refused", -1, "VM '" + p[2] + "' is not allowed on this agent (agent.json hypervisor.vms)"); return; }
            Runbook r = VmCommand(hc.Kind, p[1], p[2]);
            if (r == null) { Result(res, "refused", -1, "hypervisor.kind must be hyperv, libvirt or virtualbox"); return; }
            string o; int x; string st = RunProcess(r, out o, out x);
            L("vm " + p[1] + " " + p[2] + ": " + st);
            Result(res, st, x, o);
        }

        void Backup(JsonObject res)
        {
            BackupConfig b = Config.Backup;
            if (b == null || b.Command == null) { Result(res, "refused", -1, "backups are not configured on this agent (agent.json backup)"); return; }
            string o1; int x1; string st = RunProcess(b.Command, out o1, out x1);
            if (st != "done") { Result(res, st, x1, "backup " + st + ":\n" + o1); Alert("backup failed"); return; }
            if (b.RestoreTest == null || b.SampleFile == null || b.RestoredFile == null) { Result(res, "done", 0, o1 + "\n[backup ran; NOT verified: no restoreTest configured]"); return; }
            try { if (File.Exists(b.RestoredFile)) File.Delete(b.RestoredFile); } catch (Exception) { }
            string o2; int x2; string st2 = RunProcess(b.RestoreTest, out o2, out x2);
            string want = File.Exists(b.SampleFile) ? Bin.Hex(Bin.Sha256(File.ReadAllBytes(b.SampleFile))) : null;
            string got = File.Exists(b.RestoredFile) ? Bin.Hex(Bin.Sha256(File.ReadAllBytes(b.RestoredFile))) : null;
            if (st2 == "done" && want != null && want == got) Result(res, "done", 0, o1 + "\nverified: the restore test restored " + Path.GetFileName(b.SampleFile) + " intact (sha256 " + want.Substring(0, 16) + "...)");
            else { Result(res, "failed", x2 == 0 ? 1 : x2, o1 + "\n" + o2 + "\nrestore test FAILED: " + (st2 != "done" ? "restore " + st2 : got == null ? "nothing was restored" : "restored file differs from the original")); Alert("backup restore test failed"); }
        }

        void Alert(string what) { L("ALERT: " + what); }

        /// F47: parses `upsc NAME` (NUT) or `apcaccess status` output.
        public static void ParseUps(string kind, string text, out bool online, out bool low, out int charge)
        {
            online = true; low = false; charge = -1;
            foreach (string raw in (text ?? "").Split('\n'))
            {
                int k = raw.IndexOf(':'); if (k <= 0) continue;
                string key = raw.Substring(0, k).Trim(), v = raw.Substring(k + 1).Trim();
                double d;
                if (kind == "nut")
                {
                    if (key == "ups.status") { string[] f = v.Split(' '); online = !f.Contains("OB"); low = f.Contains("LB"); }
                    if (key == "battery.charge" && double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out d)) charge = (int)d;
                }
                else
                {
                    if (key == "STATUS") { online = !v.Contains("ONBATT"); low = v.Contains("LOWBATT"); }
                    if (key == "BCHARGE" && double.TryParse(v.Split(' ')[0], NumberStyles.Float, CultureInfo.InvariantCulture, out d)) charge = (int)d;
                }
            }
        }

        JsonObject UpsCheck()
        {
            UpsConfig u = Config.Ups;
            JsonObject c = new JsonObject(); c["name"] = "ups";
            string o; int x;
            if (u.Kind == "nut")
            {
                try { o = NutQuery(u.Name ?? "ups@127.0.0.1", 5000); }
                catch (Exception e) { c["ok"] = false; c["detail"] = "cannot read the UPS: " + e.GetBaseException().Message; return c; }
            }
            else
            {
                Runbook r = new Runbook(); r.TimeoutSeconds = 15; r.Args = new List<string>(); r.File = "apcaccess"; r.Args.Add("status");
                if (RunProcess(r, out o, out x) != "done") { c["ok"] = false; c["detail"] = "cannot read the UPS: " + o.Trim(); return c; }
            }
            bool online, low; int charge;
            ParseUps(u.Kind, o, out online, out low, out charge);
            int threshold = u.LowPercent > 0 ? u.LowPercent : 30;
            c["ok"] = online;
            c["detail"] = (online ? "on mains" : "ON BATTERY") + (charge >= 0 ? ", " + charge + "%" : "");
            bool critical = !online && (low || (charge >= 0 && charge <= threshold));
            if (critical && !upsLowFired)
            {
                upsLowFired = true;
                if (u.OnLow != null)
                {
                    string lo; int lx; string st = RunProcess(u.OnLow, out lo, out lx);
                    c["detail"] = (string)c["detail"] + "; low-battery action " + st;
                    L("UPS low (" + charge + "%): ran the low-battery action: " + st);
                }
            }
            if (online) upsLowFired = false;
            return c;
        }
    }
}
