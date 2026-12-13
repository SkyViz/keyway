// SPDX-License-Identifier: Apache-2.0
// Agentless management of machines that can't run Keyway themselves (AIX, Solaris/illumos, HP-UX, OpenBSD, NetBSD,
// older Linux, NAS boxes, appliances): the agent logs in with the system's OpenSSH client and a key, runs one fixed,
// read-only POSIX script and reports inventory and health. Host keys must already be known (StrictHostKeyChecking=yes);
// nothing is ever accepted on first use. No commands other than the fixed script are sent.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;

namespace Keyway.Node
{
    public sealed class RemoteHost
    {
        public string Name { get; set; }
        public string Ssh { get; set; }               // user@host
        public int Port { get; set; }
        public string IdentityFile { get; set; }      // private key for BatchMode login
        public string KnownHostsFile { get; set; }    // defaults to the account's ~/.ssh/known_hosts
        public int MinFreePercent { get; set; }       // alert when any filesystem is below this
    }

    public static class RemoteProbe
    {
        // One read-only script for every POSIX system; markers make the output easy to split.
        public const string Script =
            "sh -c 'echo @@os; uname -s; echo @@release; uname -r; echo @@arch; uname -m; echo @@host; hostname; " +
            "echo @@uptime; uptime; echo @@df; df -kP 2>/dev/null || df -k; echo @@end'";

        public static string[] SshArgs(RemoteHost r)
        {
            List<string> a = new List<string> { "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10",
                                                 "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "-T" };
            if (r.Port > 0) { a.Add("-p"); a.Add(r.Port.ToString()); }
            if (!string.IsNullOrEmpty(r.IdentityFile)) { a.Add("-i"); a.Add(r.IdentityFile); a.Add("-o"); a.Add("IdentitiesOnly=yes"); }
            if (!string.IsNullOrEmpty(r.KnownHostsFile)) { a.Add("-o"); a.Add("UserKnownHostsFile=" + r.KnownHostsFile); }
            if (string.IsNullOrEmpty(r.Ssh) || r.Ssh.StartsWith("-")) throw new UserFacingException("Remote host '" + r.Name + "' needs \"ssh\": \"user@host\".", "Fix agent.json.");
            a.Add("--"); a.Add(r.Ssh); a.Add(Script);
            return a.ToArray();
        }

        /// Parses the script's output into an inventory object (works for Linux, BSD, macOS, AIX, Solaris, HP-UX df output).
        public static JsonObject Parse(string output, int minFreePercent)
        {
            Dictionary<string, List<string>> sec = new Dictionary<string, List<string>>();
            List<string> cur = null;
            foreach (string raw in output.Replace("\r", "").Split('\n'))
            {
                string line = raw.TrimEnd();
                if (line.StartsWith("@@")) { cur = new List<string>(); sec[line.Substring(2)] = cur; continue; }
                if (cur != null && line.Length > 0) cur.Add(line);
            }
            JsonObject o = new JsonObject();
            o["osFamily"] = First(sec, "os").ToLowerInvariant();
            o["os"] = (First(sec, "os") + " " + First(sec, "release")).Trim();
            o["arch"] = First(sec, "arch");
            o["hostname"] = First(sec, "host");
            o["uptime"] = First(sec, "uptime");
            JsonArray disks = new JsonArray();
            List<string> low = new List<string>();
            List<string> df;
            if (sec.TryGetValue("df", out df))
            {
                // POSIX (-P) layout: Filesystem 1024-blocks Used Available Capacity Mounted-on. Long device names may wrap.
                string carry = null;
                foreach (string l in df)
                {
                    if (l.StartsWith("Filesystem")) continue;
                    string[] f = (carry != null ? carry + " " + l : l).Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
                    if (f.Length < 6) { carry = l; continue; }
                    carry = null;
                    long total, avail;
                    if (!long.TryParse(f[1], out total) || !long.TryParse(f[3], out avail) || total <= 0) continue;
                    string mount = f[f.Length - 1];
                    if (mount.StartsWith("/proc") || mount.StartsWith("/sys") || mount.StartsWith("/dev") || mount.StartsWith("/run")) continue;
                    JsonObject d = new JsonObject();
                    d["name"] = mount; d["totalGb"] = total / 1048576; d["freeGb"] = avail / 1048576;
                    int pct = (int)(avail * 100 / total);
                    d["freePercent"] = pct;
                    disks.Add(d);
                    if (minFreePercent > 0 && pct < minFreePercent) low.Add(mount + " " + pct + "% free");
                }
            }
            o["disks"] = disks;
            o["ok"] = sec.ContainsKey("end") && low.Count == 0;
            if (!sec.ContainsKey("end")) o["error"] = "incomplete output from the remote host";
            else if (low.Count > 0) o["error"] = "low disk space: " + string.Join(", ", low);
            return o;
        }

        static string First(Dictionary<string, List<string>> s, string k)
        {
            List<string> l;
            return s.TryGetValue(k, out l) && l.Count > 0 ? l[0].Trim() : "";
        }

        /// Logs in and probes one host. Never throws; failures are reported in the result.
        public static JsonObject Probe(RemoteHost r)
        {
            JsonObject res;
            try
            {
                ProcessStartInfo p = new ProcessStartInfo("ssh");
                foreach (string a in SshArgs(r)) p.ArgumentList.Add(a);
                p.UseShellExecute = false; p.RedirectStandardOutput = true; p.RedirectStandardError = true; p.RedirectStandardInput = true;
                using (Process x = Process.Start(p))
                {
                    x.StandardInput.Close();
                    StringBuilder outb = new StringBuilder(), errb = new StringBuilder();
                    x.OutputDataReceived += delegate (object s, DataReceivedEventArgs e) { if (e.Data != null && outb.Length < 65536) outb.Append(e.Data).Append('\n'); };
                    x.ErrorDataReceived += delegate (object s, DataReceivedEventArgs e) { if (e.Data != null && errb.Length < 4096) errb.Append(e.Data).Append('\n'); };
                    x.BeginOutputReadLine(); x.BeginErrorReadLine();
                    if (!x.WaitForExit(30000)) { try { x.Kill(true); } catch (Exception) { } res = Fail("timed out after 30 s"); }
                    else
                    {
                        x.WaitForExit();
                        if (x.ExitCode != 0 && outb.Length == 0)
                        {
                            string err = errb.ToString().Trim();
                            if (err.Contains("Host key verification failed") || err.Contains("No ED25519 host key") || err.Contains("host key"))
                                err += " (add the host's key to known_hosts first; Keyway never trusts a host key on first use)";
                            res = Fail("ssh exit " + x.ExitCode + ": " + err);
                        }
                        else res = Parse(outb.ToString(), r.MinFreePercent);
                    }
                }
            }
            catch (UserFacingException e) { res = Fail(e.Message); }
            catch (Exception e) { res = Fail("could not run ssh: " + e.Message + " (install the OpenSSH client)"); }
            res["name"] = r.Name;
            res["ssh"] = r.Ssh;
            return res;
        }

        static JsonObject Fail(string why) { JsonObject o = new JsonObject(); o["ok"] = false; o["error"] = why; return o; }
    }

    /// Probes the configured hosts in the background so heartbeats never wait on slow SSH logins.
    public sealed class RemoteHostMonitor
    {
        readonly List<RemoteHost> hosts;
        readonly Dictionary<string, JsonObject> last = new Dictionary<string, JsonObject>();
        DateTime next = DateTime.MinValue;
        int running;
        public int IntervalSeconds = 300;

        public RemoteHostMonitor(List<RemoteHost> hosts) { this.hosts = hosts; }

        public JsonArray Snapshot()
        {
            if (hosts.Count > 0 && DateTime.UtcNow >= next && Interlocked.CompareExchange(ref running, 1, 0) == 0)
            {
                next = DateTime.UtcNow.AddSeconds(IntervalSeconds);
                Thread t = new Thread(delegate ()
                {
                    try { foreach (RemoteHost h in hosts) { JsonObject r = RemoteProbe.Probe(h); lock (last) last[h.Name] = r; } }
                    finally { Interlocked.Exchange(ref running, 0); }
                });
                t.IsBackground = true; t.Start();
            }
            JsonArray a = new JsonArray();
            lock (last)
                foreach (RemoteHost h in hosts)
                {
                    JsonObject r;
                    if (last.TryGetValue(h.Name, out r)) a.Add(r.DeepClone());
                    else { JsonObject p = new JsonObject(); p["name"] = h.Name; p["ssh"] = h.Ssh; p["ok"] = null; p["error"] = "first check pending"; a.Add(p); }
                }
            return a;
        }
    }
}
