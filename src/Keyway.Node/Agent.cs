// SPDX-License-Identifier: Apache-2.0
// Server-management agent (F: inventory, health checks, alerts, drift, runbooks on a group).
// Outbound-only like the connector. It runs ONLY the runbooks listed in its own local agent.json (no arbitrary
// remote commands), without a shell, with a timeout and capped output.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;

namespace Keyway.Node
{
    public sealed class AgentConfig
    {
        public int HeartbeatSeconds { get; set; }
        public int StepTimeoutSeconds { get; set; }        // R2: cap for a runbook step without its own timeoutSeconds (default 4 h, at most 24 h)
        public List<AgentCheck> Checks { get; set; }
        public List<string> WatchFiles { get; set; }
        public Dictionary<string, Runbook> Runbooks { get; set; }
        public List<RemoteHost> RemoteHosts { get; set; }   // agentless: machines probed over SSH (RemoteHosts.cs)
        public HypervisorConfig Hypervisor { get; set; }   // F41
        public BackupConfig Backup { get; set; }           // F43
        public PatchConfig Patch { get; set; }             // F44
        public UpsConfig Ups { get; set; }                 // F47

        public static AgentConfig Load(string dir)
        {
            string f = Path.Combine(dir, "agent.json");
            AgentConfig c = File.Exists(f) ? JsonSerializer.Deserialize<AgentConfig>(File.ReadAllText(f), Policy.Json) : new AgentConfig();
            if (c.HeartbeatSeconds <= 0) c.HeartbeatSeconds = 30;
            if (c.StepTimeoutSeconds <= 0) c.StepTimeoutSeconds = 4 * 3600;
            if (c.Checks == null) c.Checks = new List<AgentCheck>();
            if (c.WatchFiles == null) c.WatchFiles = new List<string>();
            if (c.Runbooks == null) c.Runbooks = new Dictionary<string, Runbook>();
            if (c.RemoteHosts == null) c.RemoteHosts = new List<RemoteHost>();
            return c;
        }
    }

    public sealed class AgentCheck
    {
        public string Name { get; set; }
        public string Type { get; set; }          // tcp | disk | fileAge
        public string Target { get; set; }        // tcp: host:port
        public string Path { get; set; }          // disk: drive or mount; fileAge: file or folder (newest file inside)
        public int MinFreePercent { get; set; }
        public int MaxAgeHours { get; set; }
    }

    public sealed class Runbook
    {
        public string File { get; set; }
        public List<string> Args { get; set; }
        public int TimeoutSeconds { get; set; }
    }

    public sealed partial class Agent : IDisposable
    {
        readonly NodeHome h;
        public AgentConfig Config;
        public Action<string> OnLog;
        volatile bool stop;
        Mux ctl;
        public bool Connected { get { Mux m = ctl; return m != null && !m.IsDead; } }

        RemoteHostMonitor remote;

        /// Called once when the control plane says this agent was revoked (the program exits with code 3).
        public Action OnRevoked;

        public Agent(NodeHome h) { this.h = h; Config = AgentConfig.Load(h.Dir); DefaultStepSeconds = Math.Min(Config.StepTimeoutSeconds, MaxStepSeconds); remote = new RemoteHostMonitor(Config.RemoteHosts); }
        void L(string m) { Log.Info(m); if (OnLog != null) OnLog(m); }

        public void Start() { Thread t = new Thread(Loop); t.IsBackground = true; t.Name = "kw-agent"; t.Start(); }

        void Loop()
        {
            int backoff = 1;
            while (!stop)
            {
                try
                {
                    Mux m = h.Connect("agent");
                    m.OnEvent = OnEvent;
                    m.Call("hello", Report());
                    ctl = m; backoff = 1;
                    ResendResults(m);
                    L("agent connected to " + h.Server + " as " + h.Cfg["name"]);
                    while (!stop && !m.IsDead)
                    {
                        for (int i = 0; i < Config.HeartbeatSeconds * 10 && !stop && !m.IsDead; i++) Thread.Sleep(100);
                        if (!stop && !m.IsDead) m.Call("heartbeat", Report(), 15000);
                    }
                }
                catch (UserFacingException e) { L("control: " + e.Message); if (e.Message.Contains("revoked")) { stop = true; if (OnRevoked != null) OnRevoked(); return; } }
                catch (Exception e) { L("control connection failed: " + e.Message); }
                if (stop) return;
                Thread.Sleep(Backoff.JitterMs(backoff));
                backoff = Math.Min(backoff * 2, 30);
            }
        }

        public void HeartbeatNow() { Mux m = ctl; if (m != null && !m.IsDead) m.Call("heartbeat", Report(), 15000); }

        public JsonObject Report()
        {
            JsonObject p = new JsonObject();
            p["version"] = NodeHome.Version;
            JsonArray running = new JsonArray();   // R2: runs still in progress or finished but not yet acknowledged
            lock (runLock) foreach (string id in runningIds.Concat(unacked.Select(x => (string)x["id"])).Distinct().Take(64)) running.Add(id);
            p["running"] = running;
            JsonObject inv = Inventory();
            p["inventory"] = inv;
            JsonArray checks = new JsonArray();
            foreach (AgentCheck c in Config.Checks) checks.Add(RunCheck(c));
            if (Config.Ups != null) checks.Add(UpsCheck());
            JsonArray rh = remote.Snapshot();
            foreach (JsonNode r in rh)
            {
                if (r["ok"] == null) continue;   // not probed yet
                JsonObject c = new JsonObject();
                c["name"] = "remote:" + r["name"]; c["ok"] = (bool)r["ok"];
                c["detail"] = (bool)r["ok"] ? r["os"] + " up, " + r["uptime"] : (string)r["error"];
                checks.Add(c);
            }
            p["checks"] = checks;
            if (Config.RemoteHosts.Count > 0) inv["remoteHosts"] = rh.DeepClone();
            JsonObject files = new JsonObject();
            foreach (string f in Config.WatchFiles)
                files[f] = File.Exists(f) ? Bin.Hex(Bin.Sha256(File.ReadAllBytes(f))) : "missing";
            p["files"] = files;
            return p;
        }

        public static JsonObject Inventory()
        {
            JsonObject o = new JsonObject();
            o["hostname"] = Environment.MachineName;
            o["os"] = RuntimeInformation.OSDescription;
            o["osFamily"] = Os.Family;
            o["arch"] = RuntimeInformation.OSArchitecture.ToString();
            o["cpus"] = Environment.ProcessorCount;
            o["memoryBytes"] = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;
            o["uptimeSeconds"] = Environment.TickCount64 / 1000;
            o["runtime"] = RuntimeInformation.FrameworkDescription;
            JsonArray disks = new JsonArray();
            foreach (DriveInfo d in DriveInfo.GetDrives())
            {
                try
                {
                    if (d.DriveType != DriveType.Fixed || !d.IsReady) continue;
                    JsonObject x = new JsonObject();
                    x["name"] = d.Name; x["totalGb"] = d.TotalSize / 1073741824; x["freeGb"] = d.AvailableFreeSpace / 1073741824;
                    disks.Add(x);
                }
                catch (Exception) { }
            }
            o["disks"] = disks;
            JsonArray ips = new JsonArray();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (UnicastIPAddressInformation a in ni.GetIPProperties().UnicastAddresses)
                        if (a.Address.AddressFamily == AddressFamily.InterNetwork) ips.Add(a.Address.ToString());
                }
            }
            catch (Exception) { }
            o["ipv4"] = ips;
            return o;
        }

        public static JsonObject RunCheck(AgentCheck c)
        {
            JsonObject r = new JsonObject();
            r["name"] = c.Name;
            bool ok; string detail;
            try
            {
                switch (c.Type)
                {
                    case "tcp":
                        using (TcpClient t = Wire.Dial(c.Target, 3000)) { ok = true; detail = c.Target + " answers"; }
                        break;
                    case "disk":
                        {
                            DriveInfo d = new DriveInfo(c.Path);
                            int pct = (int)(100 * d.AvailableFreeSpace / Math.Max(1, d.TotalSize));
                            ok = pct >= c.MinFreePercent; detail = pct + "% free (minimum " + c.MinFreePercent + "%)";
                            break;
                        }
                    case "fileAge":
                        {
                            DateTime newest = Directory.Exists(c.Path)
                                ? Directory.EnumerateFiles(c.Path, "*", SearchOption.AllDirectories).Select(File.GetLastWriteTimeUtc).DefaultIfEmpty(DateTime.MinValue).Max()
                                : File.Exists(c.Path) ? File.GetLastWriteTimeUtc(c.Path) : DateTime.MinValue;
                            double hours = (DateTime.UtcNow - newest).TotalHours;
                            ok = hours <= c.MaxAgeHours;
                            detail = newest == DateTime.MinValue ? "nothing found at " + c.Path : "newest file is " + (int)hours + " h old (maximum " + c.MaxAgeHours + " h)";
                            break;
                        }
                    default: ok = false; detail = "unknown check type '" + c.Type + "'"; break;
                }
            }
            catch (Exception e) { ok = false; detail = e.GetBaseException().Message; }
            r["ok"] = ok; r["detail"] = detail;
            return r;
        }

        void OnEvent(string name, JsonObject p)
        {
            if (name != "runbook") return;
            string id = (string)p["id"], rb = (string)p["name"];
            JsonObject res = new JsonObject(); res["id"] = id;
            lock (runLock) runningIds.Add(id);
            Runbook r;
            if (Ops(rb, res)) { }
            else if (!Config.Runbooks.TryGetValue(rb ?? "", out r))
            {
                res["status"] = "refused"; res["exit"] = -1; res["output"] = "runbook '" + rb + "' is not allowed on this agent (see agent.json)";
                L("refused runbook " + rb);
            }
            else
            {
                L("running runbook " + rb);
                string output; int exit;
                string status = RunProcess(r, out output, out exit);
                res["status"] = status; res["exit"] = exit; res["output"] = output;
            }
            lock (runLock) { runningIds.Remove(id); unacked.Add(res); }
            ResendResults(ctl);
        }

        /// Every command the agent runs goes through here; tests replace it with a fake runner (C7).
        public delegate string ProcessRunner(Runbook r, out string output, out int exit);
        public static ProcessRunner Runner = RealRun;

        /// R2: a step without its own timeoutSeconds stops after agent.json stepTimeoutSeconds (default 4 h); no step runs
        /// longer than 24 h. A hung command that the agent keeps reporting as "running" still fails in the end.
        public static int DefaultStepSeconds = 4 * 3600;
        public const int MaxStepSeconds = 24 * 3600;

        public static string RunProcess(Runbook r, out string output, out int exit)
        {
            if (r.TimeoutSeconds <= 0) r.TimeoutSeconds = DefaultStepSeconds;
            if (r.TimeoutSeconds > MaxStepSeconds) r.TimeoutSeconds = MaxStepSeconds;
            return Runner(r, out output, out exit);
        }

        readonly object runLock = new object();
        readonly HashSet<string> runningIds = new HashSet<string>();
        readonly List<JsonObject> unacked = new List<JsonObject>();

        /// R2: a result is kept until the server answers it. "Connection lost" or "no answer" keeps it for the next
        /// connection (it is sent again right after hello); any other answer, even a refusal, means the server has it.
        void ResendResults(Mux m)
        {
            if (m == null || m.IsDead) return;
            List<JsonObject> todo;
            lock (runLock) todo = unacked.ToList();
            foreach (JsonObject res in todo)
            {
                try { m.Call("runbook.result", res, 15000); }
                catch (UserFacingException e)
                {
                    if (e.Message.StartsWith("Connection lost") || e.Message.StartsWith("No answer")) { L("could not report runbook result (will retry): " + e.Message); return; }
                    L("runbook result " + (string)res["id"] + " refused: " + e.Message);
                }
                catch (Exception e) { L("could not report runbook result (will retry): " + e.Message); return; }
                lock (runLock) unacked.Remove(res);
            }
        }

        static string RealRun(Runbook r, out string output, out int exit)
        {
            ProcessStartInfo psi = new ProcessStartInfo(r.File);
            if (r.Args != null) foreach (string a in r.Args) psi.ArgumentList.Add(a);
            psi.UseShellExecute = false; psi.RedirectStandardOutput = true; psi.RedirectStandardError = true; psi.CreateNoWindow = true;
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            using (Process proc = new Process())
            {
                proc.StartInfo = psi;
                proc.OutputDataReceived += delegate (object s, DataReceivedEventArgs e) { if (e.Data != null) lock (sb) if (sb.Length < 65536) sb.AppendLine(e.Data); };
                proc.ErrorDataReceived += delegate (object s, DataReceivedEventArgs e) { if (e.Data != null) lock (sb) if (sb.Length < 65536) sb.AppendLine(e.Data); };
                try { proc.Start(); }
                catch (Exception e) { output = "could not start: " + e.Message; exit = -1; return "error"; }
                proc.BeginOutputReadLine(); proc.BeginErrorReadLine();
                if (!proc.WaitForExit((r.TimeoutSeconds > 0 ? r.TimeoutSeconds : 60) * 1000))
                {
                    try { proc.Kill(true); } catch (Exception) { }
                    lock (sb) output = sb.ToString(); exit = -1; return "timeout";
                }
                proc.WaitForExit();
                lock (sb) output = sb.ToString();
                exit = proc.ExitCode;
                return exit == 0 ? "done" : "failed";
            }
        }

        public void Dispose() { stop = true; Mux m = ctl; if (m != null) m.Dispose(); }
    }
}
