// SPDX-License-Identifier: AGPL-3.0-only
// R1 (panel round 6): HA self-fencing. A server whose serving path stalls kills itself, so the OS drops
// data/active.lock and the standby (serve --standby) takes over. What it proves every 5 s:
//   * the state lock (St.Sync) can be taken within 10 s, and
//   * the control accept loop dequeues a loopback probe connection within 10 s. connect() alone proves nothing:
//     the kernel completes handshakes into the listen backlog even when the loop hangs. The probe is recognised
//     before AcceptGate.Admit, so a connection flood that the gate refuses can't make the active server fence itself;
//     and if the flood keeps the probe out of a full backlog, any connection the loop took meanwhile counts as alive.
// It fences only after 3 missed probes and when the last good probe is older than fenceAfterSeconds (default 45).
// Time is Environment.TickCount64 (monotonic), never Clock.Now. If the watchdog's own 1 s tick sees a long gap,
// the whole process was paused (VM saved, host asleep, SIGSTOP): it starts over instead of fencing.
// data/active.lease is for display only (status, takeover audit); the OS lock stays the only fencing token.
// Limits: a frozen process or a dead host can't fence itself; an external watchdog or the standby covers those.
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed partial class KeywayServer
    {
        /// Tests: replaces the fence action (default: audit if possible, then kill this process with no crash dump).
        public Action<string> Fence;
        /// Tests: makes every probe fail. Honoured only in-process or with KEYWAY_TEST_HOOKS=1 (then also the file data/test-stall).
        public volatile bool StallProbeForTests;
        /// Tests: the monotonic clock (milliseconds), so a test can simulate a paused process.
        public Func<long> Ticks = delegate { return Environment.TickCount64; };

        volatile int probePort;
        long acceptCount;   // every connection AcceptLoop took (before the gate)
        volatile bool probeSeen;
        long lastBeat;
        int misses;
        string lastProbeError;
        bool watchdogOn;
        int probeMs = 5000, fenceMs = 45000;

        static bool TestHooks { get { return Environment.GetEnvironmentVariable("KEYWAY_TEST_HOOKS") == "1"; } }

        public bool WatchdogOn { get { return watchdogOn; } }

        /// Called by `serve` (and after a standby takes over). server.json fenceAfterSeconds: 0 = off, else 15 to 600.
        public void StartWatchdog()
        {
            int fence = Cfg.FenceAfterSeconds;
            if (TestHooks && Environment.GetEnvironmentVariable("KEYWAY_TEST_FENCE_SECONDS") != null)
                fence = int.Parse(Environment.GetEnvironmentVariable("KEYWAY_TEST_FENCE_SECONDS"));   // e2e only
            else CheckFence(fence);
            if (fence == 0) { Log.Info("watchdog: off (fenceAfterSeconds 0)"); return; }
            StartWatchdog(fence * 1000, Math.Min(5000, fence * 1000 / 3));
        }

        static void CheckFence(int fence)
        {
            if (fence != 0 && (fence < 15 || fence > 600)) throw new UserFacingException("fenceAfterSeconds in server.json must be 0 (off) or 15 to 600.", "");
        }

        /// P5: `serve` and `serve --standby` check server.json at process start, so a bad value fails at once instead
        /// of crashing the standby at the moment it should take over.
        public void CheckServeConfig()
        {
            ServerConfig c = System.Text.Json.JsonSerializer.Deserialize<ServerConfig>(File.ReadAllText(P("server.json")), Store.Json);
            CheckFence(c.FenceAfterSeconds);
            CheckSourceUrl(c.SourceUrl);
            CheckWebUrl(c.WebUrl);
        }

        /// Tests call this directly with short times.
        public void StartWatchdog(int fenceAfterMs, int probeEveryMs)
        {
            fenceMs = fenceAfterMs; probeMs = probeEveryMs;
            Interlocked.Exchange(ref lastBeat, Ticks());
            watchdogOn = true;
            Thread p = new Thread(ProbeLoop); p.IsBackground = true; p.Name = "kw-probe"; p.Start();
            Thread t = new Thread(TickLoop); t.IsBackground = true; t.Name = "kw-watchdog"; t.Start();
            Log.Info("watchdog: on; fences itself if the serving path stalls for " + fenceMs / 1000 + " s");
        }

        /// AcceptLoop calls this for every accepted connection, before AcceptGate.Admit. True = it was the probe.
        bool IsProbe(TcpClient c)
        {
            int pp = probePort;
            if (pp == 0) return false;
            try
            {
                IPEndPoint re = c.Client.RemoteEndPoint as IPEndPoint, le = c.Client.LocalEndPoint as IPEndPoint;
                if (re == null || le == null || re.Port != pp || !re.Address.Equals(le.Address)) return false;
            }
            catch (Exception) { return false; }
            probeSeen = true;
            try { c.Close(); } catch (Exception) { }
            return true;
        }

        int Wait() { return Math.Min(10000, probeMs * 2); }   // 10 s at the normal 5 s probe interval

        bool ProbeOnce(out string why)
        {
            why = null;
            if (StallProbeForTests || (TestHooks && File.Exists(P("test-stall")))) { why = "test stall"; return false; }
            if (!Monitor.TryEnter(St.Sync, Wait())) { why = "the state lock was held for over 10 s"; return false; }
            Monitor.Exit(St.Sync);
            TcpListener l = ctl;
            if (l == null) { why = "no control listener"; return false; }
            IPAddress listen = ((IPEndPoint)l.LocalEndpoint).Address;
            IPAddress target = listen.Equals(IPAddress.Any) ? IPAddress.Loopback : listen.Equals(IPAddress.IPv6Any) ? IPAddress.IPv6Loopback : listen;
            using (Socket s = new Socket(target.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
            {
                s.Bind(new IPEndPoint(target, 0));
                probeSeen = false;
                long before = Interlocked.Read(ref acceptCount);
                probePort = ((IPEndPoint)s.LocalEndPoint).Port;
                try
                {
                    IAsyncResult ar = s.BeginConnect(target, ControlPort, null, null);
                    // P2: under a connection flood the backlog can be full, so the kernel drops the probe's SYN. If the loop
                    // took any other connection meanwhile, it is alive: a DoS must not make the active server fence itself.
                    if (!ar.AsyncWaitHandle.WaitOne(Wait()))
                    {
                        if (Interlocked.Read(ref acceptCount) != before) return true;
                        why = "connecting to the control port timed out and the accept loop took nothing"; return false;
                    }
                    s.EndConnect(ar);
                    Stopwatch sw = Stopwatch.StartNew();
                    while (!probeSeen && sw.ElapsedMilliseconds < Wait()) Thread.Sleep(20);
                    if (!probeSeen && Interlocked.Read(ref acceptCount) == before) { why = "the control accept loop took no connection within 10 s"; return false; }
                }
                finally { probePort = 0; }
            }
            return true;
        }

        void ProbeLoop()
        {
            while (!stop && watchdogOn)
            {
                string why; bool ok;
                try { ok = ProbeOnce(out why); }
                catch (Exception e) { ok = false; why = e.GetBaseException().Message; }
                if (ok)
                {
                    Interlocked.Exchange(ref lastBeat, Ticks());
                    misses = 0; lastProbeError = null;
                    WriteLease();
                }
                else { misses++; lastProbeError = why; Log.Warn("watchdog: probe " + misses + " failed: " + why); }
                for (int i = 0; i < probeMs / 100 && !stop; i++) Thread.Sleep(100);
            }
        }

        void TickLoop()
        {
            long last = Ticks();
            long pauseMs = Math.Max(3000, 3L * probeMs);
            while (!stop && watchdogOn)
            {
                Thread.Sleep(Math.Min(1000, Math.Max(100, probeMs / 2)));
                long now = Ticks(), gap = now - last;
                last = now;
                if (gap > pauseMs)
                {
                    Interlocked.Exchange(ref lastBeat, now); misses = 0;
                    Log.Warn("watchdog: this process was paused for " + gap / 1000 + " s (VM saved, host asleep or stopped); starting over, not fencing");
                    continue;
                }
                long age = now - Interlocked.Read(ref lastBeat);
                if (age > fenceMs && misses >= 3)
                {
                    watchdogOn = false;
                    string why = "the serving path stalled: no good probe for " + age / 1000 + " s (" + misses + " failed; last: " + lastProbeError + ")";
                    Action<string> f = Fence ?? DefaultFence;
                    f(why);
                    return;
                }
            }
        }

        void DefaultFence(string why)
        {
            Log.Warn("FENCE: " + why + ". Killing this server so the standby takes over (it rejoins as a standby when restarted with serve --standby).");
            // Best effort: the audit log has its own lock, but give it 2 s at most, since the state may be what is stuck.
            Thread a = new Thread(delegate ()
            {
                try { Audit.Append("default", "keyway", "ha.fence", Environment.MachineName, "fenced", O("why", why, "pid", Environment.ProcessId)); } catch (Exception) { }
            });
            a.IsBackground = true; a.Start(); a.Join(2000);
            // Not Environment.FailFast: that writes a crash dump (WER or a core file) that would hold key material.
            // Kill is TerminateProcess / SIGKILL: no dump, no shutdown handlers that could hang.
            Process.GetCurrentProcess().Kill();
        }

        void WriteLease()
        {
            try
            {
                JsonObject o = O("pid", Environment.ProcessId, "host", Environment.MachineName, "beatAt", DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                                 "startedAt", new DateTimeOffset(started).ToUnixTimeSeconds(), "fenceAfterSeconds", fenceMs / 1000,
                                 "note", "display only; the OS lock on active.lock decides which server is active");
                string tmp = P("active.lease.tmp");
                File.WriteAllText(tmp, o.ToJsonString());
                File.Move(tmp, P("active.lease"), true);
            }
            catch (Exception) { }
        }

        /// The previous active server's lease, read before a standby takes over (display and audit only).
        JsonObject ReadLease()
        {
            try { return File.Exists(P("active.lease")) ? (JsonObject)JsonNode.Parse(File.ReadAllText(P("active.lease"))) : null; }
            catch (Exception) { return null; }
        }

        JsonObject WatchdogStatus()
        {
            if (!watchdogOn) return O("on", false);
            return O("on", true, "lastGoodProbeSecondsAgo", (Ticks() - Interlocked.Read(ref lastBeat)) / 1000, "fenceAfterSeconds", fenceMs / 1000,
                     "failedProbes", misses, "lastError", lastProbeError);
        }
    }
}
