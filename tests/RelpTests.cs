// SPDX-License-Identifier: Apache-2.0
// R4: RELP export against an in-repo fake collector that speaks the librelp framing. It proves the client's framing,
// windowing, acknowledgement handling and cursor rules; it does not prove interoperability with real rsyslog imrelp.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;
using Keyway.Server;

namespace Keyway.Tests
{
    /// A minimal RELP collector. Answer decides the rsp for each syslog message by its "seq" (null = stay silent).
    sealed class FakeRelp : IDisposable
    {
        public readonly int Port;
        readonly TcpListener l;
        volatile bool stop;
        public readonly List<int> Got = new List<int>();   // seq of every acknowledged message, in order (duplicates possible)
        public readonly List<string> Raw = new List<string>();
        public int Opens, Closes;
        public Func<int, string> Answer = delegate (int seq) { return "200 OK"; };
        public int ServerCloseAfter = -1;   // send "0 serverclose 0" after this many messages on a connection (once)
        public int DropAfter = -1;          // just drop the connection after this many messages (once)
        public bool SwapFirstPair;          // answer the first two messages of the first connection in the wrong order

        public FakeRelp()
        {
            l = new TcpListener(IPAddress.Loopback, 0); l.Start();
            Port = ((IPEndPoint)l.LocalEndpoint).Port;
            Thread t = new Thread(delegate ()
            {
                while (!stop)
                {
                    TcpClient c;
                    try { c = l.AcceptTcpClient(); } catch (Exception) { return; }
                    Thread h = new Thread(delegate () { try { Serve(c); } catch (Exception) { } finally { c.Close(); } });
                    h.IsBackground = true; h.Start();
                }
            });
            t.IsBackground = true; t.Start();
        }

        static string Token(Stream s, out bool lf)
        {
            StringBuilder sb = new StringBuilder();
            while (true) { int b = s.ReadByte(); if (b < 0) throw new IOException("eof"); if (b == ' ' || b == '\n') { lf = b == '\n'; return sb.ToString(); } sb.Append((char)b); }
        }

        static void Write(Stream s, string txnr, string data)
        {
            byte[] d = Encoding.UTF8.GetBytes(data);
            byte[] f = Encoding.ASCII.GetBytes(txnr + " rsp " + d.Length + (d.Length > 0 ? " " : ""));
            s.Write(f, 0, f.Length); s.Write(d, 0, d.Length); s.WriteByte((byte)'\n'); s.Flush();
        }

        void Serve(TcpClient c)
        {
            Stream s = c.GetStream();
            int onThis = 0;
            List<KeyValuePair<string, string>> held = new List<KeyValuePair<string, string>>();
            while (!stop)
            {
                bool lf;
                string txnr = Token(s, out lf), cmd = Token(s, out lf), lenS = Token(s, out lf);
                int len = int.Parse(lenS);
                byte[] data = new byte[len];
                int got = 0; while (got < len) { int n = s.Read(data, got, len - got); if (n <= 0) throw new IOException("eof"); got += n; }
                if (!lf && s.ReadByte() != '\n') throw new IOException("no trailer");
                string text = Encoding.UTF8.GetString(data);
                if (cmd == "open") { lock (this) Opens++; Write(s, txnr, "200 OK\nrelp_version=0\nrelp_software=fake\ncommands=syslog"); continue; }
                if (cmd == "close") { lock (this) Closes++; Write(s, txnr, ""); return; }
                if (cmd != "syslog") throw new IOException("unexpected " + cmd);
                lock (this) Raw.Add(text);
                int seq = (int)JsonNode.Parse(text.Substring(text.IndexOf('{')))["seq"];
                onThis++;
                if (DropAfter >= 0 && onThis > DropAfter) { DropAfter = -1; return; }
                if (ServerCloseAfter >= 0 && onThis > ServerCloseAfter) { ServerCloseAfter = -1; byte[] sc = Encoding.ASCII.GetBytes("0 serverclose 0\n"); s.Write(sc, 0, sc.Length); return; }
                string answer = Answer(seq);
                if (answer == null) continue;   // silent
                if (SwapFirstPair && held.Count == 0) { held.Add(new KeyValuePair<string, string>(txnr, answer)); continue; }
                if (SwapFirstPair && held.Count == 1) { SwapFirstPair = false; Write(s, txnr, answer); continue; }   // txnr 3 before 2: the client must reconnect
                if (answer.StartsWith("200")) lock (this) Got.Add(seq);
                Write(s, txnr, answer);
            }
        }

        public void Dispose() { stop = true; l.Stop(); }
    }

    public static class RelpTests
    {
        static void WaitFor(Func<bool> c, string what, int seconds) { for (int i = 0; i < seconds * 20; i++) { if (c()) return; Thread.Sleep(50); } throw new Exception("timed out waiting for " + what); }

        /// An audit-format file with entries seq 1..n (unsigned: the forwarder reads only "b").
        static void Append(string path, int from, int to, int detailBytes)
        {
            StringBuilder sb = new StringBuilder();
            for (int i = from; i <= to; i++)
            {
                JsonObject b = new JsonObject(); b["seq"] = i; b["ts"] = "2026-12-13T00:00:00Z"; b["tenant"] = "default"; b["actor"] = "t"; b["action"] = "test"; b["result"] = "ok";
                if (detailBytes > 0) { JsonObject d = new JsonObject(); d["blob"] = new string('x', detailBytes); b["details"] = d; }
                JsonObject line = new JsonObject(); line["b"] = b.ToJsonString(); line["h"] = "x"; line["s"] = "x";
                sb.Append(line.ToJsonString()).Append('\n');
            }
            File.AppendAllText(path, sb.ToString());
        }

        static SiemForwarder Forwarder(FakeRelp f, string dir, List<string> alerts, List<string> trouble)
        {
            string audit = Path.Combine(dir, "audit.jsonl");
            File.WriteAllText(audit, "");
            PolicySiem s = new PolicySiem(); s.Syslog = "relp://127.0.0.1:" + f.Port;
            SiemForwarder fw = new SiemForwarder(audit, "default", Path.Combine(dir, "siem.cursor"), delegate { return s; }, delegate (string m) { lock (alerts) alerts.Add(m); });
            fw.OnTrouble = delegate (string a, JsonObject d) { lock (trouble) trouble.Add(a); };
            return fw;
        }

        static string Audit(string dir) { return Path.Combine(dir, "audit.jsonl"); }

        [Test]
        public static void DeliversInOrderWithAcksAndTrims()
        {
            string dir = TestDir.New("relp1");
            List<string> alerts = new List<string>(), trouble = new List<string>();
            using (FakeRelp f = new FakeRelp())
            using (SiemForwarder fw = Forwarder(f, dir, alerts, trouble))
            {
                Append(Audit(dir), 1, 75, 0);
                Append(Audit(dir), 76, 76, 20000);   // too big for the collector's 8 KB limit
                fw.Wake();
                WaitFor(delegate { return fw.Offset == new FileInfo(Audit(dir)).Length; }, "all exported", 20);
                lock (f) Assert.Equal(string.Join(",", Enumerable.Range(1, 76)), string.Join(",", f.Got), "every entry, once, in order");
                Assert.Equal(1, f.Opens, "one session (windowed, 32 in flight)");
                lock (f) Assert.True(f.Raw[0].StartsWith("<109>1 "), "bare RFC 5424 (no octet-count prefix): " + f.Raw[0].Substring(0, 12));
                lock (f) Assert.True(Encoding.UTF8.GetByteCount(f.Raw[75]) <= 8192, "an oversized entry is cut to 8 KB, not refused forever");
                Assert.Equal(0L, fw.BehindSince, "caught up");
            }
        }

        [Test]
        public static void NewTargetEndsTheOldSessionWithClose()
        {
            // rsyslog imrelp logs a session that just disappears as "session broken" (tools/relp-interop.sh found it):
            // when the policy moves the export, the idle session to the old collector ends with "close".
            string dir = TestDir.New("relp-move");
            List<string> alerts = new List<string>();
            using (FakeRelp a = new FakeRelp())
            using (FakeRelp b = new FakeRelp())
            {
                string audit = Audit(dir);
                File.WriteAllText(audit, "");
                PolicySiem s = new PolicySiem(); s.Syslog = "relp://127.0.0.1:" + a.Port;
                using (SiemForwarder fw = new SiemForwarder(audit, "default", Path.Combine(dir, "siem.cursor"), delegate { return s; }, delegate (string m) { lock (alerts) alerts.Add(m); }))
                {
                    Append(audit, 1, 3, 0); fw.Wake();
                    WaitFor(delegate { return fw.Offset == new FileInfo(audit).Length; }, "first batch to a", 20);
                    lock (a) Assert.Equal(0, a.Closes, "the session stays open between batches");
                    s = new PolicySiem(); s.Syslog = "relp://127.0.0.1:" + b.Port;
                    Append(audit, 4, 5, 0); fw.Wake();
                    WaitFor(delegate { return fw.Offset == new FileInfo(audit).Length; }, "second batch to b", 20);
                    // The old session's close is sent before the new session opens; its count may land just after the
                    // client stops waiting for the answer (2 s) on a slow runner, so wait for it rather than check at once.
                    WaitFor(delegate { lock (a) return a.Closes == 1; }, "the old collector got close", 10);
                    lock (b) Assert.Equal("4,5", string.Join(",", b.Got), "the new collector got the rest");
                    lock (b) Assert.Equal(0, b.Closes, "the new session is still open");
                }
                lock (b) Assert.Equal(1, b.Closes, "shutdown ends it with close too");
            }
        }

        sealed class SlowStop : IDisposable
        {
            readonly int ms; readonly bool fail; public volatile bool Done;
            public SlowStop(int ms, bool fail) { this.ms = ms; this.fail = fail; }
            public void Dispose() { Thread.Sleep(ms); if (fail) throw new IOException("collector gone"); Done = true; }
        }

        [Test]
        public static void ShutdownStopsExportsSideBySide()
        {
            // Vote 12 (P4): server shutdown waits for the slowest tenant, not the sum, within one deadline, and one
            // tenant that throws does not hold up the others.
            SlowStop a = new SlowStop(1200, false), b = new SlowStop(1200, false), c = new SlowStop(100, true), d = new SlowStop(8000, false);
            var w = System.Diagnostics.Stopwatch.StartNew();
            int late = SiemForwarder.DisposeSideBySide(new List<IDisposable> { a, b, c }, 5000);
            Assert.Equal(0, late, "all three finished");
            Assert.True(a.Done && b.Done, "both slow ones closed");
            Assert.True(w.ElapsedMilliseconds < 2300, "side by side, not one after another: " + w.ElapsedMilliseconds + " ms");
            w.Restart();
            late = SiemForwarder.DisposeSideBySide(new List<IDisposable> { new SlowStop(200, false), d }, 1500);
            Assert.Equal(1, late, "the stuck one is reported");
            Assert.True(w.ElapsedMilliseconds < 2500, "the deadline holds: " + w.ElapsedMilliseconds + " ms");
        }

        [Test]
        public static void RefusedMessageHoldsTheCursorAndAlerts()
        {
            string dir = TestDir.New("relp2");
            List<string> alerts = new List<string>(), trouble = new List<string>();
            using (FakeRelp f = new FakeRelp())
            using (SiemForwarder fw = Forwarder(f, dir, alerts, trouble))
            {
                bool refuse = true;
                f.Answer = delegate (int seq) { return seq == 10 && refuse ? "500 cannot store" : "200 OK"; };
                Append(Audit(dir), 1, 20, 0);
                long nine = 0;
                using (StreamReader r = new StreamReader(Audit(dir))) for (int i = 0; i < 9; i++) nine += Encoding.UTF8.GetByteCount(r.ReadLine()) + 1;
                fw.Wake();
                WaitFor(delegate { lock (trouble) return trouble.Contains("siem.poison"); }, "poison alert after 3 refusals", 30);
                Assert.Equal(nine, fw.Offset, "the cursor stops right before the refused entry (acknowledged prefix only)");
                lock (alerts) Assert.True(alerts.Any(a => a.Contains("stuck")), "the operator is alerted");
                Assert.True(fw.BehindSince > 0, "and the lag is visible");
                refuse = false;
                WaitFor(delegate { return fw.Offset == new FileInfo(Audit(dir)).Length; }, "export resumes", 40);
                lock (f) Assert.True(Enumerable.Range(1, 20).All(i => f.Got.Contains(i)), "every entry delivered at least once");
            }
        }

        [Test]
        public static void SilentServerCloseDropAndReorder()
        {
            int oldRsp = SiemForwarder.RelpRspTimeoutMs;
            SiemForwarder.RelpRspTimeoutMs = 700;
            try
            {
                string dir = TestDir.New("relp3");
                List<string> alerts = new List<string>(), trouble = new List<string>();
                using (FakeRelp f = new FakeRelp())
                using (SiemForwarder fw = Forwarder(f, dir, alerts, trouble))
                {
                    bool silent = true;
                    f.Answer = delegate (int seq) { return silent ? null : "200 OK"; };
                    Append(Audit(dir), 1, 10, 0);
                    fw.Wake();
                    WaitFor(delegate { return fw.Failures > 0; }, "a silent collector times out", 10);
                    Assert.Equal(0L, fw.Offset, "nothing acknowledged, nothing skipped");
                    silent = false;
                    WaitFor(delegate { return fw.Offset == new FileInfo(Audit(dir)).Length; }, "delivered after the collector answers", 30);

                    f.ServerCloseAfter = 3;
                    Append(Audit(dir), 11, 20, 0); fw.Wake();
                    WaitFor(delegate { return fw.Offset == new FileInfo(Audit(dir)).Length; }, "delivered across a serverclose", 30);
                    f.DropAfter = 2;
                    Append(Audit(dir), 21, 30, 0); fw.Wake();
                    WaitFor(delegate { return fw.Offset == new FileInfo(Audit(dir)).Length; }, "delivered across a dropped connection", 30);
                    f.SwapFirstPair = true;
                    Append(Audit(dir), 31, 40, 0); fw.Wake();
                    WaitFor(delegate { return fw.Offset == new FileInfo(Audit(dir)).Length; }, "delivered after an out-of-order answer", 30);
                    lock (f) Assert.True(Enumerable.Range(1, 40).All(i => f.Got.Contains(i)), "at-least-once: every entry acknowledged");
                    Assert.True(f.Opens >= 4, "each problem ended the session and a new one was opened: " + f.Opens);
                }
            }
            finally { SiemForwarder.RelpRspTimeoutMs = oldRsp; }
        }
    }
}
