// SPDX-License-Identifier: AGPL-3.0-only
// A18: audit entries to a SIEM, per tenant (policy "siem"). The forwarder reads the signed audit log itself, from a
// cursor (byte offset) saved in data/siem-TENANT.cursor after each batch the SIEM accepted, so delivery is
// at-least-once across crashes and restarts and nothing is dropped while the SIEM is down (the log is the queue).
// Export starts with the entries written after siem is first turned on; history is not back-filled.
// D5 exception: syslog TLS and HTTPS are classical TLS.
// R4 (panel round 6): relp:// and relps:// (RELP, as rsyslog imrelp speaks it). Each message is acknowledged by the
// collector; the cursor moves only past the contiguous acknowledged prefix, so a crash, a refusal or a dropped connection
// resends from the first unacknowledged entry (at-least-once). relps verifies the collector like tls://; no plaintext fallback.
// Tested against an in-repo fake RELP server (RelpTests) and a real rsyslog imrelp (tools/relp-interop.sh, CI ubuntu job).
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed class SiemForwarder : IDisposable
    {
        public const int BatchMax = 200;
        public const int UdpMax = 2048;
        readonly string auditPath, tenant, cursorPath;
        readonly Func<PolicySiem> settings;
        readonly Action<string> alert;
        readonly HttpClient http = new HttpClient();
        readonly Thread worker;
        readonly object wake = new object();
        volatile bool stop, pending;
        long offset;
        public long Sent, Failures, Reconnects;
        /// Tests and diagnostics: the collector has ended the current tcp:// or tls:// connection (seen at the next batch).
        public bool ConnectionEnded { get { Task<int> w = watch; return w != null && w.IsCompleted; } }
        public long Offset { get { return Interlocked.Read(ref offset); } }
        /// R4: Clock.Unix() when the export first fell behind the audit log (0 = caught up). The server alerts on its age.
        public long BehindSince;
        /// R4: a signed audit entry for export trouble (siem.poison); set by the server.
        public Action<string, JsonObject> OnTrouble;
        public static int RelpRspTimeoutMs = 30000, RelpConnectTimeoutMs = 10000;   // tests shorten them
        /// Vote 13: the organization's client certificate (with its key) for tls:// and relps:// when siem.clientCert is
        /// "generated"; set by the server, which caches it and swaps it on `activate` (a new one reconnects cleanly).
        public Func<X509Certificate2> ClientCert;
        /// Tests only: how to check the collector's certificate. Null (always, in the server) means the system trust store,
        /// the host name and revocation. Not reachable from policy or configuration.
        public RemoteCertificateValidationCallback CollectorCheck;
        Stream stream; TcpClient tcp; UdpClient udp; string connectedTo;
        /// tcp:// and tls:// collectors never send data, so one read stays open on the connection; when it completes, the
        /// collector closed it or refused us. Under TLS 1.3 that read is the only way to see a refused client certificate:
        /// the collector checks it after our side of the handshake is done, and the writes after that would be lost.
        Task<int> watch; readonly byte[] watchBuf = new byte[512];
        /// How long a new tcp:// or tls:// connection waits for such a refusal before the first write: four connect times, within these.
        public static int SettleMinMs = 300, SettleMaxMs = 3000, SyslogTimeoutMs = 15000;   // tests shorten the timeout

        public SiemForwarder(string auditPath, string tenant, string cursorPath, Func<PolicySiem> settings, Action<string> alert)
        {
            this.auditPath = auditPath; this.tenant = tenant; this.cursorPath = cursorPath; this.settings = settings; this.alert = alert;
            http.Timeout = TimeSpan.FromSeconds(15);
            long saved;
            if (File.Exists(cursorPath) && long.TryParse(File.ReadAllText(cursorPath).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out saved)) offset = saved;
            else { offset = File.Exists(auditPath) ? new FileInfo(auditPath).Length : 0; SaveCursor(); }
            worker = new Thread(Loop); worker.IsBackground = true; worker.Name = "kw-siem-" + tenant; worker.Start();
        }

        public void Wake() { lock (wake) { pending = true; Monitor.Pulse(wake); } }

        void SaveCursor()
        {
            string tmp = cursorPath + ".tmp";
            File.WriteAllText(tmp, Offset.ToString(CultureInfo.InvariantCulture));
            File.Move(tmp, cursorPath, true);
        }

        public static string Syslog(JsonObject e)
        {
            bool bad = (string)e["result"] == "denied" || (string)e["result"] == "failed";
            int pri = 13 * 8 + (bad ? 4 : 5);   // facility 13 (log audit), warning or notice
            string host = Environment.MachineName.Replace(' ', '-');
            string msgid = ((string)e["action"] ?? "-").Replace(' ', '_');
            return "<" + pri + ">1 " + (string)e["ts"] + " " + host + " keyway - " + msgid + " - " + e.ToJsonString();
        }

        /// Reads complete lines after the cursor; returns this tenant's entries (at most BatchMax) and where they end.
        List<JsonObject> ReadBatch(out long end, List<long> ends)
        {
            List<JsonObject> batch = new List<JsonObject>();
            end = Offset;
            if (!File.Exists(auditPath)) return batch;
            using (FileStream f = new FileStream(auditPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (f.Length < end) { alert("SIEM export: the audit log is shorter than the export cursor; restarting from its beginning."); end = 0; }
                f.Seek(end, SeekOrigin.Begin);
                byte[] buf = new byte[1 << 20];
                int n = f.Read(buf, 0, buf.Length), start = 0;
                for (int i = 0; i < n && batch.Count < BatchMax; i++)
                {
                    if (buf[i] != (byte)'\n') continue;
                    string line = Encoding.UTF8.GetString(buf, start, i - start);
                    start = i + 1;
                    end += Encoding.UTF8.GetByteCount(line) + 1;
                    if (line.Trim().Length == 0) continue;
                    try
                    {
                        JsonObject body = (JsonObject)JsonNode.Parse((string)JsonNode.Parse(line)["b"]);
                        if ((string)body["tenant"] == tenant) { batch.Add(body); ends.Add(end); }
                    }
                    catch (Exception) { }   // a damaged line is reported by `audit verify`, not here
                }
            }
            return batch;
        }

        void Loop()
        {
            int backoff = 1;
            while (!stop)
            {
                lock (wake) { if (!pending) Monitor.Wait(wake, 2000); pending = false; }
                if (stop) break;
                PolicySiem s = settings();
                if (s == null || (s.Syslog == null && s.Https == null)) continue;
                while (!stop)
                {
                    long end;
                    List<JsonObject> batch;
                    List<long> ends = new List<long>();
                    try { batch = ReadBatch(out end, ends); } catch (IOException) { break; }
                    if (end == Offset) { BehindSince = 0; break; }   // nothing new: caught up
                    if (BehindSince == 0) BehindSince = Clock.Unix();
                    try
                    {
                        if (batch.Count > 0)
                        {
                            int acked = batch.Count;
                            string relpErr = null;
                            if (s.Syslog != null && s.Syslog.StartsWith("relp")) acked = SendRelp(s, batch, out relpErr);
                            else if (s.Syslog != null) SendSyslog(s, batch);
                            if (s.Https != null && acked > 0) SendHttps(s, acked == batch.Count ? batch : batch.GetRange(0, acked));
                            Interlocked.Add(ref Sent, acked);
                            if (relpErr != null)
                            {
                                if (acked > 0) { Interlocked.Exchange(ref offset, ends[acked - 1]); SaveCursor(); }   // R4: only the acknowledged prefix
                                throw new IOException(relpErr);
                            }
                        }
                        Interlocked.Exchange(ref offset, end);
                        SaveCursor();   // after the SIEM accepted: a crash before this resends (at-least-once)
                        BehindSince = 0;   // P5: progress resets the lag clock; a busy log that keeps growing is not "behind"
                        backoff = 1;
                    }
                    catch (Exception ex)
                    {
                        Interlocked.Increment(ref Failures);
                        Log.Debug("siem: " + ex.Message);
                        Close();
                        string why = ex.GetBaseException().Message;
                        if (why.Contains("Revocation")) why += " (the collector's certificate must name a CRL or OCSP responder this server can reach; see OPERATIONS.md, SIEM export)";
                        if (Failures % 20 == 1) alert("SIEM export failing (entries wait in the audit log): " + why);
                        for (int i = 0; i < backoff * 10 && !stop; i++) Thread.Sleep(100);
                        backoff = Math.Min(backoff * 2, 30);
                        break;
                    }
                }
            }
        }

        /// Vote 13: the client certificate to show on tls:// and relps://, or null (siem.clientCert not set).
        X509Certificate2 Mine(PolicySiem s)
        {
            if (s.ClientCert != "generated") return null;
            if (ClientCert == null) throw new InvalidOperationException("siem.clientCert is set, but this server has no client certificate");
            return ClientCert();
        }

        /// TLS to a collector: the system trust store, the host name and revocation (CollectorCheck is for tests only),
        /// TLS 1.2 or 1.3, and, when there is one, always our client certificate. A collector that names acceptable CAs in
        /// its CertificateRequest would otherwise make SslStream drop a self-signed certificate and send none.
        public static SslStream OpenTls(Stream s, string host, X509Certificate2 mine, RemoteCertificateValidationCallback check)
        {
            LocalCertificateSelectionCallback pick = null;
            X509CertificateCollection list = null;
            if (mine != null)
            {
                pick = delegate (object sender, string target, X509CertificateCollection local, X509Certificate remote, string[] issuers) { return mine; };
                list = new X509CertificateCollection(); list.Add(mine);
            }
            SslStream ssl = new SslStream(s, false, check, pick);
            try { ssl.AuthenticateAsClient(host, list, SslProtocols.Tls12 | SslProtocols.Tls13, true); }
            catch { ssl.Dispose(); throw; }
            return ssl;
        }

        static string Who(X509Certificate2 mine) { return mine == null ? "" : "#" + mine.Thumbprint; }

        void SendSyslog(PolicySiem s, List<JsonObject> batch)
        {
            string url = s.Syslog;
            Uri u = new Uri(url);
            X509Certificate2 mine = u.Scheme == "tls" ? Mine(s) : null;
            if (url + Who(mine) != connectedTo) { Close(); connectedTo = url + Who(mine); }   // a new target or certificate
            if (u.Scheme == "udp")
            {
                if (udp == null) { udp = new UdpClient(); udp.Connect(u.Host, u.Port); }
                foreach (JsonObject e in batch)
                {
                    // RFC 5426: keep datagrams small (2 KB); drop the details first, then cut the message.
                    byte[] b = Encoding.UTF8.GetBytes(Syslog(e));
                    if (b.Length > UdpMax) b = Encoding.UTF8.GetBytes(Syslog(Trim(e)));
                    if (b.Length > UdpMax) Array.Resize(ref b, UdpMax);
                    udp.Send(b, b.Length);
                }
                return;
            }
            Task<int> w = watch;   // Close() on another thread can null the field
            if (stream != null && w != null && w.IsCompleted && !(w.Status == TaskStatus.RanToCompletion && w.Result > 0))
            {
                string keep = connectedTo; Close(); connectedTo = keep;   // the collector ended the connection between batches: a new one, quietly
                Interlocked.Increment(ref Reconnects);   // shown in status (margins.siem.reconnects): a collector that drops every connection stands out
                Log.Debug("siem: the collector closed an idle connection; reconnecting");
            }
            if (stream == null)
            {
                tcp = new TcpClient(); tcp.NoDelay = true; tcp.SendTimeout = SyslogTimeoutMs; tcp.ReceiveTimeout = SyslogTimeoutMs;   // a stalled collector can't hang the export
                System.Diagnostics.Stopwatch rtt = System.Diagnostics.Stopwatch.StartNew();
                if (!tcp.ConnectAsync(u.Host, u.Port).Wait(10000)) throw new IOException("timed out connecting to " + u.Host);
                long connectMs = rtt.ElapsedMilliseconds;
                stream = tcp.GetStream();
                SslStream ssl = u.Scheme == "tls" ? OpenTls(stream, u.Host, mine, CollectorCheck) : null;
                if (ssl != null) stream = ssl;
                Watch();
                // Deliberate: the export thread waits here once per new connection, so a refusal (TLS 1.3 client certificate)
                // or an accept-then-close (imtcp over MaxSessions) is seen before anything is written. Do not remove it.
                Task.WhenAny(watch, Task.Delay((int)Math.Min(SettleMaxMs, Math.Max(SettleMinMs, 4 * connectMs)))).Wait();
            }
            Check(mine != null);
            StringBuilder sb = new StringBuilder();
            foreach (JsonObject e in batch) { string m = Syslog(e); sb.Append(Encoding.UTF8.GetByteCount(m)).Append(' ').Append(m); }   // RFC 6587 octet counting
            byte[] all = Encoding.UTF8.GetBytes(sb.ToString());
            stream.Write(all, 0, all.Length); stream.Flush();
        }

        // ------------------------------------------------------------------ R4: RELP (librelp / rsyslog imrelp)
        // Frame: TXNR SP COMMAND SP DATALEN [SP DATA] LF. txnr starts at 1 in each session and wraps at 999999999.
        // The collector answers every command with "TXNR rsp LEN 200 OK" (in order); "0 serverclose 0" ends the session.

        public const int RelpWindow = 32;
        Stream relp; TcpClient relpTcp; string relpTo; int relpTxnr;
        long poisonAt = -1; int poisonCount; bool poisonAlerted;

        void RelpConnect(string url, X509Certificate2 mine)
        {
            Uri u = new Uri(url);
            relpTcp = new TcpClient(); relpTcp.NoDelay = true; relpTcp.SendTimeout = RelpRspTimeoutMs; relpTcp.ReceiveTimeout = RelpRspTimeoutMs;
            if (!relpTcp.ConnectAsync(u.Host, u.Port).Wait(RelpConnectTimeoutMs)) throw new IOException("timed out connecting to " + u.Host);
            relp = relpTcp.GetStream();
            if (u.Scheme == "relps")
            {
                // Same as tls://: the system trust store, the host name and revocation; our client certificate if set.
                relp = OpenTls(relp, u.Host, mine, CollectorCheck);
            }
            relpTo = url + Who(mine); relpTxnr = 0;
            int t = RelpSend("open", "relp_version=0\nrelp_software=keyway," + KeywayServer.Version + "\ncommands=syslog");
            string data;
            int got = RelpReadRsp(out data);
            if (got != t) throw new IOException("RELP: the answer to open has txnr " + got + ", expected " + t);
            if (!data.StartsWith("200")) throw new IOException("RELP: the collector refused open: " + Short(data));
            bool syslog = false;
            foreach (string line in data.Split('\n')) if (line.StartsWith("commands=") && line.Substring(9).Split(',').Contains("syslog")) syslog = true;
            if (!syslog) throw new IOException("RELP: the collector does not offer the syslog command");
        }

        static string Short(string s) { s = s.Replace('\n', ' '); return s.Length > 120 ? s.Substring(0, 120) : s; }

        int RelpSend(string command, string data)
        {
            relpTxnr = relpTxnr >= 999999999 ? 1 : relpTxnr + 1;
            byte[] d = Encoding.UTF8.GetBytes(data ?? "");
            byte[] head = Encoding.ASCII.GetBytes(relpTxnr + " " + command + " " + d.Length + (d.Length > 0 ? " " : ""));
            relp.Write(head, 0, head.Length);
            if (d.Length > 0) relp.Write(d, 0, d.Length);
            relp.WriteByte((byte)'\n');
            return relpTxnr;
        }

        int ReadByteOrThrow() { int b = relp.ReadByte(); if (b < 0) throw new IOException("RELP: the collector closed the connection"); return b; }

        string ReadToken(int max)
        {
            StringBuilder sb = new StringBuilder();
            while (true)
            {
                int b = ReadByteOrThrow();
                if (b == ' ' || b == '\n') { if (sb.Length == 0) throw new IOException("RELP: empty header field"); return sb.ToString() + (b == '\n' ? "\n" : ""); }
                if (sb.Length >= max) throw new IOException("RELP: header field too long");
                sb.Append((char)b);
            }
        }

        /// Reads one frame from the collector: returns its txnr and the rsp data. Strict: sizes are limited, anything
        /// but "rsp" (or "serverclose") is a protocol error, and the caller checks the txnr order.
        int RelpReadRsp(out string data)
        {
            string tx = ReadToken(9), cmd = ReadToken(32);
            int txnr;
            if (tx.EndsWith("\n") || !int.TryParse(tx, NumberStyles.None, CultureInfo.InvariantCulture, out txnr)) throw new IOException("RELP: bad txnr");
            string lenTok = cmd.EndsWith("\n") ? null : ReadToken(9);
            cmd = cmd.TrimEnd('\n');
            int len = 0;
            if (lenTok != null)
            {
                bool lf = lenTok.EndsWith("\n");
                if (!int.TryParse(lenTok.TrimEnd('\n'), NumberStyles.None, CultureInfo.InvariantCulture, out len) || len > 131072) throw new IOException("RELP: bad data length");
                if (lf && len != 0) throw new IOException("RELP: missing data");
                byte[] d = new byte[len];
                int got = 0;
                while (got < len) { int n = relp.Read(d, got, len - got); if (n <= 0) throw new IOException("RELP: the collector closed the connection"); got += n; }
                data = Encoding.UTF8.GetString(d);
                if (!lf && ReadByteOrThrow() != '\n') throw new IOException("RELP: missing frame trailer");
            }
            else data = "";
            if (cmd == "serverclose") throw new IOException("RELP: the collector closed the session (serverclose)");
            if (cmd != "rsp") throw new IOException("RELP: unexpected command '" + cmd + "' from the collector");
            return txnr;
        }

        /// Sends the batch with up to RelpWindow messages in flight. Returns how many messages, from the start of the
        /// batch, the collector acknowledged with 200; err says why it stopped early.
        int SendRelp(PolicySiem s, List<JsonObject> batch, out string err)
        {
            err = null;
            int max = s.MaxMessageBytes > 0 ? s.MaxMessageBytes : 8192;
            int acked = 0;
            try
            {
                X509Certificate2 mine = s.Syslog.StartsWith("relps") ? Mine(s) : null;
                if (relp == null || relpTo != s.Syslog + Who(mine)) { RelpClose(relp != null); RelpConnect(s.Syslog, mine); }   // a new target or certificate: end the idle session cleanly
                Queue<int> inFlight = new Queue<int>();
                int next = 0;
                while (acked < batch.Count)
                {
                    while (next < batch.Count && inFlight.Count < RelpWindow) { inFlight.Enqueue(RelpSend("syslog", RelpMessage(batch[next], max))); next++; }
                    relp.Flush();
                    string data;
                    int txnr = RelpReadRsp(out data);
                    if (txnr != inFlight.Peek()) throw new IOException("RELP: answer for txnr " + txnr + " while " + inFlight.Peek() + " was expected");
                    inFlight.Dequeue();
                    if (!data.StartsWith("200"))
                    {
                        Poisoned(acked, "the collector refused entry " + batch[acked]["seq"] + ": " + Short(data));
                        throw new IOException("RELP: the collector refused a message: " + Short(data));
                    }
                    acked++;
                    poisonAt = -1; poisonCount = 0; poisonAlerted = false;
                }
            }
            catch (Exception e) { err = e.GetBaseException().Message; RelpClose(false); }   // state unknown: just drop it
            return acked;
        }

        /// The bare RFC 5424 message (no octet-count prefix), cut to the collector's limit: details go first.
        static string RelpMessage(JsonObject e, int max)
        {
            string m = Syslog(e);
            if (Encoding.UTF8.GetByteCount(m) > max) m = Syslog(Trim(e));
            while (Encoding.UTF8.GetByteCount(m) > max) m = m.Substring(0, m.Length - Math.Max(1, (Encoding.UTF8.GetByteCount(m) - max) / 2));
            return m;
        }

        /// P1/P5: the same entry refused again and again would block the export forever: alert and audit it once.
        void Poisoned(int index, string why)
        {
            long at = Offset + index;   // identifies the entry well enough between retries
            if (at != poisonAt) { poisonAt = at; poisonCount = 0; poisonAlerted = false; }
            poisonCount++;
            if (poisonCount >= 3 && !poisonAlerted)
            {
                poisonAlerted = true;
                alert("SIEM export is stuck: " + why + " (refused " + poisonCount + " times; later entries wait behind it)");
                Action<string, JsonObject> t = OnTrouble;
                if (t != null) { JsonObject d = new JsonObject(); d["why"] = why; d["times"] = poisonCount; t("siem.poison", d); }
            }
        }

        /// graceful: the session is idle and healthy (shutdown, or the policy moved the export to another collector), so
        /// end it the RELP way ("close", then its rsp) and, for relps, with a TLS close_notify. rsyslog's imrelp logs a
        /// session that just disappears as an error ("session broken"; found by tools/relp-interop.sh).
        void RelpClose(bool graceful)
        {
            Stream st = relp;
            if (st != null && graceful)
            {
                try { relpTcp.ReceiveTimeout = 2000; relpTcp.SendTimeout = 2000; RelpSend("close", ""); relp.Flush(); string d; RelpReadRsp(out d); } catch (Exception) { }
                SslStream ssl = st as SslStream;
                if (ssl != null) try { ssl.ShutdownAsync().Wait(2000); } catch (Exception) { }
            }
            try { if (st != null) st.Dispose(); } catch (Exception) { }
            try { if (relpTcp != null) relpTcp.Dispose(); } catch (Exception) { }
            relp = null; relpTcp = null; relpTo = null;
        }

        static JsonObject Trim(JsonObject e) { JsonObject c = (JsonObject)e.DeepClone(); c.Remove("details"); c["truncated"] = true; return c; }

        /// Disposes each item on its own thread and waits for all of them until one shared deadline; returns how many were
        /// still running at the deadline. An item that throws is logged and does not hold up the others (vote 12, P4).
        public static int DisposeSideBySide(IList<IDisposable> items, int deadlineMs)
        {
            var closing = new List<Thread>();
            foreach (IDisposable d in items)
            {
                IDisposable g = d;
                var t = new Thread(delegate () { try { g.Dispose(); } catch (Exception ex) { Log.Warn("SIEM export stop: " + ex.Message); } }) { IsBackground = true, Name = "siem-stop" };
                t.Start(); closing.Add(t);
            }
            DateTime until = DateTime.UtcNow.AddMilliseconds(deadlineMs);
            int late = 0;
            foreach (Thread t in closing)
            {
                TimeSpan left = until - DateTime.UtcNow;
                if (!t.Join(left > TimeSpan.Zero ? left : TimeSpan.Zero)) late++;
            }
            return late;
        }

        /// The one environment variable a tenant's siem.tokenEnv may name (panel vote 12, P1): KEYWAY_SIEM_<ORG>_TOKEN, the
        /// tenant id upper-cased with '-' as '_'. Without a limit a tenant admin could name any server variable (another
        /// tenant's token, a cloud key) and have it sent to a collector they choose. An exact name, not a prefix: with a
        /// prefix, "acme" could read "acme-eu"'s KEYWAY_SIEM_ACME_EU_TOKEN (vote 14). Tenant ids are [a-z0-9-]
        /// (ControlServer.CreateTenant), so the mapping is one-to-one. The default tenant may also use KEYWAY_SIEM_TOKEN,
        /// the name the docs used before; no tenant id maps to it.
        public static string TokenEnvFor(string tenant) { return "KEYWAY_SIEM_" + tenant.ToUpperInvariant().Replace('-', '_') + "_TOKEN"; }
        public static bool TokenEnvAllowed(string tenant, string name)
        {
            if (string.IsNullOrEmpty(tenant) || string.IsNullOrEmpty(name)) return false;
            return name == TokenEnvFor(tenant) || (tenant == "default" && name == "KEYWAY_SIEM_TOKEN");
        }

        void SendHttps(PolicySiem s, List<JsonObject> batch)
        {
            JsonArray a = new JsonArray();
            foreach (JsonObject e in batch) a.Add(e.DeepClone());
            HttpRequestMessage m = new HttpRequestMessage(HttpMethod.Post, s.Https);
            m.Content = new StringContent(a.ToJsonString(), Encoding.UTF8, "application/json");
            if (s.TokenEnv != null)
            {
                if (!TokenEnvAllowed(tenant, s.TokenEnv)) throw new InvalidOperationException("siem.tokenEnv " + s.TokenEnv + " is not one this tenant may use: it must be " + TokenEnvFor(tenant));
                string tok = Environment.GetEnvironmentVariable(s.TokenEnv);
                if (string.IsNullOrEmpty(tok)) throw new InvalidOperationException("environment variable " + s.TokenEnv + " (siem.tokenEnv) is not set on the server");
                m.Headers.TryAddWithoutValidation("Authorization", "Bearer " + tok);
            }
            HttpResponseMessage r = http.SendAsync(m).GetAwaiter().GetResult();
            if ((int)r.StatusCode >= 300) throw new IOException("SIEM endpoint answered " + (int)r.StatusCode);
        }

        void Watch()
        {
            watch = stream.ReadAsync(watchBuf, 0, watchBuf.Length);
            watch.ContinueWith(delegate (Task<int> t) { Exception x = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
        }

        /// Before the first write on a new connection: did the collector close it or refuse us? Then nothing is written,
        /// the batch stays in the audit log, and it counts as a failure. (A close between batches just reconnects.)
        void Check(bool withCert)
        {
            Task<int> w = watch;
            if (w == null || !w.IsCompleted) return;
            // Syslog collectors send nothing; bytes that do arrive are discarded unread, on purpose (no protocol to parse).
            if (w.Status == TaskStatus.RanToCompletion && w.Result > 0) { Watch(); return; }
            string why = w.IsFaulted ? w.Exception.GetBaseException().Message : "the collector closed the connection";
            if (withCert) why += "; if this persists, check the collector's permittedPeer against `keyway-server siem client-cert`";
            Close();
            throw new IOException(why + " (nothing written on that connection)");
        }

        void Close()
        {
            try { if (stream != null) stream.Dispose(); } catch (Exception) { }
            try { if (tcp != null) tcp.Dispose(); } catch (Exception) { }
            try { if (udp != null) udp.Dispose(); } catch (Exception) { }
            stream = null; tcp = null; udp = null; connectedTo = null; watch = null;
        }

        /// The export thread owns the RELP stream: wait for it to stop before closing, so "close" never shares the stream
        /// with a batch in flight. If it does not stop in time (stuck in network I/O), the session is just dropped.
        public void Dispose()
        {
            stop = true; Wake();
            bool idle = Thread.CurrentThread == worker || worker.Join(3000);
            RelpClose(idle); Close(); http.Dispose();
        }
    }

    public sealed partial class KeywayServer
    {
        readonly Dictionary<string, SiemForwarder> siem = new Dictionary<string, SiemForwarder>();

        SiemForwarder EnsureSiem(string tenant)
        {
            Policy pol;
            try { pol = PolicyFor(tenant); } catch (Exception) { return null; }
            if (pol == null || pol.Siem == null) return null;
            SiemForwarder f;
            lock (siem)
            {
                if (stop) return null;
                if (!siem.TryGetValue(tenant, out f))
                {
                    if (!System.Text.RegularExpressions.Regex.IsMatch(tenant, "^[A-Za-z0-9_-]{1,64}$")) return null;
                    f = new SiemForwarder(P("audit.jsonl"), tenant, P("siem-" + tenant + ".cursor"),
                        delegate { Policy p = PolicyFor(tenant); return p == null ? null : p.Siem; },
                        delegate (string m) { ThreadPool.QueueUserWorkItem(delegate { Alert(tenant, m, null); }); });
                    f.OnTrouble = delegate (string action, JsonObject d) { Audit.Append(tenant, "keyway", action, null, "failed", d); };   // R4 (P1)
                    f.ClientCert = delegate { return SiemCertFor(tenant); };   // vote 13
                    siem[tenant] = f;
                }
            }
            return f;
        }

        void SiemAppend(JsonObject e)
        {
            SiemForwarder f = EnsureSiem((string)e["tenant"] ?? "default");
            if (f != null) f.Wake();
        }

        readonly HashSet<string> siemLagAlerted = new HashSet<string>();

        /// R4 (P5): an unreachable, timing-out or endlessly reconnecting collector shows up as a growing lag. Alert and
        /// audit (siem.lag) once when it passes siem.maxLagMinutes (default 15), and say when it has caught up again.
        void SiemMonitor(string tenant, Policy pol)
        {
            SiemForwarder f = SiemFor(tenant);
            if (f == null || pol.Siem == null) return;
            long behind = f.BehindSince, max = (pol.Siem.MaxLagMinutes > 0 ? pol.Siem.MaxLagMinutes : 15) * 60L;
            bool late = behind > 0 && Clock.Unix() - behind > max;
            bool was; lock (siemLagAlerted) was = siemLagAlerted.Contains(tenant);
            if (late && !was)
            {
                lock (siemLagAlerted) siemLagAlerted.Add(tenant);
                Audit.Append(tenant, "keyway", "siem.lag", pol.Siem.Syslog ?? pol.Siem.Https, "failed", O("behindSeconds", Clock.Unix() - behind, "maxLagMinutes", max / 60, "failures", f.Failures));
                Alert(tenant, "SIEM export is " + (Clock.Unix() - behind) / 60 + " min behind the audit log (siem.maxLagMinutes " + max / 60 + "); check the collector", null);
            }
            else if (!late && was && behind == 0)
            {
                lock (siemLagAlerted) siemLagAlerted.Remove(tenant);
                Alert(tenant, "SIEM export caught up with the audit log", null);
            }
        }

        JsonObject SiemMargin(string tenant, Policy pol)
        {
            SiemForwarder f = SiemFor(tenant);
            if (f == null || pol.Siem == null) return null;
            long behind = f.BehindSince;
            return O("behindSeconds", behind == 0 ? 0 : Clock.Unix() - behind, "maxLagMinutes", pol.Siem.MaxLagMinutes > 0 ? pol.Siem.MaxLagMinutes : 15, "sent", f.Sent, "failures", f.Failures, "reconnects", f.Reconnects,
                "clientCert", pol.Siem.ClientCert == "generated" ? SiemCertMargin(tenant) : null);   // vote 13
        }


        // ------------------------------------------------------------------ vote 13: the organization's SIEM client certificate
        readonly Dictionary<string, X509Certificate2> siemCerts = new Dictionary<string, X509Certificate2>();
        readonly HashSet<string> siemCertAlerted = new HashSet<string>();   // "TENANT|unreadable" and "TENANT|SHA1|days"
        readonly List<X509Certificate2> siemCertsReplaced = new List<X509Certificate2>();   // disposed at shutdown (vote 14)
        /// One lock for the certificate files of every organization: show, rotate, activate and loading never interleave,
        /// so a key and its certificate are never read half-switched (vote 14). These calls are rare.
        readonly object siemCertFiles = new object();
        int siemCertGen;   // bumped by activate, under lock (siemCerts)

        public SiemClientCert SiemCertStore(string tenant) { return new SiemClientCert(TenantDir(tenant), tenant); }

        /// The active certificate with its key, loaded once and kept until `activate` or shutdown. A key that cannot be
        /// unlocked (a data folder restored on another host) is alerted and audited once, and never silently replaced.
        X509Certificate2 SiemCertFor(string tenant)
        {
            X509Certificate2 c;
            int gen;
            lock (siemCerts) { if (siemCerts.TryGetValue(tenant, out c)) return c; gen = siemCertGen; }
            // Loaded outside the cache lock: activate holds the file lock and then takes the cache lock, never the reverse.
            try { lock (siemCertFiles) c = SiemCertStore(tenant).LoadForTls(); }
            catch (Exception ex)
            {
                bool first; lock (siemCertAlerted) first = siemCertAlerted.Add(tenant + "|unreadable");
                if (first)
                {
                    string subj = null, sha1 = null;   // the certificate file is usually readable when its key is not
                    try { using (X509Certificate2 pem = SiemCertStore(tenant).Read(false)) if (pem != null) { subj = pem.Subject; sha1 = SiemClientCert.Sha1(pem); } } catch (Exception) { }
                    Audit.Append(tenant, "keyway", "siem.clientcert.unreadable", null, "failed", O("error", ex.Message, "subject", subj, "sha1", sha1));
                    string why = ex.Message;
                    ThreadPool.QueueUserWorkItem(delegate { Alert(tenant, "SIEM export stopped: " + why, null); });   // webhooks off this thread
                }
                throw;
            }
            lock (siemCertAlerted) siemCertAlerted.Remove(tenant + "|unreadable");
            lock (siemCerts)
            {
                X509Certificate2 other;
                if (siemCerts.TryGetValue(tenant, out other)) { c.Dispose(); return other; }   // another thread won the race
                if (gen != siemCertGen) { siemCertsReplaced.Add(c); return c; }   // activate ran meanwhile: use once, load again next time
                siemCerts[tenant] = c;
                return c;
            }
        }

        /// After `activate`: the next batch loads the new certificate, and the forwarder closes the old session cleanly.
        /// The old certificate object may still be in use by a batch, so it is disposed at shutdown, which removes its
        /// imported key on Windows.
        void SiemCertChanged(string tenant)
        {
            lock (siemCerts) { siemCertGen++; X509Certificate2 old; if (siemCerts.TryGetValue(tenant, out old)) { siemCertsReplaced.Add(old); siemCerts.Remove(tenant); } }
            lock (siemCertAlerted) siemCertAlerted.Remove(tenant + "|unreadable");
            SiemForwarder f = SiemFor(tenant);
            if (f != null) f.Wake();
        }

        /// siem.clientcert: show (creating the certificate if there is none), rotate (stage a new one) or activate.
        JsonObject SiemClientCertCall(string tenant, string actor, string action) { lock (siemCertFiles) return SiemClientCertCallLocked(tenant, actor, action); }

        JsonObject SiemClientCertCallLocked(string tenant, string actor, string action)
        {
            SiemClientCert st = SiemCertStore(tenant);
            using (X509Certificate2 before = st.Read(false))
            {
                switch (action ?? "show")
                {
                    case "show":
                        if (st.Ensure()) using (X509Certificate2 c = st.Read(false))
                            Audit.Append(tenant, actor, "siem.clientcert.create", tenant, "ok", O("subject", c.Subject, "sha1", SiemClientCert.Sha1(c), "sha256", SiemClientCert.Sha256(c)));
                        break;
                    case "rotate":
                        st.Rotate();
                        using (X509Certificate2 a = st.Read(false)) using (X509Certificate2 n = st.Read(true))
                            Audit.Append(tenant, actor, n == null ? "siem.clientcert.create" : "siem.clientcert.rotate", tenant, "ok",
                                O("subject", a.Subject, "sha1", SiemClientCert.Sha1(a), "sha256", SiemClientCert.Sha256(a),
                                  "nextSubject", n == null ? null : n.Subject, "nextSha1", n == null ? null : SiemClientCert.Sha1(n), "next", n == null ? null : SiemClientCert.Sha256(n)));
                        break;
                    case "activate":
                        st.Activate();
                        using (X509Certificate2 a = st.Read(false))
                            Audit.Append(tenant, actor, "siem.clientcert.activate", tenant, "ok", O("subject", a.Subject, "sha1", SiemClientCert.Sha1(a), "sha256", SiemClientCert.Sha256(a),
                                "previousSubject", before == null ? null : before.Subject, "previousSha1", before == null ? null : SiemClientCert.Sha1(before), "previous", before == null ? null : SiemClientCert.Sha256(before)));
                        SiemCertChanged(tenant);
                        break;
                    default:
                        throw new UserFacingException("Unknown action '" + action + "'.", "siem client-cert [show|rotate|activate]");
                }
            }
            using (X509Certificate2 a = st.Read(false)) using (X509Certificate2 n = st.Read(true))
            {
                // The scheme in use, so the CLI prints the rsyslog line for that input: imtcp for tls://, imrelp for relps:// (vote 16).
                Policy pol = PolicyFor(tenant);
                string scheme = pol == null || pol.Siem == null || pol.Siem.Syslog == null ? null : pol.Siem.Syslog.Split(new[] { "://" }, 2, StringSplitOptions.None)[0];
                return O("active", SiemClientCert.Describe(a), "pending", SiemClientCert.Describe(n), "permittedPeer", SiemClientCert.PermittedPeer(a, n), "scheme", scheme);
            }
        }

        /// Expiry warnings at 30, 7 and 1 days left, each once per certificate (alert and siem.clientcert.expiring).
        void SiemCertMonitor(string tenant, Policy pol)
        {
            if (pol.Siem == null || pol.Siem.ClientCert != "generated") return;
            SiemClientCert st = SiemCertStore(tenant);
            if (!st.HasActive) return;
            using (X509Certificate2 c = st.Read(false))
            {
                long left = SiemClientCert.DaysLeft(c);
                foreach (int at in new int[] { 1, 7, 30 })
                {
                    if (left > at) continue;
                    bool first; lock (siemCertAlerted) first = siemCertAlerted.Add(tenant + "|" + SiemClientCert.Sha1(c) + "|" + at);
                    if (!first) break;
                    Audit.Append(tenant, "keyway", "siem.clientcert.expiring", tenant, "failed", O("daysLeft", left, "subject", c.Subject, "sha1", SiemClientCert.Sha1(c), "sha256", SiemClientCert.Sha256(c)));
                    Alert(tenant, "SIEM client certificate " + c.Subject + " (SHA-1 " + SiemClientCert.Sha1(c) + ") " + (left < 0 ? "has expired" : "expires in " + left + " day(s)") +
                        ": run `keyway-server siem client-cert rotate`, add the new fingerprint to the collector, then `activate`", null);
                    break;
                }
            }
        }

        bool Unreadable(string tenant) { lock (siemCertAlerted) return siemCertAlerted.Contains(tenant + "|unreadable"); }

        JsonObject SiemCertMargin(string tenant)
        {
            SiemClientCert st = SiemCertStore(tenant);
            using (X509Certificate2 a = st.Read(false)) using (X509Certificate2 n = st.Read(true))
                return a == null ? null : O("subject", a.Subject, "sha1", SiemClientCert.Sha1(a), "daysLeft", SiemClientCert.DaysLeft(a),
                    "pendingSubject", n == null ? null : n.Subject, "pendingSha1", n == null ? null : SiemClientCert.Sha1(n),
                    "keyUnreadable", Unreadable(tenant));
        }
        public SiemForwarder SiemFor(string tenant)
 { lock (siem) { SiemForwarder f; return siem.TryGetValue(tenant, out f) ? f : null; } }

        /// Each forwarder can take up to about 9 s to stop (3 s for its export thread, then a graceful RELP close and TLS
        /// close_notify), so they stop side by side: shutdown waits for the slowest tenant, not the sum (panel vote 11).
        /// Called after stop is set, so EnsureSiem creates no new forwarder once the list is taken. The 10 s deadline keeps
        /// the whole server stop inside the 20 s service limit (vote 12). A forwarder still closing after it only loses its
        /// graceful close: a standby taking over may then resend a few entries (at-least-once), never lose one.
        void StopSiem()
        {
            List<SiemForwarder> all;
            lock (siem) { all = siem.Values.ToList(); siem.Clear(); }
            int late = SiemForwarder.DisposeSideBySide(all.Cast<IDisposable>().ToList(), 10000);
            if (late > 0) Log.Warn("SIEM export: " + late + " of " + all.Count + " tenants did not close their collector session within 10 s at shutdown");
            // Windows removes the imported keys. A forwarder still closing past the deadline may fail its last handshake.
            lock (siemCerts) { foreach (X509Certificate2 c in siemCerts.Values.Concat(siemCertsReplaced)) c.Dispose(); siemCerts.Clear(); siemCertsReplaced.Clear(); }
        }
    }
}
