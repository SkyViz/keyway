// SPDX-License-Identifier: AGPL-3.0-only
// A18: audit entries to a SIEM, per tenant (policy "siem"). The forwarder reads the signed audit log itself, from a
// cursor (byte offset) saved in data/siem-TENANT.cursor after each batch the SIEM accepted, so delivery is
// at-least-once across crashes and restarts and nothing is dropped while the SIEM is down (the log is the queue).
// Export starts with the entries written after siem is first turned on; history is not back-filled.
// D5 exception: syslog TLS and HTTPS are classical TLS.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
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
        readonly object wake = new object();
        volatile bool stop, pending;
        long offset;
        public long Sent, Failures;
        public long Offset { get { return Interlocked.Read(ref offset); } }
        Stream stream; TcpClient tcp; UdpClient udp; string connectedTo;

        public SiemForwarder(string auditPath, string tenant, string cursorPath, Func<PolicySiem> settings, Action<string> alert)
        {
            this.auditPath = auditPath; this.tenant = tenant; this.cursorPath = cursorPath; this.settings = settings; this.alert = alert;
            http.Timeout = TimeSpan.FromSeconds(15);
            long saved;
            if (File.Exists(cursorPath) && long.TryParse(File.ReadAllText(cursorPath).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out saved)) offset = saved;
            else { offset = File.Exists(auditPath) ? new FileInfo(auditPath).Length : 0; SaveCursor(); }
            Thread t = new Thread(Loop); t.IsBackground = true; t.Name = "kw-siem-" + tenant; t.Start();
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
        List<JsonObject> ReadBatch(out long end)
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
                        if ((string)body["tenant"] == tenant) batch.Add(body);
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
                    try { batch = ReadBatch(out end); } catch (IOException) { break; }
                    if (end == Offset) break;   // nothing new
                    try
                    {
                        if (batch.Count > 0)
                        {
                            if (s.Syslog != null) SendSyslog(s.Syslog, batch);
                            if (s.Https != null) SendHttps(s, batch);
                            Interlocked.Add(ref Sent, batch.Count);
                        }
                        Interlocked.Exchange(ref offset, end);
                        SaveCursor();   // after the SIEM accepted: a crash before this resends (at-least-once)
                        backoff = 1;
                    }
                    catch (Exception ex)
                    {
                        Interlocked.Increment(ref Failures);
                        Log.Debug("siem: " + ex.Message);
                        Close();
                        if (Failures % 20 == 1) alert("SIEM export failing (entries wait in the audit log): " + ex.GetBaseException().Message);
                        for (int i = 0; i < backoff * 10 && !stop; i++) Thread.Sleep(100);
                        backoff = Math.Min(backoff * 2, 30);
                        break;
                    }
                }
            }
        }

        void SendSyslog(string url, List<JsonObject> batch)
        {
            Uri u = new Uri(url);
            if (url != connectedTo) { Close(); connectedTo = url; }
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
            if (stream == null)
            {
                tcp = new TcpClient(); tcp.NoDelay = true; tcp.SendTimeout = 15000; tcp.ReceiveTimeout = 15000;   // a stalled collector can't hang the export
                if (!tcp.ConnectAsync(u.Host, u.Port).Wait(10000)) throw new IOException("timed out connecting to " + u.Host);
                stream = tcp.GetStream();
                if (u.Scheme == "tls") { SslStream ssl = new SslStream(stream, false); ssl.AuthenticateAsClient(u.Host, null, SslProtocols.Tls12 | SslProtocols.Tls13, true); stream = ssl; }
            }
            StringBuilder sb = new StringBuilder();
            foreach (JsonObject e in batch) { string m = Syslog(e); sb.Append(Encoding.UTF8.GetByteCount(m)).Append(' ').Append(m); }   // RFC 6587 octet counting
            byte[] all = Encoding.UTF8.GetBytes(sb.ToString());
            stream.Write(all, 0, all.Length); stream.Flush();
        }

        static JsonObject Trim(JsonObject e) { JsonObject c = (JsonObject)e.DeepClone(); c.Remove("details"); c["truncated"] = true; return c; }

        void SendHttps(PolicySiem s, List<JsonObject> batch)
        {
            JsonArray a = new JsonArray();
            foreach (JsonObject e in batch) a.Add(e.DeepClone());
            HttpRequestMessage m = new HttpRequestMessage(HttpMethod.Post, s.Https);
            m.Content = new StringContent(a.ToJsonString(), Encoding.UTF8, "application/json");
            if (s.TokenEnv != null)
            {
                string tok = Environment.GetEnvironmentVariable(s.TokenEnv);
                if (string.IsNullOrEmpty(tok)) throw new InvalidOperationException("environment variable " + s.TokenEnv + " (siem.tokenEnv) is not set on the server");
                m.Headers.TryAddWithoutValidation("Authorization", "Bearer " + tok);
            }
            HttpResponseMessage r = http.SendAsync(m).GetAwaiter().GetResult();
            if ((int)r.StatusCode >= 300) throw new IOException("SIEM endpoint answered " + (int)r.StatusCode);
        }

        void Close()
        {
            try { if (stream != null) stream.Dispose(); } catch (Exception) { }
            try { if (tcp != null) tcp.Dispose(); } catch (Exception) { }
            try { if (udp != null) udp.Dispose(); } catch (Exception) { }
            stream = null; tcp = null; udp = null; connectedTo = null;
        }

        public void Dispose() { stop = true; Wake(); Close(); http.Dispose(); }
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

        public SiemForwarder SiemFor(string tenant) { lock (siem) { SiemForwarder f; return siem.TryGetValue(tenant, out f) ? f : null; } }

        void StopSiem() { lock (siem) { foreach (SiemForwarder f in siem.Values) f.Dispose(); siem.Clear(); } }
    }
}
