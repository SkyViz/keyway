// SPDX-License-Identifier: Apache-2.0
// A deliberately small HTTP/1.1 server for the console and local APIs. No http.sys (needs no admin rights),
// one request per connection, bounded headers and body, security headers on every response.
// Binds to loopback unless the caller explicitly allows otherwise (put a TLS reverse proxy in front for remote use).
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Keyway.Core
{
    public sealed class HttpReq
    {
        public string Method, Path, Query;
        public System.Net.IPAddress RemoteIp;
        public string Q(string name)
        {
            foreach (string kv in (Query ?? "").Split('&'))
            {
                int e = kv.IndexOf('=');
                string k = e < 0 ? kv : kv.Substring(0, e);
                if (Uri.UnescapeDataString(k) == name) return e < 0 ? "" : Uri.UnescapeDataString(kv.Substring(e + 1).Replace('+', ' '));
            }
            return null;
        }
        public Dictionary<string, string> Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public byte[] Body = new byte[0];
        public string Header(string k) { string v; return Headers.TryGetValue(k, out v) ? v : null; }
        public string Cookie(string name)
        {
            string c = Header("Cookie");
            if (c == null) return null;
            foreach (string part in c.Split(';'))
            {
                int i = part.IndexOf('=');
                if (i > 0 && part.Substring(0, i).Trim() == name) return part.Substring(i + 1).Trim();
            }
            return null;
        }
    }

    public sealed class HttpResp
    {
        public int Status = 200;
        public string ContentType = "application/json; charset=utf-8";
        public byte[] Body = new byte[0];
        public List<string> ExtraHeaders = new List<string>();
        /// A15: proxied application responses carry their own security headers; only framing and length are added.
        public bool Raw;
        public static HttpResp Json(int status, string json) { HttpResp r = new HttpResp(); r.Status = status; r.Body = Bin.Utf8(json); return r; }
        public static HttpResp Text(int status, string ct, string text) { HttpResp r = new HttpResp(); r.Status = status; r.ContentType = ct; r.Body = Bin.Utf8(text); return r; }
    }

    public sealed class HttpLite : IDisposable
    {
        readonly TcpListener l;
        readonly Func<HttpReq, HttpResp> handler;
        readonly AcceptGate gate;
        readonly System.Security.Cryptography.X509Certificates.X509Certificate2 cert;
        volatile bool stop;
        public bool Tls { get { return cert != null; } }
        public int Port { get; private set; }

        public HttpLite(string hostPort, Func<HttpReq, HttpResp> handler, bool allowNonLoopback) : this(hostPort, handler, allowNonLoopback, null, null) { }

        /// gate: A19 admission control (rate and in-progress caps) for listeners that may face a network.
        /// cert: serve HTTPS (TLS 1.2/1.3, classical: a D5 exception) with this certificate and private key.
        public HttpLite(string hostPort, Func<HttpReq, HttpResp> handler, bool allowNonLoopback, AcceptGate gate,
                        System.Security.Cryptography.X509Certificates.X509Certificate2 cert)
        {
            this.gate = gate; this.cert = cert;
            string host; int port;
            Wire.SplitHostPort(hostPort, out host, out port);
            IPAddress ip = host == "localhost" ? IPAddress.Loopback : IPAddress.Parse(host);
            if (!IPAddress.IsLoopback(ip) && !allowNonLoopback)
                throw new UserFacingException("Refusing to serve the console on " + hostPort + ".", "The console listens on 127.0.0.1 only; put a TLS reverse proxy in front of it for remote use.");
            this.handler = handler;
            l = new TcpListener(ip, port);
            l.Start();
            Port = ((IPEndPoint)l.LocalEndpoint).Port;
            Thread t = new Thread(Loop); t.IsBackground = true; t.Name = "kw-http"; t.Start();
        }

        void Loop()
        {
            while (!stop)
            {
                TcpClient c;
                try { c = l.AcceptTcpClient(); } catch (Exception) { if (stop) return; continue; }
                AcceptGate.Lease lease = null;
                if (gate != null) { lease = gate.Admit(c); if (lease == null) continue; }
                ThreadPool.QueueUserWorkItem(delegate { Serve(c, lease); });
            }
        }

        static string ReadLine(Stream s, int max)
        {
            StringBuilder sb = new StringBuilder();
            while (true)
            {
                int b = s.ReadByte();
                if (b < 0) throw new EndOfStreamException();
                if (b == '\n') break;
                if (b != '\r') sb.Append((char)b);
                if (sb.Length > max) throw new ProtocolException("header line too long");
            }
            return sb.ToString();
        }

        static readonly Dictionary<int, string> Reasons = new Dictionary<int, string> {
            { 200, "OK" }, { 204, "No Content" }, { 302, "Found" }, { 304, "Not Modified" }, { 400, "Bad Request" }, { 401, "Unauthorized" }, { 403, "Forbidden" },
            { 404, "Not Found" }, { 405, "Method Not Allowed" }, { 413, "Payload Too Large" }, { 429, "Too Many Requests" }, { 500, "Internal Server Error" } };

        void Serve(TcpClient c, AcceptGate.Lease lease)
        {
            using (c)
            {
                HttpResp resp;
                Stream s = c.GetStream();
                c.ReceiveTimeout = 10000; c.SendTimeout = 10000;
                try
                {
                    if (cert != null)
                    {
                        System.Net.Security.SslStream ssl = new System.Net.Security.SslStream(s, false);
                        ssl.AuthenticateAsServer(cert, false, System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13, false);
                        s = ssl;
                    }
                    HttpReq req = new HttpReq();
                    try { req.RemoteIp = ((IPEndPoint)c.Client.RemoteEndPoint).Address; } catch (Exception) { }
                    string[] rl = ReadLine(s, 8192).Split(' ');
                    if (rl.Length != 3) throw new ProtocolException("bad request line");
                    req.Method = rl[0];
                    int q = rl[1].IndexOf('?');
                    req.Path = q < 0 ? rl[1] : rl[1].Substring(0, q);
                    req.Query = q < 0 ? "" : rl[1].Substring(q + 1);
                    for (int i = 0; i < 100; i++)
                    {
                        string h = ReadLine(s, 8192);
                        if (h.Length == 0) break;
                        int k = h.IndexOf(':');
                        if (k > 0) req.Headers[h.Substring(0, k).Trim()] = h.Substring(k + 1).Trim();
                    }
                    int len;
                    if (int.TryParse(req.Header("Content-Length") ?? "0", out len) && len > 0)
                    {
                        if (len > 1024 * 1024) throw new ProtocolException("body too large");
                        req.Body = new byte[len];
                        Bin.ReadExactly(s, req.Body, 0, len);
                    }
                    if (lease != null) lease.Done();
                    resp = handler(req);
                }
                catch (ProtocolException e) { resp = HttpResp.Json(400, "{\"error\":\"" + e.Message + "\"}"); }
                catch (EndOfStreamException) { if (lease != null) lease.Dispose(); return; }
                catch (System.Security.Authentication.AuthenticationException) { if (lease != null) lease.Dispose(); return; }
                catch (IOException) { if (lease != null) lease.Dispose(); return; }
                catch (Exception e) { Log.Warn("http: " + e.Message); resp = HttpResp.Json(500, "{\"error\":\"internal error\"}"); }
                if (lease != null) lease.Dispose();
                try
                {
                    string reason; if (!Reasons.TryGetValue(resp.Status, out reason)) reason = "Status";
                    StringBuilder h = new StringBuilder();
                    h.Append("HTTP/1.1 ").Append(resp.Status).Append(' ').Append(reason).Append("\r\n");
                    h.Append("Content-Type: ").Append(resp.ContentType).Append("\r\n");
                    if (resp.Status != 304) h.Append("Content-Length: ").Append(resp.Body.Length).Append("\r\n");   // a 304 must not claim a 0-byte body (RFC 9110 8.6)
                    h.Append("Connection: close\r\n");
                    if (!resp.Raw)
                    {
                        h.Append("Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n");
                        h.Append("Referrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n");
                    }
                    foreach (string x in resp.ExtraHeaders) h.Append(x).Append("\r\n");
                    h.Append("\r\n");
                    byte[] hb = Encoding.ASCII.GetBytes(h.ToString());
                    s.Write(hb, 0, hb.Length);
                    // Vote 8 (P2): 64 KB writes, so the 10 s send timeout applies to each piece, not to a whole large body on a slow link.
                    for (int off = 0; off < resp.Body.Length; off += 65536) s.Write(resp.Body, off, Math.Min(65536, resp.Body.Length - off));
                    s.Flush();
                }
                catch (Exception) { }
            }
        }

        public void Dispose() { stop = true; try { l.Stop(); } catch (Exception) { } }
    }
}
