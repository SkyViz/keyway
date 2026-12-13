// SPDX-License-Identifier: Apache-2.0
// F4 fallback transports. KWP/1 runs unchanged inside any of them:
//   host:port                plain TCP (through an HTTP CONNECT proxy when KEYWAY_PROXY is set)
//   ws://host:port/path      WebSocket (for networks that only pass HTTP)
//   wss://host/path          WebSocket over TLS, usually on 443 (through KEYWAY_PROXY or the system proxy)
// An address may list several, separated by commas; they are tried in order ("kw.example.com:7443,wss://kw.example.com/control").
// D5 exception: the outer TLS of wss is classical; KWP/1 inside stays post-quantum hybrid (experimental, unaudited).
using System;
using System.Linq;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace Keyway.Core
{
    public static class Transport
    {
        public const string SubProtocol = "kwp1";

        /// Proxy URL for outbound connections: KEYWAY_PROXY, else HTTPS_PROXY. "none" disables.
        public static string ProxyUrl()
        {
            string p = Environment.GetEnvironmentVariable("KEYWAY_PROXY");
            if (string.IsNullOrEmpty(p)) p = Environment.GetEnvironmentVariable("HTTPS_PROXY") ?? Environment.GetEnvironmentVariable("https_proxy");
            return string.IsNullOrEmpty(p) || p == "none" ? null : p;
        }

        /// Opens the first address that works. `close` releases everything when the caller is done.
        public static Stream Open(string addresses, int timeoutMs, out IDisposable close)
        {
            Exception last = null;
            string[] list = (addresses ?? "").Split(',').Select(x => x.Trim()).Where(x => x.Length > 0).ToArray();
            // With several addresses (HA), a silent first one must not stall every reconnect: share the budget, at least 3 s each.
            int each = list.Length > 1 ? Math.Max(3000, timeoutMs / list.Length) : timeoutMs;
            foreach (string a in list)
            {
                try
                {
                    if (a.StartsWith("ws://") || a.StartsWith("wss://")) return OpenWebSocket(a, each, out close);
                    TcpClient c = DialTcp(a, each);
                    close = c;
                    return c.GetStream();
                }
                catch (Exception e) { last = e; Log.Debug("transport " + a + ": " + e.Message); }
            }
            if (last is UserFacingException) throw last;
            throw new UserFacingException("Could not connect to " + addresses + (last == null ? "" : " (" + last.Message + ")") + ".", "Check the address and your network; behind a web proxy set KEYWAY_PROXY=http://proxy:port.");
        }

        /// TCP, through an HTTP CONNECT proxy when one is configured.
        public static TcpClient DialTcp(string hostPort, int timeoutMs)
        {
            string proxy = ProxyUrl();
            if (proxy == null) return Wire.Dial(hostPort, timeoutMs);
            Uri pu = new Uri(proxy);
            TcpClient c = Wire.Dial(pu.Host + ":" + (pu.Port > 0 ? pu.Port : 3128), timeoutMs);
            try
            {
                NetworkStream s = c.GetStream();
                c.ReceiveTimeout = timeoutMs;
                StringBuilder req = new StringBuilder();
                req.Append("CONNECT ").Append(hostPort).Append(" HTTP/1.1\r\nHost: ").Append(hostPort).Append("\r\n");
                if (!string.IsNullOrEmpty(pu.UserInfo)) req.Append("Proxy-Authorization: Basic ").Append(Convert.ToBase64String(Encoding.UTF8.GetBytes(Uri.UnescapeDataString(pu.UserInfo)))).Append("\r\n");
                req.Append("\r\n");
                byte[] b = Encoding.ASCII.GetBytes(req.ToString());
                s.Write(b, 0, b.Length);
                string status = ReadLine(s);
                while (ReadLine(s).Length > 0) { }
                string[] parts = status.Split(' ');
                if (parts.Length < 2 || parts[1] != "200") throw new UserFacingException("The proxy " + pu.Host + " refused to connect to " + hostPort + " (" + status + ").", "Ask your network admin to allow it, or use a wss:// address.");
                c.ReceiveTimeout = 0;
                return c;
            }
            catch (Exception) { c.Dispose(); throw; }
        }

        static string ReadLine(Stream s)
        {
            StringBuilder sb = new StringBuilder();
            while (true)
            {
                int b = s.ReadByte();
                if (b < 0) throw new EndOfStreamException("proxy closed the connection");
                if (b == '\n') return sb.ToString();
                if (b != '\r') sb.Append((char)b);
                if (sb.Length > 8192) throw new ProtocolException("proxy header too long");
            }
        }

        static Stream OpenWebSocket(string url, int timeoutMs, out IDisposable close)
        {
            ClientWebSocket ws = new ClientWebSocket();
            ws.Options.AddSubProtocol(SubProtocol);
            ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(25);
            string proxy = ProxyUrl();
            if (proxy != null) ws.Options.Proxy = new WebProxy(proxy);
            using (CancellationTokenSource cts = new CancellationTokenSource(timeoutMs))
            {
                try { ws.ConnectAsync(new Uri(url), cts.Token).GetAwaiter().GetResult(); }
                catch (Exception e) { ws.Dispose(); throw new UserFacingException("WebSocket connection to " + url + " failed: " + e.GetBaseException().Message, "Check the URL (wss://host/control) and any proxy in between."); }
            }
            WsStream st = new WsStream(ws);
            close = st;
            return st;
        }

        // ---------------- server side

        /// Reads an HTTP Upgrade request from an accepted socket and answers 101. Returns the request path, or null
        /// (after answering an error) if it was not a valid WebSocket request.
        public static string AcceptUpgrade(Stream s)
        {
            string line = ReadLine(s);
            string[] rl = line.Split(' ');
            Dictionary<string, string> h = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < 64; i++)
            {
                string x = ReadLine(s);
                if (x.Length == 0) break;
                int k = x.IndexOf(':');
                if (k > 0) h[x.Substring(0, k).Trim()] = x.Substring(k + 1).Trim();
            }
            string key, upg;
            if (rl.Length != 3 || rl[0] != "GET" || !h.TryGetValue("Sec-WebSocket-Key", out key) || !h.TryGetValue("Upgrade", out upg) || !upg.Equals("websocket", StringComparison.OrdinalIgnoreCase))
            {
                byte[] no = Encoding.ASCII.GetBytes("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                s.Write(no, 0, no.Length);
                return null;
            }
            string accept;
            using (SHA1 sha = SHA1.Create()) accept = Convert.ToBase64String(sha.ComputeHash(Encoding.ASCII.GetBytes(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
            string resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n";
            string sp;
            if (h.TryGetValue("Sec-WebSocket-Protocol", out sp) && sp.Contains(SubProtocol)) resp += "Sec-WebSocket-Protocol: " + SubProtocol + "\r\n";
            byte[] ok = Encoding.ASCII.GetBytes(resp + "\r\n");
            s.Write(ok, 0, ok.Length);
            return rl[1];
        }
    }

    /// A byte stream over a WebSocket (binary messages; message boundaries are ignored).
    public sealed class WsStream : Stream
    {
        readonly WebSocket ws;
        readonly object sendLock = new object();
        public WsStream(WebSocket ws) { this.ws = ws; }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (count == 0) return 0;
            while (true)
            {
                WebSocketReceiveResult r;
                try { r = ws.ReceiveAsync(new ArraySegment<byte>(buffer, offset, count), CancellationToken.None).GetAwaiter().GetResult(); }
                catch (WebSocketException) { return 0; }
                catch (ObjectDisposedException) { return 0; }
                if (r.MessageType == WebSocketMessageType.Close) { try { ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None).Wait(1000); } catch (Exception) { } return 0; }
                if (r.Count > 0) return r.Count;
            }
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            lock (sendLock)
            {
                try { ws.SendAsync(new ArraySegment<byte>(buffer, offset, count), WebSocketMessageType.Binary, true, CancellationToken.None).GetAwaiter().GetResult(); }
                catch (WebSocketException e) { throw new IOException("WebSocket closed", e); }
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                try { if (ws.State == WebSocketState.Open) ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None).Wait(1000); } catch (Exception) { }
                ws.Dispose();
            }
            base.Dispose(disposing);
        }

        public override bool CanRead { get { return true; } }
        public override bool CanWrite { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override void Flush() { }
        public override long Seek(long o, SeekOrigin so) { throw new NotSupportedException(); }
        public override void SetLength(long v) { throw new NotSupportedException(); }
    }
}
