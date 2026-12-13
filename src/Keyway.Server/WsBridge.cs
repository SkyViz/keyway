// SPDX-License-Identifier: AGPL-3.0-only
// F4: WebSocket front door. Accepts ws:// (or wss:// with a certificate) on one port and bridges
//   /control -> the control listener, /relay -> the built-in relay
// inside this process. KWP/1 runs end to end through it, so the bridge sees only ciphertext. Off unless
// `serve --ws 127.0.0.1:7445`; loopback unless --ws-public; every connection passes its own AcceptGate (C2).
using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed class WsBridge : IDisposable
    {
        readonly TcpListener l;
        readonly X509Certificate2 cert;
        readonly Func<string, IPEndPoint> target;   // path -> local listener
        volatile bool stop;
        public readonly AcceptGate Gate = new AcceptGate("ws", GateSettings.FromEnvironment());
        public int Port { get; private set; }
        public long Bridged;

        public WsBridge(string listen, bool allowPublic, X509Certificate2 cert, Func<string, IPEndPoint> target)
        {
            string host; int port;
            Wire.SplitHostPort(listen, out host, out port);
            IPAddress ip = host == "localhost" ? IPAddress.Loopback : IPAddress.Parse(host);
            if (!IPAddress.IsLoopback(ip) && !allowPublic)
                throw new UserFacingException("Refusing to serve WebSocket on " + listen + ".", "It listens on 127.0.0.1 unless you add --ws-public.");
            this.cert = cert; this.target = target;
            l = new TcpListener(ip, port);
            l.Start();
            Port = ((IPEndPoint)l.LocalEndpoint).Port;
            Thread t = new Thread(Loop); t.IsBackground = true; t.Name = "kw-ws"; t.Start();
        }

        void Loop()
        {
            while (!stop)
            {
                TcpClient c;
                try { c = l.AcceptTcpClient(); } catch (Exception) { if (stop) return; continue; }
                AcceptGate.Lease lease = Gate.Admit(c);
                if (lease == null) continue;
                Thread t = new Thread(delegate () { Serve(c, lease); }); t.IsBackground = true; t.Start();
            }
        }

        void Serve(TcpClient c, AcceptGate.Lease lease)
        {
            TcpClient back = null;
            int localPort = 0;
            try
            {
                IPAddress real = ((IPEndPoint)c.Client.RemoteEndPoint).Address;
                Stream s = c.GetStream();
                if (cert != null)
                {
                    SslStream ssl = new SslStream(s, false);
                    ssl.AuthenticateAsServer(cert, false, SslProtocols.Tls12 | SslProtocols.Tls13, false);
                    s = ssl;
                }
                string path = Transport.AcceptUpgrade(s);
                IPEndPoint to = path == null ? null : target(path.Split('?')[0]);
                if (to == null) { lease.Dispose(); c.Close(); return; }
                lease.Done();   // the inner listener's own gate covers the KWP/1 handshake from here
                back = new TcpClient(to.AddressFamily);
                back.NoDelay = true;
                back.Client.Bind(new IPEndPoint(IPAddress.IsLoopback(to.Address) ? to.Address : IPAddress.Any, 0));
                localPort = ((IPEndPoint)back.Client.LocalEndPoint).Port;
                AcceptGate.Bridged[localPort] = real;
                back.Connect(to);
                Interlocked.Increment(ref Bridged);
                WsStream ws = new WsStream(WebSocket.CreateFromStream(s, true, Transport.SubProtocol, TimeSpan.FromSeconds(25)));
                NetworkStream bs = back.GetStream();
                Thread up = new Thread(delegate () { Pump(ws, bs); try { back.Client.Shutdown(SocketShutdown.Send); } catch (Exception) { } });
                up.IsBackground = true; up.Start();
                Pump(bs, ws);
                up.Join(5000);
                ws.Dispose();
            }
            catch (Exception e) { lease.Dispose(); Log.Debug("ws: " + e.Message); }
            finally
            {
                if (localPort != 0) { IPAddress x; AcceptGate.Bridged.TryRemove(localPort, out x); }
                try { if (back != null) back.Close(); } catch (Exception) { }
                try { c.Close(); } catch (Exception) { }
            }
        }

        static void Pump(Stream from, Stream to)
        {
            byte[] b = new byte[32768];
            try { int n; while ((n = from.Read(b, 0, b.Length)) > 0) { to.Write(b, 0, n); to.Flush(); } }
            catch (Exception) { }
        }

        public void Dispose() { stop = true; try { l.Stop(); } catch (Exception) { } }
    }
}
