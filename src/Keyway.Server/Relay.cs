// SPDX-License-Identifier: AGPL-3.0-only
// Relay (F: relays you can run yourself / BYO routing). Pairs a client and a connector that present the same
// control-signed relay ticket, then splices bytes. It never sees plaintext: the KWP/1 session inside is end-to-end
// between client and connector. Runs inside keyway-server, or standalone (`keyway-server relay`) on the org's own
// network/domain with only the control plane's public key.
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed class RelayHub : IDisposable
    {
        public const int PairTimeoutMs = 30000;
        public const int MaxWaitingPerAddress = 16;   // unpaired sockets per address (IPv6 /64), each holding a valid ticket
        readonly TcpListener l;
        readonly string name;
        readonly Func<PublicKey[]> trusted;
        readonly Dictionary<string, Waiting> waiting = new Dictionary<string, Waiting>();
        readonly Dictionary<string, TcpClient[]> active = new Dictionary<string, TcpClient[]>();
        volatile bool stop;
        public int Port { get; private set; }
        public long Sessions, Bytes;
        public readonly AcceptGate Gate = new AcceptGate("relay", GateSettings.FromEnvironment());   // A19

        sealed class Waiting { public string Role, IpKey; public TcpClient Conn; public TcpClient Peer; public ManualResetEventSlim Paired = new ManualResetEventSlim(false); }

        public RelayHub(string listen, string name, Func<PublicKey[]> trusted)
        {
            string host; int port;
            Wire.SplitHostPort(listen, out host, out port);
            this.name = name; this.trusted = trusted;
            l = new TcpListener(IPAddress.Parse(host == "localhost" ? "127.0.0.1" : host), port);
            l.Start();
            Port = ((IPEndPoint)l.LocalEndpoint).Port;
            Thread t = new Thread(Loop); t.IsBackground = true; t.Name = "kw-relay"; t.Start();
            Log.Info("relay '" + name + "' listening on " + host + ":" + Port);
        }

        void Loop()
        {
            while (!stop)
            {
                TcpClient c;
                try { c = l.AcceptTcpClient(); } catch (Exception) { if (stop) return; continue; }
                AcceptGate.Lease lease = Gate.Admit(c);   // refused before any read or signature check
                if (lease == null) continue;
                c.NoDelay = true;
                Thread t = new Thread(delegate () { Handle(c, lease); }); t.IsBackground = true; t.Start();
            }
        }

        void Handle(TcpClient c, AcceptGate.Lease lease)
        {
            string sid = null;
            try
            {
                // The gate's deadline covers reading and verifying the hello; pairing has its own 30 s limit.
                System.IO.Stream s = c.GetStream();
                byte[] hello = Wire.ReadFrame(s, 64 * 1024);
                if (hello.Length < 4 || Bin.Str(Bin.Slice(hello, 0, 4)) != "KWRL") throw new ProtocolException("not a relay hello");
                byte[][] f = Wire.SplitLp(Bin.Slice(hello, 4, hello.Length - 4), 3, 32 * 1024);
                sid = Bin.Str(f[0]);
                string role = Bin.Str(f[1]);
                if (role != "client" && role != "connector") throw new ProtocolException("bad role");
                Ticket t = Ticket.Verify(Bin.Str(f[2]), "relay", trusted());
                if (t.Get("sid") != sid) throw new ProtocolException("ticket is for another session");
                if (t.Get("relay") != name) throw new ProtocolException("ticket is for relay '" + t.Get("relay") + "', this is '" + name + "'");
                lease.Done();

                Waiting w; bool first;
                lock (waiting)
                {
                    if (waiting.TryGetValue(sid, out w))
                    {
                        if (w.Role == role || w.Peer != null) throw new ProtocolException("session already has a " + role);
                        w.Peer = c; first = false;
                        waiting.Remove(sid);
                    }
                    else
                    {
                        if (waiting.Count > 10000) throw new ProtocolException("relay busy");
                        string ipKey = AcceptGate.KeyFor(AcceptGate.RemoteOf(c));
                        int mine = 0;
                        foreach (Waiting x in waiting.Values) if (x.IpKey == ipKey) mine++;
                        if (mine >= MaxWaitingPerAddress) throw new ProtocolException("too many unpaired sessions from your address");
                        w = new Waiting(); w.Role = role; w.Conn = c; first = true; w.IpKey = ipKey;
                        waiting[sid] = w;
                    }
                }
                if (first)
                {
                    if (!w.Paired.Wait(PairTimeoutMs))
                    {
                        lock (waiting) { Waiting x; if (waiting.TryGetValue(sid, out x) && x == w) waiting.Remove(sid); }
                        if (w.Peer == null) { Wire.WriteFrame(s, Bin.Utf8("ERRthe other side did not arrive within 30 s")); c.Close(); return; }
                    }
                    return; // the second arrival runs the pipe
                }
                Interlocked.Increment(ref Sessions);
                Wire.WriteFrame(w.Conn.GetStream(), Bin.Utf8("OK"));
                Wire.WriteFrame(s, Bin.Utf8("OK"));
                w.Paired.Set();
                Log.Debug("relay paired " + sid);
                lock (active) active[sid] = new TcpClient[] { w.Conn, c };
                string done = sid;
                Pipe.Run(w.Conn.GetStream(), s, delegate (long a, long b) { Interlocked.Add(ref Bytes, a + b); lock (active) active.Remove(done); });
            }
            catch (Exception e)
            {
                lease.Dispose();
                Log.Debug("relay refused " + (sid ?? "?") + ": " + e.Message);
                try { Wire.WriteFrame(c.GetStream(), Bin.Utf8("ERR" + e.Message)); } catch (Exception) { }
                try { c.Close(); } catch (Exception) { }
            }
        }

        /// Drops a paired session (A10 kill switch). The connector also closes its side, so this matters only for speed.
        public bool Kill(string sid)
        {
            TcpClient[] pair;
            lock (active) { if (!active.TryGetValue(sid, out pair)) return false; active.Remove(sid); }
            foreach (TcpClient x in pair) { try { x.Close(); } catch (Exception) { } }
            Log.Debug("relay dropped " + sid);
            return true;
        }

        public void Dispose() { stop = true; try { l.Stop(); } catch (Exception) { } }
    }
}
