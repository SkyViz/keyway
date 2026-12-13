// SPDX-License-Identifier: Apache-2.0
// A23 split DNS on the device: `keyway dns`. NAME.keyway -> 127.77.X.Y, and a forwarder on 127.77.X.Y:PORT (the
// resource's own port) that opens a Keyway session per connection. Listens on a high port on loopback (C5); the OS is
// pointed at it for the keyway domain only (macOS /etc/resolver, systemd-resolved; see docs/PLATFORMS.md). Connections
// to the forwarders pass the same local owner check as `keyway up`: another local user cannot ride your identity.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;

namespace Keyway.Node
{
    public sealed class SplitDns : IDisposable
    {
        readonly Client client;
        readonly UdpClient udp;
        readonly ILocalOwnerCheck owner;
        readonly Action<string> log;
        readonly Dictionary<string, IPAddress> map = new Dictionary<string, IPAddress>();
        readonly Dictionary<string, int> ports = new Dictionary<string, int>();
        readonly List<TcpListener> forwarders = new List<TcpListener>();
        readonly object l = new object();
        long namesAt = -100000;
        volatile bool stop;
        public int Port { get; private set; }
        public long Answered, Refused;

        public SplitDns(Client client, string listen, ILocalOwnerCheck owner, Action<string> log)
        {
            string host; int port;
            Wire.SplitHostPort(listen, out host, out port);
            IPAddress ip = host == "localhost" ? IPAddress.Loopback : IPAddress.Parse(host);
            if (!IPAddress.IsLoopback(ip)) throw new UserFacingException("keyway dns listens on loopback only.", "Use --listen 127.0.0.1:15353");
            if (owner == null) throw new UserFacingException("This OS has no socket owner check, so the per-resource forwarders could be used by any local user.", "Use `keyway up` (SOCKS5 with a per-user secret) instead on this OS.");
            this.client = client; this.owner = owner; this.log = log ?? delegate (string m) { };
            udp = new UdpClient(new IPEndPoint(ip, port));
            Port = ((IPEndPoint)udp.Client.LocalEndPoint).Port;
            Thread t = new Thread(Loop); t.IsBackground = true; t.Name = "kw-dns"; t.Start();
        }

        void Refresh()
        {
            long now = Environment.TickCount64;
            lock (l) if (now - namesAt < 30000) return;
            Dictionary<string, int> fresh = new Dictionary<string, int>();
            foreach (JsonNode n in (JsonArray)client.Call("ls", null))
                if (n["cidr"] == null && n["port"] != null && (bool)n["allowed"]) fresh[((string)n["resource"]).ToLowerInvariant()] = (int)n["port"];
            lock (l) { ports.Clear(); foreach (KeyValuePair<string, int> kv in fresh) ports[kv.Key] = kv.Value; namesAt = now; }
        }

        /// The loopback address for a resource, starting its forwarder the first time. Null when it is not yours.
        public IPAddress Lookup(string name)
        {
            if (name.Contains(".")) return null;
            try { Refresh(); } catch (Exception e) { log("dns: could not refresh names: " + e.Message); }
            lock (l)
            {
                IPAddress ip;
                if (map.TryGetValue(name, out ip)) return ip;
                int port;
                if (!ports.TryGetValue(name, out port)) return null;
                int i = map.Count + 1;
                if (i > 250 * 250) return null;
                ip = new IPAddress(new byte[] { 127, 77, (byte)(i / 250), (byte)(i % 250 + 1) });
                TcpListener fl = new TcpListener(ip, port);
                try { fl.Start(); }
                catch (SocketException e) { log("dns: cannot listen on " + ip + ":" + port + " (" + e.Message + "); on macOS add the alias: sudo ifconfig lo0 alias " + ip); return null; }
                forwarders.Add(fl);
                map[name] = ip;
                string res = name;
                Thread t = new Thread(delegate () { Accept(fl, res); }); t.IsBackground = true; t.Start();
                log(name + ".keyway -> " + ip + ":" + port);
                return ip;
            }
        }

        void Accept(TcpListener fl, string resource)
        {
            while (!stop)
            {
                TcpClient c;
                try { c = fl.AcceptTcpClient(); } catch (Exception) { return; }
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        string detail;
                        OwnerResult o = owner.Check((IPEndPoint)c.Client.RemoteEndPoint, (IPEndPoint)c.Client.LocalEndPoint, out detail);
                        if (o != OwnerResult.SameUser) { Interlocked.Increment(ref Refused); log("refused local connection to " + resource + ".keyway: " + (o == OwnerResult.OtherUser ? "another local user" : "owner unknown") + " (" + detail + ")"); c.Close(); return; }
                        string route; JsonObject info;
                        System.IO.Stream remote = client.Connect(resource, out route, out info);
                        log(resource + ".keyway via " + route);
                        Pipe.Run(c.GetStream(), remote, null);
                    }
                    catch (UserFacingException e) { log("refused: " + e.Message); c.Close(); }
                    catch (Exception e) { log("error: " + e.Message); c.Close(); }
                });
            }
        }

        void Loop()
        {
            byte[] buf = new byte[600];
            while (!stop)
            {
                IPEndPoint from = new IPEndPoint(IPAddress.Any, 0);
                byte[] q;
                try { q = udp.Receive(ref from); } catch (Exception) { if (stop) return; continue; }
                if (!IPAddress.IsLoopback(from.Address)) continue;
                string name; int rcode;
                byte[] r = DnsLite.Answer(q, q.Length, Lookup, out name, out rcode);
                if (r == null) continue;
                if (rcode == DnsLite.NoError) Interlocked.Increment(ref Answered); else Interlocked.Increment(ref Refused);
                try { udp.Send(r, r.Length, from); } catch (Exception) { }
            }
        }

        public void Dispose()
        {
            stop = true;
            try { udp.Close(); } catch (Exception) { }
            lock (l) foreach (TcpListener f in forwarders) try { f.Stop(); } catch (Exception) { }
        }
    }
}
