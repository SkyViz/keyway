// SPDX-License-Identifier: Apache-2.0
// Admission control for every listener that does work before the peer is authenticated (control plane, relay,
// connector direct path). Panel decision A19 (round 2). It runs right after accept and before any read or any
// ML-KEM / ML-DSA work:
//   - per-IP token bucket (default 10 handshakes/s, burst 20; IPv6 keyed by its /64)
//   - per-IP cap on handshakes in progress (default 16) and a global cap (default 64): excess closed at once
//   - one deadline from accept to "handshake done" (default 10 s): defeats slow-loris, unlike a per-read timeout
//   - exemptions (CIDRs) for relays, connectors or an office behind one CGNAT address
//   - refusals are summarized in the log at most once a minute, never logged per connection
// Established connections are NOT capped per IP, so an office with many devices behind one address keeps working.
// No wire change: a stateless cookie / client puzzle is listed under "Not in v1" in PROTOCOL.md.
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;

namespace Keyway.Core
{
    public sealed class GateSettings
    {
        public double RatePerSecond = 10;
        public double Burst = 20;
        public int PerIpHandshakes = 16;
        public int GlobalHandshakes = 64;
        public int HandshakeMs = 10000;
        public List<string> Exempt = new List<string>();   // CIDRs or single addresses

        /// Reads KEYWAY_GATE_* overrides (operators tune limits without a rebuild).
        public static GateSettings FromEnvironment()
        {
            GateSettings g = new GateSettings();
            double d; int i;
            if (double.TryParse(Environment.GetEnvironmentVariable("KEYWAY_GATE_RATE"), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out d) && d > 0) g.RatePerSecond = d;
            if (double.TryParse(Environment.GetEnvironmentVariable("KEYWAY_GATE_BURST"), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out d) && d >= 1) g.Burst = d;
            if (int.TryParse(Environment.GetEnvironmentVariable("KEYWAY_GATE_PER_IP"), out i) && i > 0) g.PerIpHandshakes = i;
            if (int.TryParse(Environment.GetEnvironmentVariable("KEYWAY_GATE_GLOBAL"), out i) && i > 0) g.GlobalHandshakes = i;
            if (int.TryParse(Environment.GetEnvironmentVariable("KEYWAY_GATE_HANDSHAKE_MS"), out i) && i >= 500) g.HandshakeMs = i;
            string ex = Environment.GetEnvironmentVariable("KEYWAY_GATE_EXEMPT");
            if (!string.IsNullOrEmpty(ex)) foreach (string s in ex.Split(',')) if (s.Trim().Length > 0) g.Exempt.Add(s.Trim());
            return g;
        }
    }

    public sealed class AcceptGate
    {
        internal sealed class Bucket { public double Tokens; public long Last; public int InProgress; }

        readonly GateSettings cfg;
        readonly List<IPNetwork> exempt = new List<IPNetwork>();
        readonly Dictionary<string, Bucket> buckets = new Dictionary<string, Bucket>();
        readonly object l = new object();
        readonly string name;
        int inFlight;
        long lastSummary;
        public Func<long> NowMs = delegate { return Environment.TickCount64; };

        // Counters (also reported by `status`).
        public long Accepted, RefusedRate, RefusedPerIp, RefusedGlobal, TimedOut;
        long reportedRefused;

        public AcceptGate(string name, GateSettings settings)
        {
            this.name = name;
            cfg = settings ?? new GateSettings();
            foreach (string e in cfg.Exempt)
            {
                IPNetwork n;
                string s = e.Contains("/") ? e : e + (e.Contains(":") ? "/128" : "/32");
                if (!IPNetwork.TryParse(s, out n)) throw new UserFacingException("Bad exemption '" + e + "' in KEYWAY_GATE_EXEMPT.", "Use addresses or CIDRs, e.g. 203.0.113.7,10.0.0.0/8");
                exempt.Add(n);
            }
        }

        /// F4: connections the in-process WebSocket bridge makes to the control or relay listener, keyed by the bridge's
        /// local port, so limits and logs see the real client address instead of 127.0.0.1.
        public static readonly System.Collections.Concurrent.ConcurrentDictionary<int, IPAddress> Bridged = new System.Collections.Concurrent.ConcurrentDictionary<int, IPAddress>();

        public static IPAddress RemoteOf(TcpClient c)
        {
            IPEndPoint ep = (IPEndPoint)c.Client.RemoteEndPoint;
            IPAddress real;
            if (IPAddress.IsLoopback(ep.Address) && Bridged.TryGetValue(ep.Port, out real)) return real;
            return ep.Address;
        }

        public int InFlight { get { lock (l) return inFlight; } }

        static IPAddress Normalize(IPAddress ip) { return ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip; }

        /// Bucket key: the IPv4 address, or the /64 of an IPv6 address (one customer usually owns a whole /64).
        public static string KeyFor(IPAddress ip)
        {
            ip = Normalize(ip);
            if (ip.AddressFamily != AddressFamily.InterNetworkV6) return ip.ToString();
            byte[] b = ip.GetAddressBytes();
            for (int i = 8; i < 16; i++) b[i] = 0;
            return new IPAddress(b) + "/64";
        }

        bool IsExempt(IPAddress ip)
        {
            ip = Normalize(ip);
            foreach (IPNetwork n in exempt) if (n.Contains(ip)) return true;
            return false;
        }

        /// Decides whether a new connection from ip may start a handshake. On success the lease must be completed
        /// (Done) or disposed; disposing without Done counts as a failed handshake.
        public Lease TryEnter(IPAddress ip, out string refusal)
        {
            refusal = null;
            bool ex = IsExempt(ip);
            string key = KeyFor(ip);
            long now = NowMs();
            lock (l)
            {
                Bucket b;
                if (!buckets.TryGetValue(key, out b)) { b = new Bucket(); b.Tokens = cfg.Burst; b.Last = now; buckets[key] = b; }
                b.Tokens = Math.Min(cfg.Burst, b.Tokens + (now - b.Last) * cfg.RatePerSecond / 1000.0);
                b.Last = now;
                // Exempt sources skip the per-address limits only; they still count against the global cap and the deadline.
                if (inFlight >= cfg.GlobalHandshakes) { RefusedGlobal++; refusal = "server busy"; }
                else if (!ex)
                {
                    if (b.InProgress >= cfg.PerIpHandshakes) { RefusedPerIp++; refusal = "too many handshakes from your address"; }
                    else if (b.Tokens < 1) { RefusedRate++; refusal = "too many new connections from your address"; }
                }
                if (refusal != null) { MaybeSummarize(now); return null; }
                if (!ex) b.Tokens -= 1;
                b.InProgress++; inFlight++; Accepted++;
                if (buckets.Count > 100000) Prune(now);
                return new Lease(this, b);
            }
        }

        /// Accepts and admits in one step for a TcpClient: refused sockets are closed at once (no bytes read, no
        /// crypto), admitted ones get a deadline that closes them if the handshake doesn't finish in time.
        public Lease Admit(TcpClient c)
        {
            IPAddress ip;
            try { ip = RemoteOf(c); }
            catch (Exception) { c.Close(); return null; }
            string why;
            Lease lease = TryEnter(ip, out why);
            if (lease == null) { try { c.Client.Close(0); } catch (Exception) { } c.Close(); return null; }
            lease.Arm(c, cfg.HandshakeMs);
            return lease;
        }

        void MaybeSummarize(long now)
        {
            if (now - lastSummary < 60000) return;
            long total = RefusedRate + RefusedPerIp + RefusedGlobal;
            if (total == reportedRefused) return;
            lastSummary = now;
            Log.Info(name + ": refused " + (total - reportedRefused) + " connections in the last minute (rate " + RefusedRate +
                     ", per-address " + RefusedPerIp + ", busy " + RefusedGlobal + " so far; handshake timeouts " + TimedOut + ")");
            reportedRefused = total;
        }

        void Prune(long now)
        {
            List<string> old = new List<string>();
            foreach (KeyValuePair<string, Bucket> kv in buckets)
                if (kv.Value.InProgress == 0 && now - kv.Value.Last > 120000) old.Add(kv.Key);
            foreach (string k in old) buckets.Remove(k);
        }

        void Release(Bucket b, bool timedOut)
        {
            lock (l)
            {
                b.InProgress--; inFlight--;
                if (timedOut) TimedOut++;
            }
        }

        public sealed class Lease : IDisposable
        {
            readonly AcceptGate g; readonly Bucket b;
            int released;
            Timer deadline;
            internal Lease(AcceptGate g, Bucket b) { this.g = g; this.b = b; }

            internal void Arm(TcpClient c, int ms)
            {
                deadline = new Timer(delegate
                {
                    if (Interlocked.CompareExchange(ref released, 1, 0) == 0)
                    {
                        g.Release(b, true);
                        try { c.Close(); } catch (Exception) { }
                    }
                }, null, ms, Timeout.Infinite);
            }

            /// The peer is authenticated (or the relay hello verified): stop the deadline and free the handshake slot.
            public void Done()
            {
                if (deadline != null) deadline.Dispose();
                if (Interlocked.CompareExchange(ref released, 1, 0) == 0) g.Release(b, false);
            }

            public void Dispose() { Done(); }
        }
    }
}
