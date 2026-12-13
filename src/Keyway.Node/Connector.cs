// SPDX-License-Identifier: Apache-2.0
// Connector (F: outbound-only site connector). Keeps one outbound connection to the control plane (no inbound ports),
// and on request dials the relay or accepts a direct connection, verifies the client and its signed ticket end to end,
// then connects to the target inside the site. Optional: session recording sealed to the org's recording key,
// Wake-on-LAN, break-glass grants signed by the org root key (works while the control plane is down).
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;

namespace Keyway.Node
{
    public sealed partial class Connector : IDisposable
    {
        readonly NodeHome h;
        public string DirectListen;            // e.g. "127.0.0.1:7450" (optional)
        public string WolTarget = "255.255.255.255:9";
        public List<string> AllowTargets = new List<string> { "*" };
        public int HeartbeatSeconds = 20;
        public Action<string> OnLog;
        readonly ConcurrentDictionary<string, long> usedSids = new ConcurrentDictionary<string, long>();
        // A10: sessions this connector carries right now, so they can be killed (admin, revoke, max lifetime, reconcile).
        sealed class LiveSess { public Ticket T; public SecureChannel Ch; public TcpClient Target; public string Route; public long Started, MaxUntil; public bool Glass; public Recorder Rec; }
        readonly ConcurrentDictionary<string, LiveSess> live = new ConcurrentDictionary<string, LiveSess>();
        Timer lifetime;
        /// Called once when the control plane says this connector was revoked (the program exits with code 3).
        public Action OnRevoked;
        public int LiveCount { get { return live.Count; } }
        volatile bool stop;
        Mux ctl;
        byte[] recordingPub;
        TcpListener direct;
        public readonly AcceptGate Gate = new AcceptGate("connector direct", GateSettings.FromEnvironment());   // A19
        public int DirectPort { get; private set; }
        public bool Connected { get { Mux m = ctl; return m != null && !m.IsDead; } }

        public Connector(NodeHome h) { this.h = h; }

        void L(string m) { Log.Info(m); if (OnLog != null) OnLog(m); }

        public void Start()
        {
            if (!string.IsNullOrEmpty(DirectListen))
            {
                string host; int port;
                Wire.SplitHostPort(DirectListen, out host, out port);
                direct = new TcpListener(IPAddress.Parse(host), port);
                direct.Start();
                DirectPort = ((IPEndPoint)direct.LocalEndpoint).Port;
                Thread dt = new Thread(DirectLoop); dt.IsBackground = true; dt.Start();
                L("direct path listening on " + host + ":" + DirectPort);
            }
            Thread t = new Thread(ControlLoop); t.IsBackground = true; t.Name = "kw-connector"; t.Start();
            lifetime = new Timer(delegate { EnforceLifetime(); }, null, 1000, 1000);
        }

        public string DirectAddress { get { if (direct == null) return null; string h2; int p; Wire.SplitHostPort(DirectListen, out h2, out p); return h2 + ":" + DirectPort; } }

        void ControlLoop()
        {
            int backoff = 1;
            while (!stop)
            {
                try
                {
                    Mux m = h.Connect(Shares != null ? "share" : "connector");
                    m.OnEvent = OnEvent;
                    m.OnRequest = ControlRequest;
                    JsonObject hello = new JsonObject(); hello["version"] = NodeHome.Version; hello["direct"] = DirectAddress;
                    if (Exit) hello["exit"] = true;
                    if (Shares != null) { JsonArray sa = new JsonArray(); foreach (KeyValuePair<string, string> kv in Shares) { JsonObject so = new JsonObject(); so["name"] = kv.Key; so["target"] = kv.Value; sa.Add(so); } hello["shares"] = sa; }
                    hello["sessions"] = LiveReport();   // reconcile: the server answers with the ones to kill
                    JsonObject r = (JsonObject)m.Call("hello", hello);
                    JsonArray kill = r["kill"] as JsonArray;
                    if (kill != null) foreach (JsonNode k in kill) Kill((string)k["sid"], (string)k["reason"]);
                    recordingPub = r["recordingKey"] == null ? null : Bin.FromB64Url((string)r["recordingKey"]);
                    ctl = m;
                    backoff = 1;
                    StartPublish(m);
                    L("connected to control " + h.Server + " as " + h.Cfg["name"] + " (site " + h.Cfg["site"] + ")");
                    while (!stop && !m.IsDead)
                    {
                        for (int i = 0; i < HeartbeatSeconds * 10 && !stop && !m.IsDead; i++) Thread.Sleep(100);
                        if (!stop && !m.IsDead) m.Call("heartbeat", new JsonObject(), 15000);
                        long now = Clock.Unix();
                        foreach (KeyValuePair<string, long> kv in usedSids) if (kv.Value < now - 600) { long x; usedSids.TryRemove(kv.Key, out x); }
                    }
                }
                catch (UserFacingException e)
                {
                    L("control: " + e.Message);
                    if (e.Message.Contains("revoked"))
                    {
                        stop = true;
                        foreach (string sid in live.Keys) Kill(sid, "this connector was revoked");
                        if (OnRevoked != null) OnRevoked();
                        return;
                    }
                }
                catch (Exception e) { L("control connection failed: " + e.Message); }
                if (stop) return;
                Thread.Sleep(Backoff.JitterMs(backoff));
                backoff = Math.Min(backoff * 2, 30);
            }
        }

        /// F31: the control plane asks for the live recording of a session (only sessions a rule records).
        JsonNode ControlRequest(string method, JsonObject p)
        {
            if (method != "peek") throw new UserFacingException("Unknown request '" + method + "'.", "");
            LiveSess s;
            JsonObject r = new JsonObject();
            if (!live.TryGetValue((string)p["sid"] ?? "", out s)) { r["ended"] = true; return r; }
            if (s.Rec == null) throw new UserFacingException("This session is not recorded, so it cannot be watched.", "Live view works for sessions under a rule with record: true.");
            long next;
            byte[] d = s.Rec.Since(p["since"] == null ? 0 : (long)p["since"], 256 * 1024, out next);
            r["data"] = Convert.ToBase64String(d); r["next"] = next; r["ended"] = false;
            return r;
        }

        void OnEvent(string name, JsonObject p)
        {
            if (name == "dial")
            {
                string sid = (string)p["sid"], relay = (string)p["relay"], rt = (string)p["relayTicket"];
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        IDisposable rc;
                        Stream s = Transport.Open(relay, 10000, out rc);
                        Client.RelayHello(s, sid, "connector", rt);
                        Serve(s, "relay", sid, null);
                    }
                    catch (Exception e) { L("relay session " + sid + " failed: " + e.Message); }
                });
            }
            else if (name == "kill")
            {
                Kill((string)p["sid"], (string)p["reason"] ?? "ended by an admin");
            }
            else if (name == "wake")
            {
                try { SendWol((string)p["mac"], WolTarget); L("sent Wake-on-LAN for " + p["resource"]); }
                catch (Exception e) { L("wake failed: " + e.Message); }
            }
        }

        void DirectLoop()
        {
            while (!stop)
            {
                TcpClient c;
                try { c = direct.AcceptTcpClient(); } catch (Exception) { return; }
                AcceptGate.Lease lease = Gate.Admit(c);   // refused before any read or crypto
                if (lease == null) continue;
                c.NoDelay = true;
                ThreadPool.QueueUserWorkItem(delegate { try { Serve(c.GetStream(), "direct", null, lease); } catch (Exception e) { lease.Dispose(); L("direct session failed: " + e.Message); c.Close(); } });
            }
        }

        static readonly object grantLock = new object();

        /// Break-glass grants live up to 72 h, longer than the in-memory replay window, so their use is recorded on disk.
        bool ClaimGrant(string sid)
        {
            lock (grantLock)
            {
                string f = Path.Combine(h.Dir, "breakglass-used.txt");
                if (File.Exists(f) && File.ReadAllLines(f).Contains(sid)) return false;
                File.AppendAllText(f, sid + "\n");
                return true;
            }
        }

        /// A11: with a lock key pinned in this connector's folder, the client device must carry a lock signature.
        /// The key comes only from local configuration (`lock pin`), never from the control plane.
        string LockRefusal(Ticket t, bool glass)
        {
            string lt;
            PublicKey lp;
            try { lp = NodeLock.Pinned(h.Dir, out lt); }
            catch (Exception e) { return "the pinned lock file can't be read (" + e.Message + "); refusing all sessions until it is fixed"; }
            if (lp == null) return null;
            if (glass) { L("break-glass session (root-signed): the node-signing lock does not apply; logged"); return null; }
            if (t.Get("tenant") != lt) return "the session is for organization '" + t.Get("tenant") + "', but this connector is locked to '" + lt + "'";
            if (!NodeLock.VerifyDevice(lp, lt, t.Get("client"), t.Get("clientLockSig")))
                return "the client device is not signed by this organization's lock key (node-signing lock); an admin signs it offline with: keyway-server lock sign --key LOCKKEY --device ID";
            return null;
        }

        /// T1: a CIDR session is checked against this connector's OWN --allow cidr: entries, never the ticket's data.
        string CidrRefusal(string address)
        {
            IPAddress ip; int port; string why;
            if (!Cidr.TryTarget(address, out ip, out port)) return "target " + address + " is not an IP:port (subnet resources never use names)";
            return Cidr.ConnectorAllows(AllowTargets, ip, port, OwnAddresses(), out why) ? null : why;
        }

        public static List<IPAddress> OwnAddresses()
        {
            List<IPAddress> r = new List<IPAddress>();
            try
            {
                foreach (System.Net.NetworkInformation.NetworkInterface ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                    foreach (System.Net.NetworkInformation.UnicastIPAddressInformation a in ni.GetIPProperties().UnicastAddresses) r.Add(a.Address);
            }
            catch (Exception e) { Log.Debug("could not list local addresses: " + e.Message); }
            return r;
        }

        /// A4: set by `keyway share`: name -> 127.0.0.1:PORT on this device. Only these, only loopback.
        public Dictionary<string, string> Shares;
        /// A14: shares whose target is told the sender (a "KWFROM user" line, from the signed ticket) before the data.
        public HashSet<string> SharesWithSender = new HashSet<string>();
        /// A6: off unless `--exit`. Destinations are resolved HERE and private, loopback, link-local, CGNAT and this
        /// machine's own addresses are refused unless listed in ExitAllowPrivate (CIDRs) (C4).
        public bool Exit;
        public List<string> ExitAllowPrivate = new List<string>();
        /// F8 DNS filtering: domains this exit refuses (each also blocks its subdomains), checked before any lookup.
        public List<string> ExitBlock = new List<string>();

        public static bool ExitBlocked(IEnumerable<string> list, string host)
        {
            string h = (host ?? "").Trim().TrimEnd('.').ToLowerInvariant();
            foreach (string b in list) { string d = b.Trim().TrimEnd('.').ToLowerInvariant(); if (d.Length > 0 && (h == d || h.EndsWith("." + d))) return true; }
            return false;
        }

        /// Reads a blocklist: one domain per line, or hosts-file lines ("0.0.0.0 ads.example"); # starts a comment.
        public static List<string> LoadBlocklist(string path)
        {
            List<string> l = new List<string>();
            foreach (string raw in File.ReadAllLines(path))
            {
                string line = raw; int c = line.IndexOf('#'); if (c >= 0) line = line.Substring(0, c);
                string[] f = line.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (f.Length == 0) continue;
                string d = f.Length > 1 ? f[1] : f[0];
                if (d != "localhost" && d.Contains('.')) l.Add(d);
            }
            return l;
        }

        string ShareRefusal(Ticket t)
        {
            string want;
            if (t.Get("skind") != "share") return "this device only serves what it shares";
            if (!Shares.TryGetValue(t.Get("share") ?? "", out want) || want != t.Get("address")) return "this device does not share '" + t.Get("share") + "' at " + t.Get("address");
            return null;
        }

        public static bool NotPublic(IPAddress ip)
        {
            ip = Cidr.Normalize(ip);
            if (Cidr.IsSpecial(ip)) return true;
            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                // IPv4 embedded in NAT64 (64:ff9b::/96) and 6to4 (2002::/16) addresses: judge the IPv4 address inside
                byte[] a = ip.GetAddressBytes();
                if (a[0] == 0x00 && a[1] == 0x64 && a[2] == 0xff && a[3] == 0x9b && a.Skip(4).Take(8).All(x => x == 0)) return NotPublic(new IPAddress(new byte[] { a[12], a[13], a[14], a[15] }));
                if (a[0] == 0x20 && a[1] == 0x02) return NotPublic(new IPAddress(new byte[] { a[2], a[3], a[4], a[5] }));
            }
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] < 32) || (b[0] == 192 && b[1] == 168) || (b[0] == 100 && b[1] >= 64 && b[1] < 128) || (b[0] == 192 && b[1] == 0 && b[2] == 0) || (b[0] == 198 && (b[1] == 18 || b[1] == 19));
            }
            byte[] v6 = ip.GetAddressBytes();
            return (v6[0] & 0xfe) == 0xfc || ip.IsIPv6SiteLocal || ip.IsIPv6LinkLocal;
        }

        IPEndPoint[] ExitResolve(string hostPort, out string refusal)
        {
            refusal = null;
            string host; int port;
            try { Wire.SplitHostPort(hostPort, out host, out port); } catch (UserFacingException) { refusal = "bad destination " + hostPort; return null; }
            if (ExitBlocked(ExitBlock, host)) { refusal = host + " is blocked by this exit node's domain filter"; return null; }
            IPAddress[] ips;
            IPAddress lit;
            if (IPAddress.TryParse(host, out lit)) ips = new IPAddress[] { lit };
            else
            {
                try { ips = Dns.GetHostAddresses(host); } catch (Exception e) { refusal = "could not resolve " + host + " at the exit: " + e.Message; return null; }
            }
            if (ips.Length == 0) { refusal = "no address for " + host; return null; }
            List<IPAddress> own = OwnAddresses();
            foreach (IPAddress ip0 in ips)
            {
                IPAddress ip = Cidr.Normalize(ip0);
                bool listed = ExitAllowPrivate.Any(c => Cidr.Contains(c, ip));
                if (listed) continue;
                if (NotPublic(ip)) { refusal = host + " resolves to a private or local address (" + ip + "); exit nodes only reach the internet unless --exit-allow-private lists it"; return null; }
                if (own.Any(o => Cidr.Normalize(o).Equals(ip))) { refusal = host + " resolves to this exit node itself (" + ip + "); refused"; return null; }
            }
            // every address was vetted above; the dialer tries them in order (an AAAA answer on an IPv4-only host still works)
            return ips.Select(x => new IPEndPoint(Cidr.Normalize(x), port)).Distinct().ToArray();
        }

        bool TargetAllowed(string address)
        {
            foreach (string a in AllowTargets) if (a == "*" || string.Equals(a, address, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        void Serve(Stream s, string route, string expectedSid, AcceptGate.Lease lease)
        {
            // The gate's deadline (direct path) covers the handshake and the ticket check; it ends before the target is dialled.
            SecureChannel ch = Wire.Accept(s, h.Key, delegate (string purpose, PublicKey k) { return purpose == "session" ? null : "this is a connector; only sessions are accepted"; });
            Ticket t;
            string refusal = null;
            IPEndPoint[] exitTo = null;
            bool exitRefused = false;   // VM test: the exit's own refusals (blocklist, private address) must reach the signed audit log
            try
            {
                string tok = Bin.Str(ch.Receive());
                bool glass = false;
                bool offline = false;
                try { t = Ticket.Verify(tok, "session", h.ServerKey); }
                catch (ProtocolException)
                {
                    if (tok.Length > 6 && Ticket.KindOf(tok) == "offline") { t = Ticket.Verify(tok, "offline", h.ServerKey); offline = true; }
                    else { t = Ticket.Verify(tok, "breakglass", h.RootKey); route += "+breakglass"; glass = true; }
                }
                if (offline)
                {
                    // F64: reusable until it expires, direct path only; each use gets its own session id.
                    if (route != "direct") throw new ProtocolException("offline grants work only on the direct path");
                    t.Body["sid"] = t.Get("sid") + "." + Bin.B64Url(Bin.Random(6));
                    route = "direct+offline";
                }
                if (t.Get("client") != ch.Peer.Fingerprint) refusal = "ticket was issued to another device";
                else if (t.Get("connector") != h.NodeId) refusal = "ticket is for another connector";
                else if (expectedSid != null && t.Get("sid") != expectedSid) refusal = "ticket is for another session";
                else if (glass && !ClaimGrant(t.Get("sid"))) refusal = "ticket already used";
                else if (!usedSids.TryAdd(t.Get("sid"), Clock.Unix())) refusal = "ticket already used";
                else if (Shares != null) refusal = ShareRefusal(t);
                else if (t.Get("skind") == "share") refusal = "this is a connector, not a shared device";
                else if (t.Get("skind") == "cidr") refusal = CidrRefusal(t.Get("address"));
                else if (t.Get("skind") == "exit") { if (!Exit) refusal = "this connector is not an exit node"; else { exitTo = ExitResolve(t.Get("address"), out refusal); exitRefused = refusal != null; } }
                if (refusal == null && Shares == null && t.Get("skind") != "cidr" && t.Get("skind") != "exit" && !TargetAllowed(t.Get("address"))) refusal = "target " + t.Get("address") + " is not in this connector's allow list";
                if (refusal == null) refusal = LockRefusal(t, glass);
            }
            catch (ProtocolException e) { t = null; refusal = e.Message; }
            if (lease != null) lease.Done();
            if (refusal != null)
            {
                L("refused session from " + ch.Peer.Fingerprint + ": " + refusal);
                if (exitRefused) Report(t, "exit", 0, 0, 0, null, "refused at the exit: " + refusal);
                try { ch.Send(Bin.Utf8("ERR" + refusal)); } catch (Exception) { }
                ch.Close();
                return;
            }
            TcpClient target = null;
            try
            {
                if (exitTo == null) target = Wire.Dial(t.Get("address"), 10000);
                else
                {
                    // only the vetted addresses, never a second lookup (no DNS rebinding); each in turn
                    Exception last = null;
                    foreach (IPEndPoint ep in exitTo)
                    {
                        TcpClient tc = new TcpClient(ep.AddressFamily);
                        try { if (tc.ConnectAsync(ep.Address, ep.Port).Wait(Math.Max(2000, 10000 / exitTo.Length))) { target = tc; L("exit: " + t.Get("user") + " -> " + t.Get("address") + " (" + ep + ")"); break; } last = new IOException(ep + " timed out"); }
                        catch (Exception ce) { last = ce.GetBaseException(); }
                        tc.Dispose();
                    }
                    if (target == null) throw last ?? new IOException("timed out");
                }
            }
            catch (Exception e)
            {
                try { ch.Send(Bin.Utf8("ERRthe target " + t.Get("resource") + " (" + t.Get("address") + ") is not reachable from the connector: " + e.Message)); } catch (Exception) { }
                ch.Close();
                Report(t, route, 0, 0, 0, null, "target unreachable");
                return;
            }
            target.NoDelay = true;
            ch.Send(Bin.Utf8("GO"));
            L("session " + t.Get("sid") + ": " + t.Get("user") + " -> " + t.Get("resource") + " via " + route);
            Track(t, ch, target, route);
            Stream ts = target.GetStream();
            if (Shares != null && SharesWithSender.Contains(t.Get("share") ?? "")) { byte[] fromLine = Bin.Utf8("KWFROM " + t.Get("user") + "\n"); ts.Write(fromLine, 0, fromLine.Length); }
            Recorder rec = null;
            if (t.Get("record") == "true" && recordingPub != null) { rec = new Recorder(ts); ts = rec; }
            if (rec != null) { LiveSess lsr; if (live.TryGetValue(t.Get("sid"), out lsr)) lsr.Rec = rec; }
            Stopwatch sw = Stopwatch.StartNew();
            Pipe.Run(new ChannelStream(ch), ts, delegate (long up, long down)
            {
                LiveSess gone; live.TryRemove(t.Get("sid"), out gone);
                string file = null;
                if (rec != null)
                {
                    string dir = Path.Combine(h.Dir, "recordings");
                    Os.CreatePrivateDir(dir);
                    file = Path.Combine(dir, t.Get("sid") + ".kwrec");
                    File.WriteAllBytes(file, SealKey.Seal(recordingPub, rec.Data(), "recording/" + t.Get("sid")));
                }
                Report(t, route, up, down, (int)sw.Elapsed.TotalSeconds, file, null);
            });
        }

        void Track(Ticket t, SecureChannel ch, TcpClient target, string route)
        {
            LiveSess s = new LiveSess();
            s.T = t; s.Ch = ch; s.Target = target; s.Route = route; s.Started = Clock.Unix(); s.Glass = route.Contains("breakglass");
            long max;
            s.MaxUntil = !s.Glass && long.TryParse(t.Get("maxUntil"), out max) ? max : 0;
            if (s.Glass) L("session " + t.Get("sid") + " is break-glass: no maximum lifetime (logged)");
            live[t.Get("sid")] = s;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    Mux m = ctl;
                    if (m == null || m.IsDead) return;   // reported at the next hello instead
                    JsonObject r = (JsonObject)m.Call("session.start", SessionJson(t.Get("sid"), s), 10000);
                    if (r["kill"] != null && r["kill"].ToString() == "true") Kill(t.Get("sid"), "the control plane refused this session");
                }
                catch (Exception e) { Log.Debug("session.start report failed: " + e.Message); }
            });
        }

        static JsonObject SessionJson(string sid, LiveSess s)
        {
            JsonObject o = new JsonObject();
            o["sid"] = sid; o["user"] = s.T.Get("user"); o["resource"] = s.T.Get("resource"); o["client"] = s.T.Get("client");
            o["route"] = s.Route; o["started"] = s.Started; o["maxUntil"] = s.MaxUntil; o["breakGlass"] = s.Glass;
            return o;
        }

        JsonArray LiveReport()
        {
            JsonArray a = new JsonArray();
            foreach (KeyValuePair<string, LiveSess> kv in live) a.Add(SessionJson(kv.Key, kv.Value));
            return a;
        }

        /// Ends a session now: closes the encrypted channel (the client sees EOF) and the target socket.
        public bool Kill(string sid, string reason)
        {
            LiveSess s;
            if (sid == null || !live.TryRemove(sid, out s)) return false;
            L("session " + sid + " ended: " + reason);
            try { s.Ch.Close(); } catch (Exception) { }
            try { s.Target.Close(); } catch (Exception) { }
            return true;
        }

        /// Maximum session lifetime from the ticket (policy routing.maxSessionMinutes, default 12 h); break-glass exempt.
        public void EnforceLifetime()
        {
            long now = Clock.Unix();
            foreach (KeyValuePair<string, LiveSess> kv in live)
                if (kv.Value.MaxUntil > 0 && now >= kv.Value.MaxUntil) Kill(kv.Key, "maximum session time reached");
        }

        void Report(Ticket t, string route, long up, long down, int seconds, string recording, string error)
        {
            try
            {
                Mux m = ctl;
                if (m == null || m.IsDead) return;
                JsonObject p = new JsonObject();
                p["sid"] = t.Get("sid"); p["resource"] = t.Get("resource"); p["user"] = t.Get("user"); p["up"] = up; p["down"] = down;
                p["seconds"] = seconds; p["route"] = route; p["recording"] = recording == null ? null : Path.GetFileName(recording); p["error"] = error;
                if (t.Get("skind") == "exit") p["exitTo"] = t.Get("address");
                m.Call("session.end", p, 10000);
            }
            catch (Exception e) { Log.Debug("report failed: " + e.Message); }
        }

        public static byte[] MagicPacket(string mac)
        {
            string hex = mac.Replace(":", "").Replace("-", "");
            if (hex.Length != 12) throw new FormatException("bad MAC");
            byte[] m = Convert.FromHexString(hex);
            byte[] pkt = new byte[102];
            for (int i = 0; i < 6; i++) pkt[i] = 0xff;
            for (int i = 0; i < 16; i++) Buffer.BlockCopy(m, 0, pkt, 6 + i * 6, 6);
            return pkt;
        }

        public static void SendWol(string mac, string target)
        {
            string host; int port; Wire.SplitHostPort(target, out host, out port);
            using (UdpClient u = new UdpClient())
            {
                u.EnableBroadcast = true;
                byte[] pkt = MagicPacket(mac);
                u.Send(pkt, pkt.Length, new IPEndPoint(IPAddress.Parse(host), port));
            }
        }

        public void Dispose()
        {
            stop = true;
            if (lifetime != null) lifetime.Dispose();
            StopPublish();
            try { if (direct != null) direct.Stop(); } catch (Exception) { }
            Mux m = ctl; if (m != null) m.Dispose();
        }
    }

    /// Captures both directions of a session (bounded) for a sealed recording.
    /// Format: "KWREC1" then records of [u64 ms since start][u8 dir: 0=client->target, 1=target->client][u32 len][bytes].
    public sealed class Recorder : Stream
    {
        public const int MaxBytes = 64 * 1024 * 1024;
        readonly Stream inner;
        readonly MemoryStream buf = new MemoryStream();
        readonly Stopwatch sw = Stopwatch.StartNew();
        bool truncated;
        public Recorder(Stream inner) { this.inner = inner; byte[] m = Bin.Utf8("KWREC1"); buf.Write(m, 0, m.Length); }

        void Add(byte dir, byte[] b, int o, int n)
        {
            lock (buf)
            {
                if (buf.Length + n + 13 > MaxBytes) { truncated = true; return; }
                byte[] hdr = Bin.Concat(Bin.U64((ulong)sw.ElapsedMilliseconds), new byte[] { dir }, Bin.U32((uint)n));
                buf.Write(hdr, 0, hdr.Length); buf.Write(b, o, n);
            }
        }

        /// F31: the recording so far from `offset` (at most `max` bytes); frames may be cut at the end, the caller carries them.
        public byte[] Since(long offset, int max, out long next)
        {
            lock (buf)
            {
                long len = buf.Length;
                if (offset < 0 || offset > len) offset = len;
                int n = (int)Math.Min(max, len - offset);
                byte[] r = new byte[n];
                Buffer.BlockCopy(buf.GetBuffer(), (int)offset, r, 0, n);
                next = offset + n;
                return r;
            }
        }

        public byte[] Data() { lock (buf) { if (truncated) { byte[] note = Bin.Utf8("[truncated at 64 MB]"); Add(2, note, 0, note.Length); } return buf.ToArray(); } }

        public override int Read(byte[] b, int o, int c) { int n = inner.Read(b, o, c); if (n > 0) Add(1, b, o, n); return n; }
        public override void Write(byte[] b, int o, int c) { Add(0, b, o, c); inner.Write(b, o, c); }
        protected override void Dispose(bool d) { try { inner.Dispose(); } catch (Exception) { } base.Dispose(d); }
        public override bool CanRead { get { return true; } }
        public override bool CanWrite { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override void Flush() { inner.Flush(); }
        public override long Seek(long o, SeekOrigin so) { throw new NotSupportedException(); }
        public override void SetLength(long v) { throw new NotSupportedException(); }

        /// Decodes a recording into readable lines (used by `keyway-server recording show`).
        public static string Describe(byte[] data, int maxPreview)
        {
            if (data.Length < 6 || Bin.Str(Bin.Slice(data, 0, 6)) != "KWREC1") throw new ProtocolException("not a Keyway recording");
            System.Text.StringBuilder sb = new System.Text.StringBuilder();
            int o = 6; long up = 0, down = 0; int n = 0;
            while (o + 13 <= data.Length)
            {
                ulong ms = ((ulong)Bin.ReadU32(data, o) << 32) | Bin.ReadU32(data, o + 4);
                byte dir = data[o + 8];
                int len = (int)Bin.ReadU32(data, o + 9);
                o += 13;
                if (o + len > data.Length) break;
                string text = Bin.Str(Bin.Slice(data, o, Math.Min(len, maxPreview)));
                text = new string(text.Select(ch => ch < 32 && ch != '\n' ? '.' : ch).ToArray()).Replace("\n", "\\n");
                sb.Append(string.Format("{0,8:0.000}s {1} {2,6} B  {3}\n", ms / 1000.0, dir == 0 ? ">>" : dir == 1 ? "<<" : "!!", len, text));
                if (dir == 0) up += len; else down += len;
                o += len; n++;
            }
            sb.Append(n + " records, " + up + " B client->target, " + down + " B target->client\n");
            return sb.ToString();
        }
    }
}
