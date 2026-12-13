// SPDX-License-Identifier: Apache-2.0
// Client side of a connection: ask the control plane, then reach the connector directly (shortest path) or through a
// relay, run an end-to-end KWP/1 session with the connector, present the ticket, and pipe bytes.
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;

namespace Keyway.Node
{
    public sealed class Client : IDisposable
    {
        readonly NodeHome h;
        Mux ctl;
        readonly object l = new object();
        public Client(NodeHome h) { this.h = h; }
        /// "device" for people's devices; "site" when a connector reaches another site (A5).
        public string ControlPurpose = "device";
        /// Optional label sent with `open` and written to the audit entry (e.g. "ping").
        public string Purpose;
        public NodeHome Home { get { return h; } }

        public Mux Control
        {
            get
            {
                lock (l)
                {
                    if (ctl == null || ctl.IsDead) ctl = h.Connect(ControlPurpose);
                    return ctl;
                }
            }
        }

        public JsonNode Call(string m, JsonObject p) { return Control.Call(m, p ?? new JsonObject()); }

        /// A9: this device's posture facts, collected at most every 10 minutes (self-reported; see Posture.cs).
        public JsonObject PostureCached(bool fresh)
        {
            string f = Path.Combine(h.Dir, "posture.json");
            try
            {
                if (!fresh) return File.Exists(f) && (DateTime.UtcNow - File.GetLastWriteTimeUtc(f)).TotalMinutes < 10 ? (JsonObject)JsonNode.Parse(File.ReadAllText(f)) : null;
                JsonObject o = PostureCollector.Collect(Os.Family).ToJson();
                Files.WriteAtomicText(f, o.ToJsonString());
                return o;
            }
            catch (Exception e) { Log.Debug("posture: " + e.Message); return null; }
        }

        /// Returns a stream to the resource. `route` tells which path was used.
        public Stream Connect(string resource, out string route, out JsonObject info) { return Connect(resource, null, out route, out info); }

        /// target: for a subnet (cidr) resource, the concrete "IP:port" inside it; null otherwise.
        public Stream Connect(string resource, string target, out string route, out JsonObject info)
        {
            JsonObject p = new JsonObject(); p["resource"] = resource; p["path"] = "auto";
            if (target != null) p["target"] = target;
            if (Purpose != null) p["purpose"] = Purpose;
            JsonObject pf = PostureCached(false);
            if (pf != null) p["posture"] = pf;
            JsonObject r;
            try { Mux unused = Control; }
            catch (Exception e)
            {
                // F64: the control plane is unreachable (not a policy refusal): try a cached offline grant on the direct path.
                Stream off = TryOffline(resource, out route, out info);
                if (off != null) { Log.Info("control plane unreachable (" + e.Message + "); using an offline grant for " + resource); return off; }
                throw;
            }
            try { r = (JsonObject)Call("open", p); }
            catch (UserFacingException e)
            {
                // A9: the rule needs posture and ours is missing or stale: collect it now and try once more.
                if (e.Hint == null || !e.Hint.Contains("keyway posture")) throw;
                JsonObject fresh = PostureCached(true);
                if (fresh == null) throw;
                p["posture"] = fresh;
                r = (JsonObject)Call("open", p);
            }
            if (r["direct"] != null)
            {
                try
                {
                    TcpClient dc = Wire.Dial((string)r["direct"], 2000);
                    route = "direct";
                    info = r;
                    return Through(dc.GetStream(), r);
                }
                catch (UserFacingException e) { if (e.Message.StartsWith("Access refused") || e.Message.StartsWith("The connector refused")) throw; Log.Debug("direct path failed, using relay: " + e.Message); }
                catch (Exception e) { Log.Debug("direct path failed, using relay: " + e.Message); }
                p["path"] = "relay";
                r = (JsonObject)Call("open", p);
            }
            route = "relay:" + (string)r["relayName"];
            info = r;
            IDisposable rc;
            Stream s = Transport.Open((string)r["relay"], 10000, out rc);
            RelayHello(s, (string)r["sid"], "client", (string)r["relayTicket"]);
            return Through(s, r);
        }

        public static void RelayHello(Stream s, string sid, string role, string relayTicket)
        {
            Wire.WriteFrame(s, Bin.Concat(Bin.Utf8("KWRL"), Bin.Lp(Bin.Utf8(sid), Bin.Utf8(role), Bin.Utf8(relayTicket))));
            string reply = Bin.Str(Wire.ReadFrame(s, 4096));
            if (reply != "OK") throw new UserFacingException("The relay refused the connection: " + (reply.StartsWith("ERR") ? reply.Substring(3) : reply), "Try again; if it persists, check the relay.");
        }

        /// F64: asks for offline grants and caches them (signed by the server; usable only with this device's key).
        public JsonObject RefreshOffline()
        {
            JsonObject r = (JsonObject)Call("offline.grants", null);
            Files.WriteAtomicText(Path.Combine(h.Dir, "offline.json"), r.ToJsonString());
            return r;
        }

        Stream TryOffline(string resource, out string route, out JsonObject info)
        {
            route = null; info = null;
            string f = Path.Combine(h.Dir, "offline.json");
            if (!File.Exists(f)) return null;
            JsonObject all;
            try { all = (JsonObject)JsonNode.Parse(File.ReadAllText(f)); } catch (Exception) { return null; }
            foreach (JsonNode g in (JsonArray)all["grants"])
            {
                if ((string)g["resource"] != resource || (long)g["until"] < Clock.Unix()) continue;
                try
                {
                    TcpClient dc = Wire.Dial((string)g["direct"], 3000);
                    Stream s = Present(h.Key, dc.GetStream(), PublicKey.Parse((string)g["connectorKey"]), (string)g["ticket"]);
                    route = "direct+offline"; info = (JsonObject)g;
                    return s;
                }
                catch (UserFacingException) { throw; }
                catch (Exception e) { Log.Debug("offline grant via " + g["direct"] + " failed: " + e.Message); }
            }
            return null;
        }

        Stream Through(Stream s, JsonObject r)
        {
            PublicKey ck = PublicKey.Parse((string)r["connectorKey"]);
            return Present(h.Key, s, ck, (string)r["ticket"]);
        }

        /// Runs KWP/1 with the connector (pinned to the key the control plane named) and presents the ticket or grant.
        public static Stream Present(SigningKey me, Stream s, PublicKey connector, string ticket)
        {
            SecureChannel ch = Wire.Connect(s, me, "session", delegate (PublicKey k) { return k.Equals(connector); });
            ch.Send(Bin.Utf8(ticket));
            string v = Bin.Str(ch.Receive());
            if (v != "GO")
            {
                ch.Close();
                throw new UserFacingException("The connector refused: " + (v.StartsWith("ERR") ? v.Substring(3) : v), "Ask your Keyway admin to check the connector log.");
            }
            return new ChannelStream(ch);
        }

        /// Local port forward: listens on 127.0.0.1:port; every accepted connection becomes one Keyway session.
        public TcpListener Forward(string resource, int port, Action<string> log) { return Forward(resource, IPAddress.Loopback, port, null, log); }

        /// A5: the same on a chosen address; every accepted connection passes `gate` first (C2).
        public TcpListener Forward(string resource, IPAddress ip, int port, AcceptGate gate, Action<string> log)
        {
            TcpListener lst = new TcpListener(ip, port);
            lst.Start();
            Thread t = new Thread(delegate ()
            {
                while (true)
                {
                    TcpClient local;
                    try { local = lst.AcceptTcpClient(); } catch (Exception) { return; }
                    AcceptGate.Lease lease = gate == null ? null : gate.Admit(local);
                    if (gate != null && lease == null) continue;
                    if (lease != null) lease.Done();
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        try
                        {
                            string route; JsonObject info;
                            Stream remote = Connect(resource, out route, out info);
                            if (log != null) log("connected to " + resource + " via " + route + " (" + Suite.Id + ")");
                            Pipe.Run(local.GetStream(), remote, null);
                        }
                        catch (UserFacingException e) { if (log != null) log("refused: " + e.Message + (string.IsNullOrEmpty(e.Hint) ? "" : "\n  hint: " + e.Hint)); local.Close(); }
                        catch (Exception e) { if (log != null) log("error: " + e.Message); local.Close(); }
                    });
                }
            });
            t.IsBackground = true; t.Start();
            return lst;
        }

        public void Dispose() { lock (l) { if (ctl != null) ctl.Dispose(); } }
    }
}
