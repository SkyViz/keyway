// SPDX-License-Identifier: AGPL-3.0-only
// Live-session registry and kill switch (panel decision A10, round 2 R5).
//   - `open` records the session as issued; the connector reports session.start / session.end
//   - admins list and kill sessions (RPC, CLI, console); revoking a device kills its sessions
//   - after a reconnect the connector lists its live sessions and the server tells it which to kill (reconcile)
//   - every kill is audited by the caller
// The registry is in memory: after a server restart it is rebuilt from the connectors' reconcile reports.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;

namespace Keyway.Server
{
    public sealed class LiveSession
    {
        public string Sid, Tenant, User, ClientFingerprint, ClientNode, ConnectorId, Resource, Route;
        public long Started, MaxUntil;   // unix seconds; MaxUntil 0 = no limit (break-glass)
        public bool BreakGlass, Confirmed;

        public JsonObject ToJson()
        {
            JsonObject o = new JsonObject();
            o["sid"] = Sid; o["user"] = User; o["device"] = ClientNode; o["resource"] = Resource; o["route"] = Route;
            o["connector"] = ConnectorId; o["started"] = Started; o["maxUntil"] = MaxUntil; o["breakGlass"] = BreakGlass;
            o["state"] = Confirmed ? "live" : "starting";
            return o;
        }
    }

    public sealed class SessionRegistry
    {
        /// How long a killed sid is remembered for reconcile (longer than any session can wait to reconnect).
        public const long KilledMemorySeconds = 7 * 24 * 3600;
        /// An issued session that never starts is dropped after this.
        public const long IssuedTtlSeconds = 120;

        readonly ConcurrentDictionary<string, LiveSession> sessions = new ConcurrentDictionary<string, LiveSession>();
        readonly ConcurrentDictionary<string, long> killed = new ConcurrentDictionary<string, long>();

        public void Issued(LiveSession s) { sessions[s.Sid] = s; }

        /// The connector says a session started. Sessions the server issued are confirmed; break-glass sessions (issued
        /// offline with the root key) are registered from the report. Returns false if the session must be killed now.
        public bool Started(string connectorId, string tenant, JsonObject p, long now, out LiveSession s)
        {
            string sid = Str(p, "sid");
            s = null;
            if (string.IsNullOrEmpty(sid)) return false;
            if (killed.ContainsKey(sid)) return false;
            LiveSession known;
            if (sessions.TryGetValue(sid, out known))
            {
                if (known.ConnectorId != connectorId) return false;   // a connector can only report its own sessions
                known.Confirmed = true;
                known.Route = Str(p, "route") ?? known.Route;
                s = known;
                return true;
            }
            s = FromReport(connectorId, tenant, p, now);
            sessions[sid] = s;
            return true;
        }

        public static LiveSession FromReport(string connectorId, string tenant, JsonObject p, long now)
        {
            LiveSession s = new LiveSession();
            s.Sid = Str(p, "sid"); s.Tenant = tenant; s.ConnectorId = connectorId; s.User = Str(p, "user");
            s.Resource = Str(p, "resource"); s.Route = Str(p, "route"); s.ClientFingerprint = Str(p, "client");
            s.Started = Long(p, "started", now); s.MaxUntil = Long(p, "maxUntil", 0);
            s.BreakGlass = Str(p, "breakGlass") == "true"; s.Confirmed = true;
            return s;
        }

        public void Ended(string sid, string connectorId)
        {
            LiveSession x;
            if (sid != null && sessions.TryGetValue(sid, out x) && x.ConnectorId == connectorId) sessions.TryRemove(sid, out x);
        }

        public bool IsKilled(string sid) { return killed.ContainsKey(sid); }

        /// Marks the session killed and removes it; returns it (null if unknown) so the caller can notify and audit.
        public LiveSession MarkKilled(string sid, long now)
        {
            killed[sid] = now;
            LiveSession x;
            sessions.TryRemove(sid, out x);
            return x;
        }

        public List<LiveSession> List(string tenant, long now)
        {
            Prune(now);
            return sessions.Values.Where(x => x.Tenant == tenant).OrderBy(x => x.Started).ToList();
        }

        public List<LiveSession> Where(Func<LiveSession, bool> f) { return sessions.Values.Where(f).ToList(); }

        void Prune(long now)
        {
            foreach (KeyValuePair<string, LiveSession> kv in sessions)
                if (!kv.Value.Confirmed && now - kv.Value.Started > IssuedTtlSeconds) { LiveSession x; sessions.TryRemove(kv.Key, out x); }
            foreach (KeyValuePair<string, long> kv in killed)
                if (now - kv.Value > KilledMemorySeconds) { long x; killed.TryRemove(kv.Key, out x); }
        }

        /// Reconcile after a connector reconnects: returns the sids it reported that must be killed, each with a reason.
        /// Kill if the server killed it while the connector was away, the client device is revoked or unknown, or the
        /// session is past its maximum lifetime. Everything else is (re)registered as live.
        public Dictionary<string, string> Reconcile(string connectorId, string tenant, JsonArray reported, Func<string, bool> clientAllowed, long now)
        {
            Dictionary<string, string> kill = new Dictionary<string, string>();
            if (reported == null) return kill;
            foreach (JsonNode n in reported)
            {
                JsonObject p = n as JsonObject;
                if (p == null) continue;
                string sid = Str(p, "sid");
                if (string.IsNullOrEmpty(sid)) continue;
                long max = Long(p, "maxUntil", 0);
                string why = null;
                if (killed.ContainsKey(sid)) why = "killed by an admin while the connector was away";
                else if (!clientAllowed(Str(p, "client"))) why = "the client device was revoked";
                else if (max > 0 && now >= max) why = "maximum session time reached";
                if (why != null) { kill[sid] = why; killed[sid] = now; LiveSession x; sessions.TryRemove(sid, out x); continue; }
                LiveSession known;
                if (sessions.TryGetValue(sid, out known) && known.ConnectorId == connectorId) known.Confirmed = true;
                else sessions[sid] = FromReport(connectorId, tenant, p, now);
            }
            return kill;
        }

        static string Str(JsonObject p, string k) { JsonNode n = p[k]; return n == null ? null : n.ToString(); }
        static long Long(JsonObject p, string k, long def) { JsonNode n = p[k]; long v; return n != null && long.TryParse(n.ToString(), out v) ? v : def; }
    }
}
