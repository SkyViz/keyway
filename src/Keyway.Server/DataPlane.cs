// SPDX-License-Identifier: AGPL-3.0-only
// B2 data plane on the control side: A4 device sharing (share:USER/NAME) and A6 exit nodes (exit:CONNECTOR).
// Neither is a policy resource; rules name them explicitly and a bare "*" never covers them.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed partial class KeywayServer
    {
        static readonly Regex ShareName = new Regex("^[a-z0-9][a-z0-9._-]{0,62}$");
        static readonly Regex ExitTarget = new Regex(@"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?):[0-9]{1,5}$");

        /// A device announcing what it shares. Targets must be loopback on that device: a share exposes the owner's
        /// own services, never other hosts on the owner's network (that is what connectors and policy are for).
        JsonNode ShareRpc(Ctx ctx, Node n, string method, JsonObject p)
        {
            if (method == "hello")
            {
                Dictionary<string, string> shares = new Dictionary<string, string>();
                JsonArray a = p["shares"] as JsonArray;
                if (a == null || a.Count == 0 || a.Count > 32) throw new UserFacingException("Share 1 to 32 services.", "keyway share NAME --port 8080");
                foreach (JsonNode x in a)
                {
                    string name = (string)x["name"], target = (string)x["target"];
                    System.Net.IPAddress ip; int port;
                    if (name == null || !ShareName.IsMatch(name)) throw new UserFacingException("Share names are lower-case letters, digits, dot, dash, underscore.", "e.g. keyway share dev-web --port 3000");
                    if (!Cidr.TryTarget(target, out ip, out port) || !System.Net.IPAddress.IsLoopback(ip) || port == 0)
                        throw new UserFacingException("A share must point at this device itself (127.0.0.1:PORT or [::1]:PORT), not '" + target + "'.", "Use a connector to publish other hosts.");
                    shares[name] = target;
                }
                ctx.Shares = shares;
                Audit.Append(n.TenantId, Actor(n), "share.online", n.User, "ok", O("names", string.Join(",", shares.Keys.OrderBy(k => k)), "device", n.Name));
            }
            return ConnectorRpc(n, method, p);
        }

        static string Who(Node n) { return n.Kind == "connector" ? "connector:" + n.Name : n.User; }

        readonly HashSet<string> watchAudited = new HashSet<string>();

        static object PortOf(string address)
        {
            if (address == null) return null;
            int i = address.LastIndexOf(':'); int p;
            return i > 0 && int.TryParse(address.Substring(i + 1), out p) ? (object)p : null;
        }

        /// F64: signed grants a device caches so it can still reach resources over the DIRECT path while the control plane
        /// is unreachable. Only rules with no condition that needs the control plane at connect time (no MFA, JIT, hours,
        /// expiry, posture, signed-device or recording) qualify; they last devices.offlineHours (max 168) and never beyond the
        /// device key's own expiry. Trade-off (documented): a revocation reaches the connector only when it is back online
        /// with the control plane, so a revoked device keeps offline access to direct-path resources until its grants expire.
        JsonNode OfflineGrants(Ctx ctx, Node n, Policy pol)
        {
            int hours = pol.Devices == null ? 0 : pol.Devices.OfflineHours;
            if (hours <= 0) throw new UserFacingException("Offline access is off in this organization's policy.", "An admin can turn it on with devices.offlineHours (1-168).");
            long now = Clock.Unix(), until = now + hours * 3600L;
            if (n.KeyExpiresAt > 0 && n.KeyExpiresAt < until) until = n.KeyExpiresAt;
            JsonArray a = new JsonArray();
            foreach (Decision d in pol.Discover(SubjectFor(n, pol)))
            {
                if (!d.Allowed || !pol.Unconditional(d.Rule)) continue;
                PolicyResource r = pol.Resources[d.Resource];
                if (r.Cidr != null) continue;
                List<Node> cs;
                lock (St.Sync) cs = St.D.Nodes.Where(x => x.TenantId == n.TenantId && x.Kind == "connector" && x.Site == r.Site && !x.Revoked && !string.IsNullOrEmpty(x.DirectAddr)).Take(4).ToList();
                foreach (Node c in cs)
                {
                    JsonObject tb = O("sid", Store.NewId("off"), "tenant", n.TenantId, "user", n.User, "client", ctx.Peer.Fingerprint, "connector", c.Id,
                                      "resource", d.Resource, "address", r.Address, "protocol", r.Protocol, "rule", d.Rule, "account", d.Account, "maxUntil", until);
                    if (n.LockSig != null) tb["clientLockSig"] = n.LockSig;
                    a.Add(O("resource", d.Resource, "ticket", Ticket.Issue(Key, "offline", tb, (int)(until - now)), "direct", c.DirectAddr, "connectorKey", c.PublicKey, "until", until));
                }
            }
            Audit.Append(n.TenantId, Actor(n), "offline.grants", n.Name, "ok", O("grants", a.Count, "until", until));
            return O("grants", a, "until", until);
        }

        JsonNode OpenSpecial(Ctx ctx, Node n, Policy pol, JsonObject p, string res, string path)
        {
            bool share = res.StartsWith("share:");
            Subject s = SubjectFor(n, pol);
            Decision d;
            string address = null; Node conn = null;
            JsonObject extra = new JsonObject();
            if (share)
            {
                string rest = res.Substring(6);
                int sl = rest.IndexOf('/');
                if (sl <= 0) throw new UserFacingException("Shares are named share:USER/NAME.", "e.g. keyway open share:alice/dev-web");
                string owner = rest.Substring(0, sl), name = rest.Substring(sl + 1);
                d = pol.EvaluateSpecial(s, "share", owner, name);
                if (d.Allowed)
                {
                    foreach (KeyValuePair<Mux, Ctx> kv in conns)
                    {
                        if (kv.Key.IsDead || kv.Value.Purpose != "share" || kv.Value.Shares == null || !kv.Value.Shares.ContainsKey(name)) continue;
                        Node on = St.NodeById(kv.Value.NodeId);
                        if (on == null || on.Revoked || on.TenantId != n.TenantId || on.User != owner || KeyExpired(on)) continue;
                        conn = on; address = kv.Value.Shares[name];
                    }
                    if (conn == null)
                    {
                        Audit.Append(n.TenantId, Actor(n), "connect", res, "failed", O("reason", "share not online"));
                        throw new UserFacingException(owner + " is not sharing '" + name + "' right now.", "Ask " + owner + " to run: keyway share " + name + " --port PORT");
                    }
                }
                extra["share"] = name;
            }
            else
            {
                string name = res.Substring(5);
                string target = S(p, "target");
                d = pol.EvaluateSpecial(s, "exit", null, name);
                if (d.Allowed)
                {
                    int tp = target != null && ExitTarget.IsMatch(target) ? int.Parse(target.Substring(target.LastIndexOf(':') + 1)) : 0;
                    if (tp < 1 || tp > 65535)
                        throw new UserFacingException("Say where to go through the exit node: HOST:PORT.", "keyway exit --via " + name + " runs a local proxy that does this for you.");
                    foreach (KeyValuePair<Mux, Ctx> kv in conns)
                    {
                        if (kv.Key.IsDead || kv.Value.Purpose != "connector" || !kv.Value.Exit) continue;
                        Node on = St.NodeById(kv.Value.NodeId);
                        if (on != null && !on.Revoked && on.TenantId == n.TenantId && on.Name == name) conn = on;
                    }
                    if (conn == null)
                    {
                        Audit.Append(n.TenantId, Actor(n), "connect", res, "failed", O("reason", "exit node not online"));
                        throw new UserFacingException("Exit node '" + name + "' is not online (or was not started with --exit).", "Ask your admin: keyway-connector run --exit");
                    }
                    address = target;   // resolved and checked AT THE EXIT (C4), never here
                }
            }
            if (n.Kind == "user") AnomalyConnect(St.Tenant(n.TenantId), pol, n.User, ctx.Remote, d.Allowed);
            if (!d.Allowed)
            {
                Audit.Append(n.TenantId, Actor(n), "connect", res, "denied", O("reason", d.Reason, "rule", d.Rule, "exitTo", share ? null : S(p, "target")));
                throw new UserFacingException(d.Reason, d.Hint);
            }
            return IssueSession(ctx, n, pol, p, d, res, address, "tcp", conn, share ? "share" : "exit", path, extra);
        }
    }
}
