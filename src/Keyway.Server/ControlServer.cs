// SPDX-License-Identifier: AGPL-3.0-only
// The Keyway control plane: enrollment, identity, policy decisions, tickets, approvals, MFA, SSH certificates,
// fleet state, alerts and the admin API. Clients, connectors and agents all talk to it over KWP/1 (post-quantum).
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed class ServerConfig
    {
        public string Listen = "127.0.0.1:7443";
        public string RelayListen = "127.0.0.1:7444";
        public string ConsoleListen = "127.0.0.1:7480";
        public string RelayName = "builtin";
        public string PublicRelay;            // address that clients and connectors use for the built-in relay
        public string DataRegion;             // F58: declared by the operator at init (--region); shown in compliance exports
        public string Mode = "self-hosted";   // self-hosted | hosted
        public int MonitorSeconds = 10;
        public int FenceAfterSeconds = 45;    // R1: `serve` kills itself if its serving path stalls this long (0 = off; 15 to 600)
        // B1/B4 API listener (OIDC callback, SCIM, REST). Off unless set. Non-loopback needs ApiPublic; HTTPS with ApiCert (PFX,
        // password in the environment variable named by ApiCertPasswordEnv).
        public string ApiListen;
        public bool ApiPublic;
        public bool ApiInsecureHttp;   // P1: a public API without --api-cert is refused unless this is set explicitly
        public string ApiCert;
        public string ApiCertPasswordEnv;
        // F4 WebSocket front door (/control and /relay). Off unless set; loopback unless WsPublic; wss with WsCert (PFX).
        public string WsListen;
        public bool WsPublic;
        public string WsCert;
        public string WsCertPasswordEnv;
        // F65, vote 8: the AGPL-3.0 section 13 source offer (SourceOffer.cs). SourceUrl: an absolute https URL where a modified
        // copy's source is published (/source then redirects there). SourceServe=false turns the offer off: only for the copyright
        // holder's own deployments, it never releases anyone running a modified copy from section 13.
        /// Vote 9: the public https base URL of the API listener, used to build `keyway account` links for the user panel.
        public string WebUrl;
        public string SourceUrl;
        public bool SourceServe = true;
    }

    sealed class Ctx
    {
        public string Purpose, NodeId;
        public IPAddress Remote;
        public PublicKey Peer;
        public bool Root;
        public Dictionary<string, string> Shares;   // A4: purpose "share": name -> loopback target on the sharing device
        public bool Exit;                           // A6: a connector that offered itself as an exit node
    }

    public sealed partial class KeywayServer : IDisposable
    {
        public const string Version = "0.1.0-dev";
        public readonly AcceptGate Gate = new AcceptGate("control", GateSettings.FromEnvironment());   // A19
        public readonly string Data;
        public ServerConfig Cfg { get; private set; }
        public Store St { get; private set; }
        public AuditLog Audit { get; private set; }
        public SigningKey Key { get; private set; }
        public PublicKey RootPub { get; private set; }
        public int ControlPort, RelayPort, ConsolePort;
        public RelayHub Relay { get; private set; }
        public readonly SessionRegistry Sessions = new SessionRegistry();   // A10
        int rpcInFlight;
        /// Test hook for GitHub sync.
        public Func<string, string> GitHubGetter;

        SealKey mfaSeal;
        ECDsa sshCa;
        readonly Dictionary<string, Policy> policies = new Dictionary<string, Policy>();
        readonly ConcurrentDictionary<Mux, Ctx> conns = new ConcurrentDictionary<Mux, Ctx>();
        TcpListener ctl;
        ConsoleHttp console;
        volatile bool stop;
        long lastSync;
        readonly DateTime started = DateTime.UtcNow;

        /// Command-line overrides applied after server.json is read (e.g. serve --api).
        public Action<ServerConfig> Configure;

        public KeywayServer(string dataDir) { Data = Path.GetFullPath(dataDir); }

        string P(string name) { return Path.Combine(Data, name); }
        string TenantDir(string id) { return Path.Combine(Data, "tenants", id); }

        // ------------------------------------------------------------------ init

        /// Creates keys, the store and the default tenant. Returns the console sign-in token (shown once).
        public static string Init(string dataDir, ServerConfig cfg)
        {
            Suite.RequireSupported();
            string data = Path.GetFullPath(dataDir);
            if (File.Exists(Path.Combine(data, "server.key")))
                throw new UserFacingException("A Keyway server already exists in " + data + ".", "Use another --data folder, or `serve` to run this one.");
            Os.CreatePrivateDir(data);
            Files.WriteAtomicText(Path.Combine(data, "server.json"), JsonSerializer.Serialize(cfg, Store.Json));
            using (SigningKey root = SigningKey.Generate(true))
            using (SigningKey server = SigningKey.Generate(false))
            using (SealKey mfa = SealKey.Generate())
            using (ECDsa ca = ECDsa.Create(ECCurve.NamedCurves.nistP384))
            {
                KeyFile.SaveSigning(Path.Combine(data, "root.key"), root);
                KeyFile.SaveSigning(Path.Combine(data, "server.key"), server);
                KeyFile.Write(Path.Combine(data, "mfa.key"), mfa.ExportPrivate());
                KeyFile.Write(Path.Combine(data, "ssh-ca.key"), Convert.ToBase64String(ca.ExportECPrivateKey()));
                File.WriteAllText(Path.Combine(data, "root.pub"), root.Public.Encode() + "\n");
                File.WriteAllText(Path.Combine(data, "server.pub"), server.Public.Encode() + "\n");
                File.WriteAllText(Path.Combine(data, "server.cert"), Bin.B64Url(root.Sign("server-cert", Bin.Utf8(server.Public.Encode()))) + "\n");
                File.WriteAllText(Path.Combine(data, "ssh-ca.pub"), SshCert.CaPublicLine(ca) + "\n");
            }
            using (KeywayServer s = new KeywayServer(data))
            {
                s.Load();
                string tok = s.CreateTenant("default", "Default organization");
                s.Audit.Append("default", "init", "server.init", data, "ok", null);
                return tok;
            }
        }

        void Load()
        {
            Cfg = JsonSerializer.Deserialize<ServerConfig>(File.ReadAllText(P("server.json")), Store.Json);
            if (Configure != null) Configure(Cfg);
            LoadSourceOffer();
            CheckWebUrl(Cfg.WebUrl);
            Key = KeyFile.LoadSigning(P("server.key"));
            RootPub = PublicKey.Parse(File.ReadAllText(P("root.pub")).Trim());
            mfaSeal = SealKey.ImportPrivate(KeyFile.Read(P("mfa.key")));
            sshCa = ECDsa.Create();
            int read;
            sshCa.ImportECPrivateKey(Convert.FromBase64String(KeyFile.Read(P("ssh-ca.key"))), out read);
            St = new Store(P("store.json"));
            Audit = new AuditLog(P("audit.jsonl"), Key);
            Audit.OnAppend = SiemAppend;   // A18
            if (Audit.Repaired != null) { Log.Warn("audit log: " + Audit.Repaired); Audit.Append("default", "keyway", "audit.repair", null, "ok", O("what", Audit.Repaired)); }   // R1
            foreach (Tenant t in St.D.Tenants) LoadPolicy(t.Id);
        }

        public string CreateTenant(string id, string name)
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(id ?? "", "^[a-z0-9][a-z0-9-]{1,40}$"))
                throw new UserFacingException("Tenant id must be 2-41 lowercase letters, digits or '-'.", "");
            if (St.Tenant(id) != null) throw new UserFacingException("Tenant '" + id + "' already exists.", "");
            Os.CreatePrivateDir(TenantDir(id));
            Tenant t = new Tenant();
            t.Id = id; t.Name = name ?? id; t.CreatedAt = Clock.Unix();
            using (SealKey rec = SealKey.Generate())
            {
                KeyFile.Write(Path.Combine(TenantDir(id), "recording.key"), rec.ExportPrivate());
                t.RecordingPublic = Bin.B64Url(rec.PublicBlob);
            }
            string token = "kwc1." + Bin.B64Url(Bin.Random(32));
            t.ConsoleTokenHash = Bin.Hex(Bin.Sha256(Bin.Utf8(token)));
            Files.WriteAtomicText(Path.Combine(TenantDir(id), "policy.json"), DefaultPolicy);
            lock (St.Sync) St.D.Tenants.Add(t);
            St.Save();
            LoadPolicy(id);
            return token;
        }

        public const string DefaultPolicy = "{\n  \"version\": 1,\n  \"groups\": { \"admins\": { \"users\": [] } },\n  \"sites\": {},\n  \"resources\": {},\n  \"rules\": [],\n  \"crypto\": { \"requirePq\": true, \"profile\": \"kw-pq-hybrid-v1\" },\n  \"routing\": { \"relays\": \"any\", \"preferDirect\": true },\n  \"alerts\": { \"offlineAfterMinutes\": 5 }\n}\n";

        void LoadPolicy(string tenant)
        {
            Policy p = Policy.Parse(File.ReadAllText(Path.Combine(TenantDir(tenant), "policy.json")));
            lock (policies) policies[tenant] = p;
        }

        public Policy PolicyFor(string tenant)
        {
            lock (policies)
            {
                Policy p;
                if (!policies.TryGetValue(tenant, out p)) throw new UserFacingException("Unknown tenant '" + tenant + "'.", "");
                return p;
            }
        }

        // ------------------------------------------------------------------ run

        FileStream activeLock;
        public bool Active { get { return activeLock != null; } }

        /// A20: one ACTIVE server per data folder, enforced by an exclusive lock on data/active.lock (also stops two
        /// servers from writing the same store by mistake). The OS drops the lock when the process dies.
        bool TryLock()
        {
            if (activeLock != null) return true;
            try { activeLock = new FileStream(P("active.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); return true; }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        /// A20: waits (without listening anywhere) until the active server on this data folder stops, then starts with the
        /// state it left. Clients list both addresses (HOST1:PORT,HOST2:PORT) and use whichever answers.
        public void StartStandby(Action onActive)
        {
            Thread t = new Thread(delegate ()
            {
                while (!stop && !TryLock()) Thread.Sleep(500);
                if (stop) return;
                try
                {
                JsonObject old = ReadLease();   // R1: display and audit only
                Log.Info("standby: the active server stopped; taking over");
                Start();
                long age = old == null || old["beatAt"] == null ? -1 : DateTimeOffset.UtcNow.ToUnixTimeSeconds() - (long)old["beatAt"];
                string from = old == null ? "unknown" : old["host"] + " pid " + old["pid"];
                Audit.Append("default", "keyway", "ha.takeover", Environment.MachineName, "ok", O("previous", from, "lastBeatSecondsAgo", age));
                foreach (string tid in AllTenantIds()) Alert(tid, "HA: this server (" + Environment.MachineName + ") took over from " + from + (age >= 0 ? ", whose last heartbeat was " + age + " s ago" : ""), null);
                if (onActive != null) onActive();
                }
                catch (Exception e)
                {
                    // P5: a takeover that fails must not leave an unhandled exception (and a crash dump) behind; exit so the
                    // service manager restarts this node as a standby and the other node can take the lock.
                    Log.Warn("standby: the takeover failed, exiting: " + e.GetBaseException().Message);
                    Environment.Exit(1);
                }
            });
            t.IsBackground = true; t.Name = "kw-standby"; t.Start();
        }

        public void Start()
        {
            if (!TryLock()) throw new UserFacingException("Another keyway-server is active on " + Data + ".", "Start this one with --standby to take over when it stops (HA), or stop the other one.");
            Load();
            UpgradeStore();   // C8
            ResetRunClocks();   // R2: the 10-minute silence clock starts again after a start or takeover
            RecordEligibility(AllTenantIds(), "server start");   // A22: also gives pre-upgrade grants their start time
            foreach (string tid in AllTenantIds()) EnsureSiem(tid);   // A18: resume exports from their cursors
            string host; int port;
            Wire.SplitHostPort(Cfg.Listen, out host, out port);
            ctl = new TcpListener(IPAddress.Parse(host == "localhost" ? "127.0.0.1" : host), port);
            ctl.Start();
            ControlPort = ((IPEndPoint)ctl.LocalEndpoint).Port;
            Relay = new RelayHub(Cfg.RelayListen, Cfg.RelayName, delegate { return new PublicKey[] { Key.Public }; });
            RelayPort = Relay.Port;
            console = new ConsoleHttp(this, Cfg.ConsoleListen);
            ConsolePort = console.Port;
            StartApi();
            StartWs();
            Thread t = new Thread(AcceptLoop); t.IsBackground = true; t.Name = "kw-control"; t.Start();
            Thread m = new Thread(MonitorLoop); m.IsBackground = true; m.Name = "kw-monitor"; m.Start();
            Log.Info("keyway-server " + Version + " (" + Suite.Id + ", EXPERIMENTAL/UNAUDITED) control " + host + ":" + ControlPort +
                     ", relay " + RelayPort + ", console http://127.0.0.1:" + ConsolePort + "/");
            Log.Info("server key " + Key.Public.Fingerprint + ", root " + RootPub.Fingerprint);
            foreach (string tid in AllTenantIds())   // R5 (P1): say it at every start while the unsafe opt-out is on
            {
                Policy tp = PolicyFor(tid);
                if (tp.Identity != null && tp.Identity.Oidc != null && tp.Identity.Oidc.EmailVerifiedOptional)
                    Log.Warn("tenant " + tid + ": identity.oidc.emailVerifiedOptional is on, so allowedEmails admits addresses the IdP never verified; unsafe wherever users can edit their own e-mail");
            }
        }

        public string RelayAddress
        {
            get
            {
                if (!string.IsNullOrEmpty(Cfg.PublicRelay)) return Cfg.PublicRelay;
                string h; int p; Wire.SplitHostPort(Cfg.RelayListen, out h, out p);
                return h + ":" + RelayPort;
            }
        }

        void AcceptLoop()
        {
            while (!stop)
            {
                TcpClient c;
                try { c = ctl.AcceptTcpClient(); } catch (Exception) { if (stop) return; continue; }
                Interlocked.Increment(ref acceptCount);   // R1 (P2): the loop is alive even when a flood keeps the probe out of the backlog
                if (IsProbe(c)) continue;   // R1: the watchdog's probe, recognised before the gate
                AcceptGate.Lease lease = Gate.Admit(c);   // A19: refused before any read or crypto
                if (lease == null) continue;
                c.NoDelay = true;
                Thread t = new Thread(delegate () { HandleConn(c, lease); }); t.IsBackground = true; t.Start();
            }
        }

        string Authorize(string purpose, PublicKey k)
        {
            if (purpose == "enroll") return null;
            Node n = St.NodeByFp(k.Fingerprint);
            if (purpose == "admin")
            {
                if (k.Equals(RootPub)) return null;
                if (n != null && !n.Revoked && n.Kind == "user" && !KeyExpired(n) && (IsAdmin(n) || RolesOf(n, PolicyFor(n.TenantId)) != null)) return null;   // F60 site admins too
                return "this key is not a Keyway admin";
            }
            string kind = purpose == "device" || purpose == "share" ? "user" : purpose == "site" ? "connector" : purpose;
            if (kind != "user" && kind != "connector" && kind != "agent") return "unknown purpose '" + purpose + "'";
            if (n == null) return "this device is not enrolled with this server (run enroll first)";
            if (n.Revoked) return "this device was revoked by an admin";
            if (n.Kind != kind) return "this key is enrolled as a " + n.Kind + ", not a " + kind;
            return null;
        }

        bool IsAdmin(Node n)
        {
            Tenant t = St.Tenant(n.TenantId);
            if (t != null && t.Admins.Contains(n.User)) return true;
            Policy p = PolicyFor(n.TenantId);
            return p.GroupsOf(n.User, ExtraGroups(t, n.User)).Contains("admins");
        }

        void HandleConn(TcpClient c, AcceptGate.Lease lease)
        {
            SecureChannel ch;
            try
            {
                ch = Wire.Accept(c.GetStream(), Key, Authorize);   // the gate's deadline covers M1..M4
                lease.Done();
            }
            catch (Exception e) { lease.Dispose(); Log.Debug("handshake: " + e.Message); try { c.Close(); } catch (Exception) { } return; }
            Ctx ctx = new Ctx();
            ctx.Purpose = ch.Purpose; ctx.Peer = ch.Peer;
            try { ctx.Remote = Cidr.Normalize(AcceptGate.RemoteOf(c)); } catch (Exception) { }
            Node n = St.NodeByFp(ch.Peer.Fingerprint);
            if (n != null && ch.Purpose != "enroll") ctx.NodeId = n.Id;
            ctx.Root = ch.Purpose == "admin" && ch.Peer.Equals(RootPub);
            Mux m = new Mux(ch, false);
            m.Tag = ctx;
            m.OnRequest = delegate (string method, JsonObject p)
            {
                if (stop) throw new UserFacingException("The server is shutting down.", "Try again in a moment.");
                Interlocked.Increment(ref rpcInFlight);
                try { return Dispatch(ctx, m, method, p); }
                finally { Interlocked.Decrement(ref rpcInFlight); }
            };
            m.OnClosed = delegate (Exception e)
            {
                Ctx x; conns.TryRemove(m, out x);
                if (ctx.NodeId != null) { Node nn = St.NodeById(ctx.NodeId); if (nn != null) { nn.LastSeen = Clock.Unix(); St.Save(); } }
            };
            conns[m] = ctx;
            if (n != null) { n.LastSeen = Clock.Unix(); }
            m.Start();
        }

        bool Online(string nodeId) { return conns.Any(kv => kv.Value.NodeId == nodeId && !kv.Key.IsDead && kv.Value.Purpose != "enroll"); }

        Mux LiveMux(string nodeId)
        {
            return conns.Where(kv => kv.Value.NodeId == nodeId && !kv.Key.IsDead && (kv.Value.Purpose == "connector" || kv.Value.Purpose == "agent" || kv.Value.Purpose == "share"))
                        .Select(kv => kv.Key).LastOrDefault();
        }

        /// Ends one live session everywhere (A10): remembered as killed for reconcile, the connector closes the channel and
        /// the target socket, an in-process relay drops the pair, and the kill is audited.
        public void KillSession(string sid, string actor, string reason)
        {
            LiveSession s = Sessions.MarkKilled(sid, Clock.Unix());
            if (s == null) return;
            Mux m = LiveMux(s.ConnectorId);
            if (m != null) { try { m.Notify("kill", O("sid", sid, "reason", reason)); } catch (Exception) { } }
            if (Relay != null) Relay.Kill(sid);
            Audit.Append(s.Tenant, actor, "session.kill", s.Resource, "ok", O("sid", sid, "user", s.User, "reason", reason, "connectorOnline", m != null));
        }

        List<string> AllTenantIds() { lock (St.Sync) return St.D.Tenants.Select(x => x.Id).ToList(); }

        HashSet<string> KnownUsers(Tenant t, Policy pol)
        {
            HashSet<string> users = new HashSet<string>();
            lock (St.Sync) foreach (Node x in St.D.Nodes.Where(x => x.TenantId == t.Id && x.Kind == "user" && !x.Revoked && x.User != null)) users.Add(x.User);
            foreach (PolicyGroup g in pol.Groups.Values) if (g.Users != null) foreach (string u in g.Users) users.Add(u);
            if (t.SyncedGroups != null) foreach (List<string> g in t.SyncedGroups.Values) foreach (string u in g) users.Add(u);
            return users;
        }

        /// A22: records who is eligible now under rules with expireUnusedDays (docs/panel/conflict-1.md), for the given
        /// tenants, with ONE store save for the whole batch. The first save that adds the field backs up store.json.
        public int RecordEligibility(IEnumerable<string> tenantIds, string why)
        {
            long now = Clock.Unix();
            Dictionary<string, HashSet<string>> keys = new Dictionary<string, HashSet<string>>();
            Dictionary<string, Dictionary<string, int>> windows = new Dictionary<string, Dictionary<string, int>>();
            foreach (string id in tenantIds)
            {
                Tenant t = St.Tenant(id);
                if (t == null) continue;
                Policy pol = PolicyFor(id);
                keys[id] = pol.EligibleKeys(id, KnownUsers(t, pol), delegate (string u) { return ExtraGroups(t, u); });
                Dictionary<string, int> w = new Dictionary<string, int>();
                foreach (PolicyRule r in pol.Rules) if (r.Name != null) w[r.Name] = r.ExpireUnusedDays;
                windows[id] = w;
            }
            int changed = 0; bool first;
            lock (St.Sync)
            {
                first = St.D.EligibleSince == null;
                if (first) { St.D.EligibleSince = new Dictionary<string, long>(); St.D.EligibleLost = new Dictionary<string, LostGrant>(); }
                if (St.D.EligibleLost == null) St.D.EligibleLost = new Dictionary<string, LostGrant>();
                foreach (KeyValuePair<string, HashSet<string>> kv in keys)
                {
                    Dictionary<string, int> w = windows[kv.Key];
                    changed += Eligibility.Apply(St.D.EligibleSince, St.D.EligibleLost, kv.Key, kv.Value,
                        delegate (string k) { int d; return w.TryGetValue(Eligibility.RuleOf(k), out d) ? d : 0; },
                        delegate (string k) { long l; return St.D.LastUsed.TryGetValue(k, out l) ? l : 0; }, now);
                }
            }
            if (first && File.Exists(P("store.json")))
            {
                string bak = P("store.json.pre-a22-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss"));
                File.Copy(P("store.json"), bak, false);
                Log.Info("A22: backed up the state file to " + bak + " before adding usage-expiry records");
            }
            if (changed > 0 || first) St.Save();
            if (changed > 0) Log.Debug("A22: " + changed + " eligibility records changed (" + why + ")");
            return changed;
        }

        bool ClientStillAllowed(string fingerprint)
        {
            if (string.IsNullOrEmpty(fingerprint)) return false;
            lock (St.Sync) { Node c = St.D.Nodes.FirstOrDefault(x => x.Fingerprint == fingerprint); return c != null && !c.Revoked; }
        }

        void Disconnect(string nodeId)
        {
            foreach (KeyValuePair<Mux, Ctx> kv in conns.ToList())
                if (kv.Value.NodeId == nodeId) { try { kv.Key.Dispose(); } catch (Exception) { } }
        }

        static string S(JsonObject p, string k) { JsonNode n = p[k]; return n == null ? null : n.ToString(); }
        static int I(JsonObject p, string k, int def) { JsonNode n = p[k]; if (n == null) return def; int v; return int.TryParse(n.ToString(), out v) ? v : def; }
        static bool B(JsonObject p, string k) { JsonNode n = p[k]; return n != null && n.ToString() == "true"; }
        static JsonObject O(params object[] kv)
        {
            JsonObject o = new JsonObject();
            for (int i = 0; i + 1 < kv.Length; i += 2)
            {
                object v = kv[i + 1];
                if (v == null) continue;
                JsonNode jn = v as JsonNode;
                o[(string)kv[i]] = jn != null ? (jn.Parent != null ? jn.DeepClone() : jn) : Jv(v);
            }
            return o;
        }

        static JsonNode Jv(object v)
        {
            if (v is string) return JsonValue.Create((string)v);
            if (v is bool) return JsonValue.Create((bool)v);
            if (v is int) return JsonValue.Create((int)v);
            if (v is long) return JsonValue.Create((long)v);
            if (v is double) return JsonValue.Create((double)v);
            return JsonValue.Create(v.ToString());
        }

        JsonNode Dispatch(Ctx ctx, Mux m, string method, JsonObject p)
        {
            if (ctx.Purpose == "enroll")
            {
                if (method == "enroll") return Enroll(ctx, p);
                if (method == "oidc.start") return OidcStart(ctx, p);
                if (method == "oidc.poll") return OidcPoll(ctx, p);
                throw new UserFacingException("Only enrollment is possible on this connection.", "");
            }
            if (ctx.Purpose == "admin")
            {
                string tenant;
                string actor;
                if (ctx.Root) { tenant = S(p, "tenant") ?? "default"; actor = "root"; }
                else
                {
                    Node an = St.NodeById(ctx.NodeId);
                    if (an != null && !an.Revoked && !KeyExpired(an) && !IsAdmin(an))
                    {
                        Dictionary<string, HashSet<string>> roles = RolesOf(an, PolicyFor(an.TenantId));   // F60
                        if (roles != null) return ScopedAdminRpc(an, PolicyFor(an.TenantId), roles, method, p);
                    }
                    if (an == null || an.Revoked || KeyExpired(an) || !IsAdmin(an)) { m.Dispose(); throw new UserFacingException("Not an admin.", ""); }
                    tenant = an.TenantId; actor = an.User + "@" + an.Name;
                }
                return AdminRpc(tenant, actor, ctx.Root, method, p);
            }
            Node n = St.NodeById(ctx.NodeId);
            if (n == null || n.Revoked)
            {
                ThreadPool.QueueUserWorkItem(delegate { Thread.Sleep(200); m.Dispose(); });
                throw new UserFacingException("This device was revoked by an admin.", "Enroll again with a new token if this is a mistake.");
            }
            if (KeyExpired(n))
                throw new UserFacingException("This device's sign-in expired on " + Day(n.KeyExpiresAt) + ".", n.Via == "oidc" ? "Sign in again: keyway login --sso" : "Re-authenticate with a new token: keyway login --token TOKEN (same --home), or ask an admin.");
            if (n.Kind == "user" && ScimDeactivated(St.Tenant(n.TenantId), n.User))
                throw new UserFacingException("The account " + n.User + " is deactivated.", "Ask your admin.");
            n.LastSeen = Clock.Unix();
            switch (ctx.Purpose)
            {
                case "device": return DeviceRpc(ctx, n, method, p);
                case "connector":
                    if (method == "hello") ctx.Exit = p["exit"] != null && p["exit"].GetValueKind() == System.Text.Json.JsonValueKind.True;
                    return ConnectorRpc(n, method, p);
                case "share": return ShareRpc(ctx, n, method, p);
                case "site":   // A5: a connector reaching another site's resource (sessions only)
                    if (method == "open") return Open(ctx, n, PolicyFor(n.TenantId), p);
                    if (method == "whoami") return O("user", "connector:" + n.Name, "site", n.Site);
                    throw new UserFacingException("A site channel only opens sessions.", "");
                case "agent": return AgentRpc(n, method, p);
            }
            throw new UserFacingException("Unknown request.", "");
        }

        // ------------------------------------------------------------------ enrollment (F51 pinned identity, F: enrollment tokens)

        JsonNode Enroll(Ctx ctx, JsonObject p)
        {
            string tok = S(p, "token") ?? "";
            string[] parts = tok.Split('.');
            if (parts.Length < 3 || parts[0] != "kwe1") throw new UserFacingException("That is not a Keyway enrollment token.", "Tokens start with kwe1.");
            EnrollToken et;
            string kind = S(p, "kind") ?? "user";
            lock (St.Sync)   // check and consume atomically: a single-use token can't be raced
            {
                et = St.D.Tokens.FirstOrDefault(x => x.Id == parts[1]);
                bool hashOk = et != null && Bin.Eq(Bin.Utf8(et.Hash), Bin.Utf8(Bin.Hex(Bin.Sha256(Bin.Utf8(parts[2])))));
                if (!hashOk || et.UsesLeft <= 0 || et.ExpiresAt < Clock.Unix())
                {
                    Audit.Append(et == null ? "?" : et.TenantId, ctx.Peer.Fingerprint, "enroll", parts[1], "denied", null);
                    throw new UserFacingException("This enrollment token is invalid, used up or expired.", "Ask your Keyway admin for a new token.");
                }
                if (kind != et.Kind) throw new UserFacingException("This token is for a " + et.Kind + ", not a " + kind + ".", "Use the matching program (keyway, keyway-connector or keyway-agent).");
                Node same = St.D.Nodes.FirstOrDefault(x => x.Fingerprint == ctx.Peer.Fingerprint);
                if (same != null && !(KeyExpired(same) && kind == "user" && same.User == et.User && same.TenantId == et.TenantId && !same.Revoked))
                    throw new UserFacingException("This key is already enrolled.", "Use a fresh key (a new --home folder).");
                if (kind == "user" && ScimDeactivated(St.Tenant(et.TenantId), et.User)) throw new UserFacingException("The account " + et.User + " is deactivated.", "Ask your admin.");
                et.UsesLeft--;
            }
            Policy epol = PolicyFor(et.TenantId);
            long expiry = kind == "user" ? KeyExpiry(epol, et.Guest ? Math.Max(et.AccessDays, 1) : 0) : 0;
            if (TryRenew(St.NodeByFp(ctx.Peer.Fingerprint), et.TenantId, et.User, expiry, "token", et.User))   // A12 re-auth of an expired device
                return EnrollResult(St.NodeByFp(ctx.Peer.Fingerprint));
            Node n = new Node();
            n.Id = Store.NewId("n"); n.TenantId = et.TenantId; n.Kind = kind; n.User = et.User; n.Site = et.Site;
            n.Name = (S(p, "name") ?? kind).Trim();
            if (n.Name.Length > 64) n.Name = n.Name.Substring(0, 64);
            n.PublicKey = ctx.Peer.Encode(); n.Fingerprint = ctx.Peer.Fingerprint; n.CreatedAt = Clock.Unix(); n.Version = S(p, "version");
            n.Tags = et.Tags; n.Ephemeral = et.Ephemeral; n.Guest = et.Guest; n.KeyExpiresAt = expiry; n.Via = "token";
            if (kind == "user") AnomalyNewDevice(St.Tenant(et.TenantId), epol, n.User, n.Name);
            lock (St.Sync) St.D.Nodes.Add(n);
            St.Save();
            Audit.Append(n.TenantId, n.User ?? n.Name, "enroll", n.Id, "ok", O("kind", kind, "name", n.Name, "site", n.Site, "fingerprint", n.Fingerprint,
                "tags", n.Tags == null ? null : string.Join(",", n.Tags), "ephemeral", n.Ephemeral, "guest", n.Guest));
            if (kind == "user") RecordEligibility(new string[] { n.TenantId }, "enrollment");
            return EnrollResult(n);
        }

        // ------------------------------------------------------------------ users' devices

        Subject SubjectFor(Node n, Policy pol)
        {
            if (n.Kind == "connector")
            {
                Subject cs = new Subject("connector:" + n.Name, new HashSet<string>());
                cs.Site = n.Site; cs.Tags = new HashSet<string>(); cs.ApprovedUntil = new Dictionary<string, long>(); cs.LastUsed = new Dictionary<string, long>();
                return cs;
            }
            Tenant t = St.Tenant(n.TenantId);
            List<string> extra = ExtraGroups(t, n.User).ToList();
            if (n.Guest) extra.Add("guests");   // F18
            Subject s = new Subject(n.User, pol.GroupsOf(n.User, extra));
            s.DeviceSigned = n.Signed;
            s.Tags = new HashSet<string>(n.Tags ?? new List<string>());
            s.Posture = PostureFacts.FromJson(n.Posture);
            s.MfaAt = n.MfaAt;
            s.ApprovedUntil = new Dictionary<string, long>();
            s.LastUsed = new Dictionary<string, long>();
            long now = Clock.Unix();
            lock (St.Sync)
            {
                foreach (Approval a in St.D.Approvals)
                    if (a.TenantId == n.TenantId && a.User == n.User && a.Status == "approved" && a.Until > now)
                        s.ApprovedUntil[a.Resource] = Math.Max(a.Until, s.ApprovedUntil.ContainsKey(a.Resource) ? s.ApprovedUntil[a.Resource] : 0);
                string prefix = n.TenantId + "|" + n.User + "|";
                foreach (KeyValuePair<string, long> kv in St.D.LastUsed)
                    if (kv.Key.StartsWith(prefix)) s.LastUsed[kv.Key.Substring(prefix.Length)] = kv.Value;
                s.EligibleSince = new Dictionary<string, long>();
                if (St.D.EligibleSince != null)
                    foreach (KeyValuePair<string, long> kv in St.D.EligibleSince)
                        if (kv.Key.StartsWith(prefix)) s.EligibleSince[kv.Key.Substring(prefix.Length)] = kv.Value;
            }
            return s;
        }

        JsonNode DeviceRpc(Ctx ctx, Node n, string method, JsonObject p)
        {
            Policy pol = PolicyFor(n.TenantId);
            switch (method)
            {
                case "whoami":
                    {
                        Subject s = SubjectFor(n, pol);
                        JsonArray g = new JsonArray(); foreach (string x in s.Groups.OrderBy(x => x)) g.Add(x);
                        bool mfa; lock (St.Sync) mfa = St.D.Mfa.Any(x => x.TenantId == n.TenantId && x.User == n.User);
                        return O("user", n.User, "device", n.Name, "nodeId", n.Id, "tenant", n.TenantId, "groups", g, "signed", n.Signed,
                                 "mfaEnrolled", mfa, "mfaAt", n.MfaAt, "crypto", Suite.Id, "tags", n.Tags == null ? null : string.Join(",", n.Tags),
                                 "keyExpiresAt", n.KeyExpiresAt, "guest", n.Guest, "ephemeral", n.Ephemeral, "posture", n.Posture,
                                 "source", SourceInfo());   // vote 8 (X2): device users get the AGPL-3.0 offer in `keyway status`
                    }
                case "ls":
                    {
                        JsonArray a = new JsonArray();
                        foreach (Decision d in pol.Discover(SubjectFor(n, pol)))
                            a.Add(O("resource", d.Resource, "protocol", d.Protocol, "site", d.Site, "allowed", d.Allowed, "reason", d.Reason,
                                    "hint", d.Hint, "needsMfa", d.NeedsMfa, "needsApproval", d.NeedsApproval, "account", d.Account,
                                    "description", pol.Resources[d.Resource].Description, "cidr", pol.Resources[d.Resource].Cidr, "ports", pol.Resources[d.Resource].Ports, "port", PortOf(pol.Resources[d.Resource].Address)));
                        return a;
                    }
                case "open": return Open(ctx, n, pol, p);
                case "offline.grants": return OfflineGrants(ctx, n, pol);
                case "posture.report":
                    {
                        StorePosture(n, p["posture"] as JsonObject);
                        return O("ok", true, "posture", n.Posture);
                    }
                case "netinfo":
                    {
                        // T2 netcheck: where this device's sessions may be relayed (names and addresses only; no tickets).
                        JsonArray rl = new JsonArray();
                        string mode = pol.Routing.Relays ?? "any";
                        lock (St.Sync) foreach (RelayInfo r in St.D.Relays.Where(x => x.TenantId == n.TenantId)) rl.Add(O("name", r.Name, "address", r.Address, "owner", "organization"));
                        if (mode != "own-only") rl.Add(O("name", Cfg.RelayName, "address", RelayAddress, "owner", "server"));
                        return O("relays", rl, "routing", mode, "preferDirect", pol.Routing.PreferDirect, "crypto", Suite.Id);
                    }
                case "web.link": return WebLinkCreate(n);   // vote 9
                case "request": return RequestAccess(n, pol, p);
                case "mfa.verify": return MfaVerify(n, p);
                case "sshcert": return IssueSshCert(n, pol, p);
                case "wake": return Wake(n, pol, p);
                case "approvals":
                    {
                        JsonArray a = new JsonArray();
                        lock (St.Sync) foreach (Approval x in St.D.Approvals.Where(x => x.TenantId == n.TenantId && x.User == n.User).Reverse().Take(20)) a.Add(Store.ToNode(x));
                        return a;
                    }
            }
            if (method.StartsWith("me.") && n.Kind == "user") return MeRpc(n.TenantId, n.User, n, Actor(n), method, p);   // vote 9: same self-service as the web
            throw new UserFacingException("Unknown request '" + method + "'.", "Update your keyway client.");
        }

        string Actor(Node n) { return (n.User ?? "?") + "@" + n.Name; }

        JsonNode Open(Ctx ctx, Node n, Policy pol, JsonObject p)
        {
            string res = S(p, "resource");
            string path = S(p, "path") ?? "auto";
            if (p["posture"] is JsonObject) StorePosture(n, (JsonObject)p["posture"]);
            if (res != null && (res.StartsWith("share:") || res.StartsWith("exit:"))) return OpenSpecial(ctx, n, pol, p, res, path);
            Decision d = pol.Evaluate(SubjectFor(n, pol), res);
            if (n.Kind == "user") AnomalyConnect(St.Tenant(n.TenantId), pol, n.User, ctx.Remote, d.Allowed);   // F53
            if (!d.Allowed)
            {
                Audit.Append(n.TenantId, Actor(n), "connect", res, "denied", O("reason", d.Reason, "rule", d.Rule));
                throw new UserFacingException(d.Reason, d.Hint);
            }
            PolicyResource r = pol.Resources[res];
            string address = r.Address;
            if (r.Cidr != null)
            {
                // T1: a concrete IP:port inside the resource's subnet and port list; hostnames are never accepted here.
                IPAddress tip; int tport;
                string target = S(p, "target");
                if (!Cidr.TryTarget(target, out tip, out tport))
                    throw new UserFacingException("'" + res + "' is a subnet resource: say which IP:port to reach (an IP address, not a name).", "e.g. keyway up, then connect to " + r.Cidr.Split('/')[0] + ":" + r.Ports.Split(',')[0].Split('-')[0]);
                if (!Cidr.Contains(r.Cidr, tip) || !Cidr.PortIn(r.Ports, tport))
                {
                    Audit.Append(n.TenantId, Actor(n), "connect", res, "denied", O("reason", "target outside the resource", "target", target));
                    throw new UserFacingException(Cidr.Format(tip, tport) + " is not inside '" + res + "' (" + r.Cidr + ", ports " + r.Ports + ").", "Run `keyway ls` to see the subnets and ports you can reach.");
                }
                address = Cidr.Format(tip, tport);
            }
            List<Node> cands;
            lock (St.Sync) cands = St.D.Nodes.Where(x => x.TenantId == n.TenantId && x.Kind == "connector" && x.Site == r.Site && !x.Revoked).ToList();
            cands = cands.Where(x => LiveMux(x.Id) != null).ToList();
            if (cands.Count == 0)
            {
                Audit.Append(n.TenantId, Actor(n), "connect", res, "failed", O("reason", "no connector online for site " + r.Site));
                throw new UserFacingException("No connector for site '" + r.Site + "' is online, so '" + res + "' can't be reached right now.",
                    "Check that keyway-connector is running at that site (admin: keyway-server nodes).");
            }
            Node conn = cands[RandomNumberGenerator.GetInt32(cands.Count)];   // several connectors per site = high availability
            return IssueSession(ctx, n, pol, p, d, res, address, r.Protocol, conn, r.Cidr != null ? "cidr" : null, path, null);
        }

        /// Signs the session ticket and arranges the route (direct or relay). `extra` adds ticket fields (share name, exit host).
        JsonObject IssueSession(Ctx ctx, Node n, Policy pol, JsonObject p, Decision d, string res, string address, string protocol, Node conn, string kind, string path, JsonObject extra)
        {
            string sid = Store.NewId("s");
            JsonObject tb = O("sid", sid, "tenant", n.TenantId, "user", Who(n), "client", ctx.Peer.Fingerprint, "connector", conn.Id,
                              "resource", res, "address", address, "protocol", protocol, "record", d.Record, "rule", d.Rule, "account", d.Account);
            if (kind != null) tb["skind"] = kind;   // session kind; "kind" is the ticket type and Ticket.Issue overwrites it
            if (extra != null) foreach (KeyValuePair<string, JsonNode> kv in extra) tb[kv.Key] = kv.Value == null ? null : kv.Value.DeepClone();
            if (n.LockSig != null) tb["clientLockSig"] = n.LockSig;   // A11: verified by connectors that pinned the lock key
            long maxUntil = Clock.Unix() + pol.Routing.EffectiveMaxSessionMinutes() * 60L;
            tb["maxUntil"] = maxUntil;
            string ticket = Ticket.Issue(Key, "session", tb, 60);
            JsonObject resp = O("sid", sid, "ticket", ticket, "connectorKey", conn.PublicKey, "protocol", protocol, "account", d.Account, "record", d.Record);
            string route;
            if (path == "auto" && pol.Routing.PreferDirect && !string.IsNullOrEmpty(conn.DirectAddr))
            {
                resp["direct"] = conn.DirectAddr;
                route = "direct";
            }
            else
            {
                RelayInfo relay = PickRelay(n.TenantId, pol);
                string rt = Ticket.Issue(Key, "relay", O("sid", sid, "relay", relay.Name), 60);
                LiveMux(conn.Id).Notify("dial", O("sid", sid, "relay", relay.Address, "relayTicket", rt));
                resp["relay"] = relay.Address; resp["relayTicket"] = rt; resp["relayName"] = relay.Name;
                route = "relay:" + relay.Name;
            }
            LiveSession ls = new LiveSession();
            ls.Sid = sid; ls.Tenant = n.TenantId; ls.User = Who(n); ls.ClientFingerprint = ctx.Peer.Fingerprint; ls.ClientNode = n.Id;
            ls.ConnectorId = conn.Id; ls.Resource = res; ls.Route = route; ls.Started = Clock.Unix(); ls.MaxUntil = maxUntil;
            Sessions.Issued(ls);
            lock (St.Sync) St.D.LastUsed[n.TenantId + "|" + Who(n) + "|" + d.Rule] = Clock.Unix();
            St.Save();
            Audit.Append(n.TenantId, Actor(n), "connect", res, "allowed",
                O("rule", d.Rule, "sid", sid, "connector", conn.Name, "route", route, "record", d.Record, "crypto", Suite.Id, "purpose", S(p, "purpose") == "ping" ? "ping" : null, "exitTo", kind == "exit" ? address : null, "kind", kind));
            return resp;
        }

        RelayInfo PickRelay(string tenant, Policy pol)
        {
            string mode = pol.Routing.Relays ?? "any";
            List<RelayInfo> own;
            lock (St.Sync) own = St.D.Relays.Where(x => x.TenantId == tenant && pol.Routing.OwnRelays != null && pol.Routing.OwnRelays.Contains(x.Name)).ToList();
            if (mode != "any" && own.Count > 0) return own[RandomNumberGenerator.GetInt32(own.Count)];
            if (mode == "own-only")
                throw new UserFacingException("This organization routes traffic only through its own relays, and none of " +
                    string.Join(", ", pol.Routing.OwnRelays ?? new List<string>()) + " is registered.",
                    "Run a relay on your network (keyway-server relay ...) and register it: keyway-server relays add <name> <host:port>.");
            RelayInfo b = new RelayInfo(); b.Name = Cfg.RelayName; b.Address = RelayAddress;
            return b;
        }

        JsonNode RequestAccess(Node n, Policy pol, JsonObject p)
        {
            string res = S(p, "resource");
            string reason = (S(p, "reason") ?? "").Trim();
            Decision d = pol.Evaluate(SubjectFor(n, pol), res);
            if (d.Allowed) return O("status", "already-allowed", "rule", d.Rule);
            if (!d.NeedsApproval) throw new UserFacingException(d.Reason, d.Hint);
            if (reason.Length == 0 || reason.Length > 500) throw new UserFacingException("Give a short reason (1-500 characters).", "keyway request <resource> --reason \"why\"");
            PolicyRule rule = pol.Rules.First(x => x.Name == d.Rule);
            int minutes = Math.Min(Math.Max(I(p, "minutes", rule.Jit.MaxMinutes), 1), rule.Jit.MaxMinutes);
            Approval a = new Approval();
            a.Id = Store.NewId("a"); a.TenantId = n.TenantId; a.User = n.User; a.NodeId = n.Id; a.Resource = res; a.Reason = reason;
            a.Minutes = minutes; a.RequestedAt = Clock.Unix(); a.Rule = rule.Name;
            if (!rule.Jit.Approval) { a.Status = "approved"; a.DecidedBy = "auto (rule " + rule.Name + ")"; a.DecidedAt = a.RequestedAt; a.Until = a.RequestedAt + minutes * 60L; }
            else a.Status = "pending";
            lock (St.Sync) St.D.Approvals.Add(a);
            St.Save();
            Audit.Append(n.TenantId, Actor(n), "access.request", res, a.Status, O("id", a.Id, "minutes", minutes, "reason", reason));
            if (a.Status == "pending") Alert(n.TenantId, n.User + " asks for " + minutes + " min on " + res + ": " + reason + " (approve: keyway-server approvals approve " + a.Id + ")", null);
            return O("id", a.Id, "status", a.Status, "until", a.Until, "minutes", minutes);
        }

        JsonNode MfaVerify(Node n, JsonObject p)
        {
            MfaSecret ms;
            lock (St.Sync) ms = St.D.Mfa.FirstOrDefault(x => x.TenantId == n.TenantId && x.User == n.User);
            if (ms == null) throw new UserFacingException("MFA is not set up for " + n.User + ".", "Ask an admin to run: keyway-server mfa enroll " + n.User);
            byte[] secret = mfaSeal.Open(Bin.FromB64Url(ms.Sealed), "mfa/" + n.TenantId + "/" + n.User);
            long c = Totp.Verify(secret, S(p, "code"), Clock.Unix());
            CryptographicOperations.ZeroMemory(secret);
            lock (St.Sync)   // replay protection is per user (all devices), not per device
            {
                if (c < 0 || c <= ms.LastCounter)
                {
                    Audit.Append(n.TenantId, Actor(n), "mfa.verify", n.User, "denied", null);
                    throw new UserFacingException("That code is not valid (or was already used).", "Use the current code from your authenticator app.");
                }
                ms.LastCounter = c;
            }
            n.MfaAt = Clock.Unix(); n.MfaCounter = c;
            St.Save();
            Audit.Append(n.TenantId, Actor(n), "mfa.verify", n.User, "ok", null);
            return O("ok", true, "at", n.MfaAt);
        }

        JsonNode IssueSshCert(Node n, Policy pol, JsonObject p)
        {
            string res = S(p, "resource");
            Decision d = pol.Evaluate(SubjectFor(n, pol), res);
            if (!d.Allowed) { Audit.Append(n.TenantId, Actor(n), "sshcert", res, "denied", O("reason", d.Reason)); throw new UserFacingException(d.Reason, d.Hint); }
            if (pol.Resources[res].Protocol != "ssh") throw new UserFacingException("'" + res + "' is not an SSH resource.", "");
            int minutes = Math.Min(Math.Max(I(p, "minutes", 60), 1), 720);
            if (pol.Ssh != null && pol.Ssh.RequireRegisteredKeys)   // vote 9: only keys the person registered in My account
            {
                string fp; try { fp = ParseSshKey(S(p, "publicKey")).Fingerprint; } catch (UserFacingException) { fp = null; }
                bool known; lock (St.Sync) known = fp != null && St.D.SshKeys.Any(x => x.TenantId == n.TenantId && x.User == n.User && x.Fingerprint == fp);
                if (!known)
                {
                    Audit.Append(n.TenantId, Actor(n), "sshcert", res, "denied", O("reason", "unregistered key", "fingerprint", fp));
                    throw new UserFacingException("This SSH key isn't registered to you" + (fp == null ? "." : " (" + fp + ")."), "Add its .pub file in the web app under My account, SSH keys.");
                }
            }
            string principal = d.Account ?? n.User;
            List<string> principals = new List<string> { principal };
            if (d.Ssh != null && d.Ssh.ExtraPrincipals != null) foreach (string x in d.Ssh.ExtraPrincipals) { string pr = x.Replace("{user}", n.User); if (!principals.Contains(pr)) principals.Add(pr); }   // F23 sudo-on-approval
            ulong serial = BitConverter.ToUInt64(Bin.Random(8), 0) >> 1;
            string cert = SshCert.SignUser(sshCa, S(p, "publicKey"), "keyway:" + n.TenantId + ":" + n.User + "@" + n.Name, principals.ToArray(), minutes, serial,
                d.Ssh == null ? null : d.Ssh.ForceCommand, d.Ssh == null || !d.Ssh.NoPty, d.Ssh == null ? null : d.Ssh.SourceAddress);
            Audit.Append(n.TenantId, Actor(n), "sshcert", res, "issued", O("principal", string.Join(",", principals), "minutes", minutes, "serial", serial.ToString(),
                "forceCommand", d.Ssh == null ? null : d.Ssh.ForceCommand, "pty", d.Ssh == null || !d.Ssh.NoPty));
            return O("certificate", cert, "principal", principal, "minutes", minutes, "caPublic", File.ReadAllText(P("ssh-ca.pub")).Trim());
        }

        JsonNode Wake(Node n, Policy pol, JsonObject p)
        {
            string res = S(p, "resource");
            Decision d = pol.Evaluate(SubjectFor(n, pol), res);
            if (!d.Allowed && !d.Conditional) throw new UserFacingException(d.Reason, d.Hint);
            PolicyResource r = pol.Resources[res];
            if (string.IsNullOrEmpty(r.Mac)) throw new UserFacingException("'" + res + "' has no MAC address in the policy, so it can't be woken.", "Add \"mac\" to the resource.");
            Node conn;
            lock (St.Sync) conn = St.D.Nodes.FirstOrDefault(x => x.TenantId == n.TenantId && x.Kind == "connector" && x.Site == r.Site && !x.Revoked && LiveMux(x.Id) != null);
            if (conn == null) throw new UserFacingException("No connector online at site '" + r.Site + "' to send the wake-up.", "");
            LiveMux(conn.Id).Notify("wake", O("mac", r.Mac, "resource", res));
            Audit.Append(n.TenantId, Actor(n), "wake", res, "sent", O("connector", conn.Name));
            return O("sent", true, "via", conn.Name);
        }

        // ------------------------------------------------------------------ connectors and agents

        JsonNode ConnectorRpc(Node n, string method, JsonObject p)
        {
            switch (method)
            {
                case "hello":
                    n.Version = S(p, "version");
                    n.DirectAddr = S(p, "direct");
                    St.Save();
                    Audit.Append(n.TenantId, n.Name, "connector.online", n.Site, "ok", O("version", n.Version, "direct", n.DirectAddr));
                    {
                        // Reconcile (A10): the connector lists the sessions it still carries; kill the ones that must not survive.
                        Dictionary<string, string> kill = Sessions.Reconcile(n.Id, n.TenantId, p["sessions"] as JsonArray, ClientStillAllowed, Clock.Unix());
                        JsonArray ka = new JsonArray();
                        foreach (KeyValuePair<string, string> kv in kill)
                        {
                            ka.Add(O("sid", kv.Key, "reason", kv.Value));
                            Audit.Append(n.TenantId, "control", "session.kill", kv.Key, "ok", O("reason", kv.Value, "connector", n.Name, "via", "reconcile"));
                        }
                        JsonObject hr = O("recordingKey", St.Tenant(n.TenantId).RecordingPublic, "rootKey", RootPub.Encode(), "serverKey", Key.Public.Encode(), "nodeId", n.Id);
                        hr["kill"] = ka;
                        return hr;
                    }
                case "session.start":
                    {
                        LiveSession s;
                        bool ok = Sessions.Started(n.Id, n.TenantId, p, Clock.Unix(), out s);
                        if (ok && s.BreakGlass) Audit.Append(n.TenantId, n.Name, "session.start", s.Resource, "breakglass", O("sid", s.Sid, "user", s.User, "note", "break-glass sessions have no maximum lifetime"));
                        return O("ok", true, "kill", !ok);
                    }
                case "heartbeat":
                    return O("ok", true);
                case "publish.check":   // A13
                    {
                        string res = S(p, "resource");
                        Policy pol = PolicyFor(n.TenantId);
                        PolicyResource r;
                        if (res == null || !pol.Resources.TryGetValue(res, out r) || r.Site != n.Site || !r.Public || r.Cidr != null)
                        {
                            Audit.Append(n.TenantId, n.Name, "publish.start", res, "denied", O("reason", "not a public resource of site " + n.Site));
                            throw new UserFacingException("'" + res + "' is not a public resource of site " + n.Site + ".", "An admin marks it in the policy: \"public\": true.");
                        }
                        Audit.Append(n.TenantId, n.Name, "publish.start", res, "ok", O("listen", S(p, "listen"), "address", r.Address));
                        return O("address", r.Address);
                    }
                case "publish.visit":
                    Audit.Append(n.TenantId, n.Name, "publish.visit", S(p, "resource"), "ok", O("from", S(p, "from")));
                    return O("ok", true);
                case "session.end":
                    Sessions.Ended(S(p, "sid"), n.Id);
                    Audit.Append(n.TenantId, n.Name, "session.end", S(p, "resource"), S(p, "error") == null ? "ok" : (S(p, "error").StartsWith("refused at the exit") ? "denied" : "error"),
                        O("sid", S(p, "sid"), "user", S(p, "user"), "exitTo", S(p, "exitTo"), "bytesUp", I(p, "up", 0), "bytesDown", I(p, "down", 0),
                          "seconds", I(p, "seconds", 0), "recording", S(p, "recording"), "error", S(p, "error"), "route", S(p, "route")));
                    return O("ok", true);
            }
            throw new UserFacingException("Unknown connector request '" + method + "'.", "");
        }

        JsonNode AgentRpc(Node n, string method, JsonObject p)
        {
            switch (method)
            {
                case "hello":
                case "heartbeat":
                    {
                        JsonArray running = p["running"] as JsonArray;   // R2: current agents list their runs; older ones don't
                        if (running != null) RunsProgress(n, running, method == "hello");
                        else { n.ReportsRunning = false; if (method == "hello") RunsLost(n, "the agent reconnected without reporting the result"); }   // P5: never hang a rollout
                        n.Version = S(p, "version") ?? n.Version;
                        JsonObject inv = p["inventory"] as JsonObject;
                        if (inv != null) n.Inventory = (JsonObject)inv.DeepClone();
                        JsonArray checks = p["checks"] as JsonArray;
                        if (checks != null)
                        {
                            HashSet<string> wasFailing = new HashSet<string>();
                            if (n.Checks != null) foreach (JsonNode c in n.Checks) if (c["ok"] != null && c["ok"].ToString() == "false") wasFailing.Add(c["name"].ToString());
                            foreach (JsonNode c in checks)
                            {
                                string name = c["name"].ToString(); bool ok = c["ok"].ToString() == "true";
                                if (!ok && !wasFailing.Contains(name)) Alert(n.TenantId, "check '" + name + "' failed on " + n.Name + ": " + c["detail"], null);
                                if (ok && wasFailing.Contains(name)) Alert(n.TenantId, "check '" + name + "' recovered on " + n.Name, null);
                            }
                            n.Checks = (JsonArray)checks.DeepClone();
                        }
                        JsonObject files = p["files"] as JsonObject;
                        if (files != null)
                        {
                            Dictionary<string, string> cur = new Dictionary<string, string>();
                            foreach (KeyValuePair<string, JsonNode> kv in files) cur[kv.Key] = kv.Value == null ? "" : kv.Value.ToString();
                            if (n.FileBaseline == null) n.FileBaseline = new Dictionary<string, string>(cur);
                            else
                                foreach (KeyValuePair<string, string> kv in cur)
                                {
                                    string baseHash, prevHash = null;
                                    if (n.FileHashes != null) n.FileHashes.TryGetValue(kv.Key, out prevHash);
                                    if ((!n.FileBaseline.TryGetValue(kv.Key, out baseHash) || baseHash != kv.Value) && prevHash != kv.Value)
                                        Alert(n.TenantId, "configuration drift on " + n.Name + ": " + kv.Key + " changed (accept: keyway-server drift accept " + n.Id + ")", null);
                                }
                            n.FileHashes = cur;
                        }
                        if (method == "hello") Audit.Append(n.TenantId, n.Name, "agent.online", n.Site, "ok", O("version", n.Version));
                        St.Save();
                        return O("ok", true, "nodeId", n.Id);
                    }
                case "runbook.result":
                    {
                        RunbookRun r;
                        lock (St.Sync) r = St.D.Runs.FirstOrDefault(x => x.Id == S(p, "id") && x.NodeId == n.Id);
                        if (r == null || (r.Status != "sent" && r.Status != "lost")) throw new UserFacingException("Unknown run, or a run that was not sent to this agent.", "");
                        if (r.Status == "lost")
                        {
                            // R2: a result after the run was marked lost (e.g. a network partition) is recorded, not dropped. The
                            // rollout already stopped when it was lost, so nothing else happens.
                            string was = r.Output;
                            r.Late = true; r.ExitCode = I(p, "exit", -1); r.Status = S(p, "status") ?? "done"; r.FinishedAt = Clock.Unix();
                            r.Output = "[late result; it had been marked lost: " + was + "]\n" + S(p, "output");
                            if (r.Output.Length > 65536) r.Output = r.Output.Substring(0, 65536);
                            St.Save();
                            Audit.Append(n.TenantId, n.Name, "runbook.late", r.Name, r.Status, O("id", r.Id, "exit", r.ExitCode));
                            return O("ok", true, "late", true);
                        }
                        r.ExitCode = I(p, "exit", -1); r.Output = S(p, "output"); r.Status = S(p, "status") ?? "done"; r.FinishedAt = Clock.Unix();
                        if (r.Output != null && r.Output.Length > 65536) r.Output = r.Output.Substring(0, 65536);
                        St.Save();
                        Audit.Append(n.TenantId, n.Name, "runbook.result", r.Name, r.Status, O("id", r.Id, "exit", r.ExitCode));
                        RunFinished(n, r);
                        return O("ok", true);
                    }
            }
            throw new UserFacingException("Unknown agent request '" + method + "'.", "");
        }

        // ------------------------------------------------------------------ admin API (CLI with the root key, admin devices, console)

        public JsonNode AdminRpc(string tenant, string actor, bool root, string method, JsonObject p)
        {
            Tenant t = St.Tenant(tenant);
            if (t == null) throw new UserFacingException("Unknown tenant '" + tenant + "'.", "");
            Policy pol = PolicyFor(tenant);
            JsonNode ext;
            if (IdentityAdmin(t, tenant, actor, method, p, out ext)) return ext;
            if (OpsAdmin(tenant, actor, method, p, out ext)) return ext;
            if (ApiKeyAdmin(t, tenant, actor, method, p, out ext)) return ext;
            if (ComplianceAdmin(t, tenant, actor, method, p, out ext)) return ext;
            if (SecretsAdmin(t, tenant, actor, method, p, out ext)) return ext;
            switch (method)
            {
                case "status":
                    {
                        List<Node> ns; int pending;
                        lock (St.Sync) { ns = St.D.Nodes.Where(x => x.TenantId == tenant).ToList(); pending = St.D.Approvals.Count(x => x.TenantId == tenant && x.Status == "pending"); }
                        return O("version", Version, "crypto", Suite.Id, "tenant", tenant, "tenantName", t.Name, "mode", Cfg.Mode,
                            "users", ns.Where(x => x.Kind == "user" && !x.Revoked).Select(x => x.User).Distinct().Count(),
                            "devices", ns.Count(x => x.Kind == "user" && !x.Revoked), "connectors", ns.Count(x => x.Kind == "connector" && !x.Revoked),
                            "agents", ns.Count(x => x.Kind == "agent" && !x.Revoked), "online", ns.Count(x => Online(x.Id)),
                            "pendingApprovals", pending, "resources", pol.Resources.Count, "rules", pol.Rules.Count, "sites", pol.Sites.Count,
                            "relaySessions", Relay == null ? 0 : Relay.Sessions, "relayBytes", Relay == null ? 0 : Relay.Bytes,
                            "serverKey", Key.Public.Fingerprint, "rootKey", RootPub.Fingerprint, "uptimeSeconds", (long)(DateTime.UtcNow - started).TotalSeconds,
                            "margins", Margins(tenant, pol),
                            "source", SourceInfo());   // vote 8: the AGPL-3.0 offer as the server sees it, for the console
                    }
                case "token.create":
                    {
                        string kind = S(p, "kind") ?? "user";
                        if (kind != "user" && kind != "connector" && kind != "agent") throw new UserFacingException("kind must be user, connector or agent", "");
                        string user = S(p, "user"), site = S(p, "site");
                        if (kind == "user" && !System.Text.RegularExpressions.Regex.IsMatch(user ?? "", "^[a-z0-9][a-z0-9._-]{0,62}$"))
                            throw new UserFacingException("A user token needs --user <name> (lowercase).", "");
                        if (kind == "connector" && (site == null || !pol.Sites.ContainsKey(site)))
                            throw new UserFacingException("A connector token needs --site <name>, and the site must exist in the policy.", "Add it under \"sites\" first.");
                        string secret = Bin.B64Url(Bin.Random(32));
                        EnrollToken et = new EnrollToken();
                        et.Id = Store.NewId("t"); et.TenantId = tenant; et.Kind = kind; et.User = kind == "user" ? user : null; et.Site = site;
                        et.Hash = Bin.Hex(Bin.Sha256(Bin.Utf8(secret))); et.CreatedBy = actor;
                        et.ExpiresAt = Clock.Unix() + Math.Min(Math.Max(I(p, "hours", 24), 1), 24 * 30) * 3600L;
                        et.UsesLeft = B(p, "reusable") ? int.MaxValue : Math.Min(Math.Max(I(p, "uses", 1), 1), 1000);   // A12 reusable keys last until they expire
                        et.Tags = ParseTags(S(p, "tags")); if (et.Tags.Count == 0) et.Tags = null;
                        et.Ephemeral = B(p, "ephemeral");
                        et.Guest = kind == "user" && B(p, "guest");   // F18
                        if (et.Guest) { et.AccessDays = Math.Min(Math.Max(I(p, "accessDays", 7), 1), 365); et.UsesLeft = 1; }
                        if (et.Tags != null && kind == "user" && !B(p, "allowUserTags")) throw new UserFacingException("Tags are for servers and automation (connectors, agents, CI devices).", "To tag a person's device anyway, add --allow-user-tags.");
                        lock (St.Sync) St.D.Tokens.Add(et);
                        St.Save();
                        Audit.Append(tenant, actor, "token.create", et.Id, "ok", O("kind", kind, "user", et.User, "site", site, "uses", et.UsesLeft == int.MaxValue ? -1 : et.UsesLeft,
                            "tags", et.Tags == null ? null : string.Join(",", et.Tags), "ephemeral", et.Ephemeral, "guest", et.Guest, "accessDays", et.AccessDays));
                        string tokStr = "kwe1." + et.Id + "." + secret + "." + Key.Public.Fingerprint;
                        return O("token", tokStr, "expiresAt", et.ExpiresAt, "uses", et.UsesLeft == int.MaxValue ? -1 : et.UsesLeft, "kind", kind, "reusable", et.UsesLeft == int.MaxValue,
                                 "ephemeral", et.Ephemeral, "guest", et.Guest, "accessDays", et.AccessDays, "invite", et.Guest ? "keyway login --token " + tokStr : null);
                    }
                case "nodes.list":
                    {
                        JsonArray a = new JsonArray();
                        lock (St.Sync)
                            foreach (Node x in St.D.Nodes.Where(x => x.TenantId == tenant))
                                a.Add(O("id", x.Id, "kind", x.Kind, "name", x.Name, "user", x.User, "site", x.Site, "fingerprint", x.Fingerprint,
                                        "signed", x.Signed, "revoked", x.Revoked, "online", Online(x.Id), "lastSeen", x.LastSeen, "createdAt", x.CreatedAt,
                                        "version", x.Version, "direct", x.DirectAddr, "inventory", x.Inventory, "checks", x.Checks, "tags", x.Tags == null ? null : string.Join(",", x.Tags),
                                        "ephemeral", x.Ephemeral, "guest", x.Guest, "keyExpiresAt", x.KeyExpiresAt, "lockSigned", x.LockSig != null, "via", x.Via, "posture", x.Posture,
                                        "drift", x.FileBaseline != null && x.FileHashes != null && x.FileHashes.Any(kv => !x.FileBaseline.ContainsKey(kv.Key) || x.FileBaseline[kv.Key] != kv.Value)));
                        return a;
                    }
                case "sso.unbind":
                    {
                        // R5: clears the user's SSO binding (e-mail owner and IdP account) so a replaced IdP account can sign in.
                        string u = S(p, "user") ?? "";
                        Tenant tt = St.Tenant(tenant);
                        bool had = false;
                        lock (St.Sync)
                        {
                            if (tt.OidcNames != null && tt.OidcNames.Remove(u)) had = true;
                            if (tt.OidcSubs != null && tt.OidcSubs.Remove(u)) had = true;
                        }
                        if (!had) throw new UserFacingException("No SSO binding for user '" + u + "'.", "");
                        St.Save();
                        Audit.Append(tenant, actor, "sso.unbind", u, "ok", null);
                        return O("ok", true, "user", u);
                    }
                case "nodes.revoke":
                case "nodes.sign":
                case "drift.accept":
                    {
                        Node x = St.NodeById(S(p, "id"));
                        if (x == null || x.TenantId != tenant) throw new UserFacingException("No such device in this tenant.", "List them with: keyway-server nodes");
                        if (method == "nodes.revoke") x.Revoked = true;
                        else if (method == "nodes.sign") x.Signed = true;
                        else x.FileBaseline = x.FileHashes == null ? null : new Dictionary<string, string>(x.FileHashes);
                        St.Save();
                        if (method == "nodes.revoke") Disconnect(x.Id);
                        if (method == "nodes.revoke") EndWebSessionsFor(tenant, null, x.Id);   // vote 9: its web sessions end with it
                        if (method == "nodes.revoke")
                            foreach (LiveSession s in Sessions.Where(z => z.ClientNode == x.Id || z.ConnectorId == x.Id || (x.Fingerprint != null && z.ClientFingerprint == x.Fingerprint)))
                                KillSession(s.Sid, actor, "device " + x.Name + " was revoked");
                        Audit.Append(tenant, actor, method, x.Id, "ok", O("name", x.Name, "user", x.User));
                        return O("ok", true, "id", x.Id);
                    }
                case "sessions.list":
                    {
                        JsonArray a = new JsonArray();
                        foreach (LiveSession s in Sessions.List(tenant, Clock.Unix())) a.Add(s.ToJson());
                        return a;
                    }
                case "sessions.watch":   // F31: live view of a RECORDED session, from its connector
                    {
                        string sid = S(p, "sid");
                        LiveSession s = Sessions.Where(z => z.Tenant == tenant && z.Sid == sid).FirstOrDefault();
                        if (s == null) return O("ended", true);
                        Mux cm = LiveMux(s.ConnectorId);
                        if (cm == null) throw new UserFacingException("The connector for this session is offline.", "");
                        bool firstWatch;
                        lock (watchAudited) firstWatch = watchAudited.Add(actor + "|" + sid);
                        if (firstWatch) Audit.Append(tenant, actor, "session.watch", s.Resource, "ok", O("sid", sid, "user", s.User));
                        JsonObject wp = O("sid", sid); wp["since"] = p["since"] == null ? 0 : (long)p["since"];
                        return cm.Call("peek", wp, 10000);
                    }
                case "sessions.kill":
                    {
                        string sid = S(p, "sid"), user = S(p, "user"), dev = S(p, "device");
                        if (sid == null && user == null && dev == null) throw new UserFacingException("Say which sessions to end.", "Give a session id, or --user NAME, or --device ID (list them with: keyway-server sessions).");
                        List<LiveSession> hit = Sessions.Where(z => z.Tenant == tenant && (sid == null || z.Sid == sid) && (user == null || z.User == user) && (dev == null || z.ClientNode == dev));
                        if (sid != null && hit.Count == 0) throw new UserFacingException("No live session " + sid + " in this tenant.", "List them with: keyway-server sessions");
                        foreach (LiveSession s in hit) KillSession(s.Sid, actor, S(p, "reason") ?? "ended by an admin");
                        return O("killed", hit.Count);
                    }
                case "policy.get":
                    return O("json", File.ReadAllText(Path.Combine(TenantDir(tenant), "policy.json")));
                case "policy.check":
                case "policy.set":
                    {
                        string json = S(p, "json");
                        Policy np = Policy.Parse(json);
                        if (np.Siem != null && np.Siem.TokenEnv != null && !SiemForwarder.TokenEnvAllowed(tenant, np.Siem.TokenEnv))
                            throw new UserFacingException("siem.tokenEnv must name a variable starting with " + SiemForwarder.TokenEnvPrefix(tenant) + (tenant == "default" ? " (or KEYWAY_SIEM_TOKEN)" : ""), "Each organization reads only its own KEYWAY_SIEM_<ORG>_ variables, so one organization cannot send another one's secret to its collector.");
                        if (method == "policy.check") return O("ok", true, "resources", np.Resources.Count, "rules", np.Rules.Count);
                        if (np.Siem != null && np.Siem.ClientCert == "generated") SiemClientCertCall(tenant, actor, "show");   // vote 13: made before the first export, so it can be pinned
                        Files.WriteAtomicText(Path.Combine(TenantDir(tenant), "policy.json"), json);
                        lock (policies) policies[tenant] = np;
                        Audit.Append(tenant, actor, "policy.set", tenant, "ok", O("sha256", Bin.Hex(Bin.Sha256(Bin.Utf8(json))), "rules", np.Rules.Count));
                        RecordEligibility(new string[] { tenant }, "policy set");
                        return O("ok", true, "resources", np.Resources.Count, "rules", np.Rules.Count);
                    }
                case "audit.list":
                    {
                        JsonArray a = new JsonArray();
                        foreach (JsonObject o in Audit.Tail(tenant, Math.Min(I(p, "limit", 100), 5000))) a.Add(o);
                        return a;
                    }
                case "audit.verify":
                    {
                        long count;
                        string problem = AuditLog.Verify(P("audit.jsonl"), Key.Public, out count);
                        return O("ok", problem == null, "entries", count, "problem", problem);
                    }
                case "approvals.list":
                    {
                        JsonArray a = new JsonArray();
                        lock (St.Sync) foreach (Approval x in St.D.Approvals.Where(x => x.TenantId == tenant).Reverse().Take(200)) a.Add(Store.ToNode(x));
                        return a;
                    }
                case "approvals.decide":
                    {
                        Approval a;
                        lock (St.Sync) a = St.D.Approvals.FirstOrDefault(x => x.Id == S(p, "id") && x.TenantId == tenant);
                        if (a == null) throw new UserFacingException("No such request.", "");
                        if (a.Status != "pending") throw new UserFacingException("That request is already " + a.Status + ".", "");
                        bool approve = B(p, "approve");
                        a.Status = approve ? "approved" : "denied"; a.DecidedBy = actor; a.DecidedAt = Clock.Unix();
                        if (approve) a.Until = a.DecidedAt + a.Minutes * 60L;
                        St.Save();
                        Audit.Append(tenant, actor, "access.decide", a.Resource, a.Status, O("id", a.Id, "user", a.User, "minutes", a.Minutes));
                        return Store.ToNode(a);
                    }
                case "mfa.enroll":
                    {
                        string user = S(p, "user");
                        if (string.IsNullOrEmpty(user)) throw new UserFacingException("Which user?", "keyway-server mfa enroll <user>");
                        byte[] secret = Totp.NewSecret();
                        MfaSecret ms = new MfaSecret();
                        ms.TenantId = tenant; ms.User = user; ms.EnrolledAt = Clock.Unix();
                        ms.Sealed = Bin.B64Url(SealKey.Seal(mfaSeal.PublicBlob, secret, "mfa/" + tenant + "/" + user));
                        lock (St.Sync) { St.D.Mfa.RemoveAll(x => x.TenantId == tenant && x.User == user); St.D.Mfa.Add(ms); St.D.MfaPending.RemoveAll(x => x.TenantId == tenant && x.User == user); }
                        St.Save();
                        Audit.Append(tenant, actor, "mfa.enroll", user, "ok", null);
                        return O("user", user, "secret", Totp.Base32(secret), "uri", Totp.Uri("Keyway " + t.Name, user, secret),
                                 "note", "Shown once. Add it to an authenticator app now.");
                    }
                case "mfa.reset":
                    {
                        // Vote 9 (P5): the lost-phone path. Works with the root key from the CLI even with the web and the IdP down.
                        string user = S(p, "user");
                        if (string.IsNullOrEmpty(user)) throw new UserFacingException("Which user?", "keyway-server mfa reset <user>");
                        int n, pending;
                        lock (St.Sync) { n = St.D.Mfa.RemoveAll(x => x.TenantId == tenant && x.User == user); pending = St.D.MfaPending.RemoveAll(x => x.TenantId == tenant && x.User == user); }
                        if (n + pending > 0) St.Save();   // vote 10b (P5): a cleared pending setup must not come back after a restart
                        if (n == 0)
                        {
                            if (pending > 0) Audit.Append(tenant, actor, "mfa.reset", user, "ok", O("pendingOnly", true));
                            throw new UserFacingException(user + " has no two-factor set up." + (pending > 0 ? " Their unfinished setup was cancelled." : ""), "");
                        }
                        Audit.Append(tenant, actor, "mfa.reset", user, "ok", O("pendingCleared", pending > 0));
                        Alert(tenant, "Two-factor was reset for " + user + " by " + actor + ". They can enroll a new authenticator in My account.", O("user", user, "by", actor));
                        return O("ok", true, "user", user, "note", user + " can now enroll a new authenticator in My account (or ask you to run mfa enroll).");
                    }
                case "report.access":
                    {
                        string res = S(p, "resource");
                        HashSet<string> users = new HashSet<string>();
                        lock (St.Sync) foreach (Node x in St.D.Nodes.Where(x => x.TenantId == tenant && x.Kind == "user" && !x.Revoked)) users.Add(x.User);
                        foreach (PolicyGroup g in pol.Groups.Values) if (g.Users != null) foreach (string u in g.Users) users.Add(u);
                        foreach (List<string> g in t.SyncedGroups.Values) foreach (string u in g) users.Add(u);
                        JsonArray a = new JsonArray();
                        foreach (string u in pol.WhoCanReach(res, users.OrderBy(x => x), delegate (string u) { return ExtraGroups(t, u); })) a.Add(u);
                        return O("resource", res, "users", a);
                    }
                case "runbook.run":
                    {
                        string target = S(p, "target") ?? "*", name = S(p, "name");
                        if (string.IsNullOrEmpty(name)) throw new UserFacingException("Which runbook?", "");
                        List<Node> agents;
                        lock (St.Sync) agents = St.D.Nodes.Where(x => x.TenantId == tenant && x.Kind == "agent" && !x.Revoked &&
                            (target == "*" || target == "node:" + x.Id || target == "site:" + x.Site || target == "name:" + x.Name)).ToList();
                        JsonArray a = new JsonArray();
                        foreach (Node ag in agents)
                        {
                            Mux am = LiveMux(ag.Id);
                            RunbookRun r = new RunbookRun();
                            r.Id = Store.NewId("r"); r.TenantId = tenant; r.NodeId = ag.Id; r.Name = name; r.RequestedBy = actor; r.RequestedAt = Clock.Unix();
                            r.Status = am == null ? "offline" : "sent"; if (am != null) r.SentAt = Clock.Unix();
                            lock (St.Sync) { St.D.Runs.Add(r); if (St.D.Runs.Count > 2000) St.D.Runs.RemoveAt(0); }
                            if (am != null) am.Notify("runbook", O("id", r.Id, "name", name));
                            a.Add(O("id", r.Id, "agent", ag.Name, "status", r.Status));
                        }
                        St.Save();
                        Audit.Append(tenant, actor, "runbook.run", name, "sent", O("target", target, "agents", agents.Count));
                        return a;
                    }
                case "runbook.list":
                    {
                        JsonArray a = new JsonArray();
                        lock (St.Sync) foreach (RunbookRun r in St.D.Runs.Where(x => x.TenantId == tenant).Reverse().Take(Math.Min(I(p, "limit", 50), 500))) a.Add(Store.ToNode(r));
                        return a;
                    }
                case "relays.add":
                    {
                        string name = S(p, "name"), addr = S(p, "address");
                        string h; int port; Wire.SplitHostPort(addr ?? "", out h, out port);
                        if (string.IsNullOrEmpty(name)) throw new UserFacingException("Relay needs a name.", "");
                        RelayInfo ri = new RelayInfo(); ri.Name = name; ri.Address = addr; ri.TenantId = tenant;
                        lock (St.Sync) { St.D.Relays.RemoveAll(x => x.TenantId == tenant && x.Name == name); St.D.Relays.Add(ri); }
                        St.Save();
                        Audit.Append(tenant, actor, "relays.add", name, "ok", O("address", addr));
                        return O("ok", true, "name", name, "address", addr, "controlKey", Key.Public.Encode(),
                                 "run", "keyway-server relay --name " + name + " --listen <bind:port> --control-key <the controlKey above>");
                    }
                case "relays.list":
                    {
                        JsonArray a = new JsonArray();
                        a.Add(O("name", Cfg.RelayName, "address", RelayAddress, "owner", "built-in"));
                        lock (St.Sync) foreach (RelayInfo r in St.D.Relays.Where(x => x.TenantId == tenant)) a.Add(O("name", r.Name, "address", r.Address, "owner", "organization"));
                        return a;
                    }
                case "sync.github":
                    {
                        JsonNode g = SyncGitHub(t, pol, true);
                        RecordEligibility(new string[] { tenant }, "github sync");
                        return O("groups", g);
                    }
                case "siem.clientcert": return SiemClientCertCall(tenant, actor, S(p, "action"));   // vote 13
                case "console.token":
                    {
                        string token = "kwc1." + Bin.B64Url(Bin.Random(32));
                        t.ConsoleTokenHash = Bin.Hex(Bin.Sha256(Bin.Utf8(token)));
                        St.Save();
                        Audit.Append(tenant, actor, "console.token.rotate", tenant, "ok", null);
                        return O("token", token);
                    }
                case "access.renew":
                    {
                        string user = S(p, "user"), rule = S(p, "rule");
                        PolicyRule r = pol.Rules.FirstOrDefault(x => x.Name == rule);
                        if (string.IsNullOrEmpty(user) || r == null || r.ExpireUnusedDays <= 0)
                            throw new UserFacingException("Give --user and a --rule that has expireUnusedDays.", "See the rules with: keyway-server policy get");
                        string key = tenant + "|" + user + "|" + rule;
                        lock (St.Sync)
                        {
                            if (St.D.EligibleSince == null) { St.D.EligibleSince = new Dictionary<string, long>(); St.D.EligibleLost = new Dictionary<string, LostGrant>(); }
                            St.D.EligibleSince[key] = Clock.Unix();
                            St.D.EligibleLost.Remove(key);
                        }
                        St.Save();
                        Audit.Append(tenant, actor, "access.renew", rule, "ok", O("user", user, "days", r.ExpireUnusedDays));
                        return O("ok", true, "user", user, "rule", rule, "expiresAfterDays", r.ExpireUnusedDays);
                    }
                case "admins.set":
                    {
                        JsonArray users = p["users"] as JsonArray;
                        t.Admins = users == null ? new List<string>() : users.Select(x => x.ToString()).ToList();
                        St.Save();
                        Audit.Append(tenant, actor, "admins.set", tenant, "ok", O("admins", string.Join(",", t.Admins)));
                        RecordEligibility(new string[] { tenant }, "admins set");
                        return O("ok", true);
                    }
                case "tenants.list":
                    {
                        if (!root) throw new UserFacingException("Only the server operator (root key) can list tenants.", "");
                        JsonArray a = new JsonArray();
                        lock (St.Sync) foreach (Tenant x in St.D.Tenants) a.Add(O("id", x.Id, "name", x.Name, "createdAt", x.CreatedAt));
                        return a;
                    }
                case "tenants.create":
                    {
                        if (!root) throw new UserFacingException("Only the server operator (root key) can create tenants.", "");
                        string tok = CreateTenant(S(p, "id"), S(p, "name"));
                        Audit.Append(S(p, "id"), actor, "tenant.create", S(p, "id"), "ok", null);
                        RecordEligibility(new string[] { S(p, "id") }, "tenant created");
                        return O("id", S(p, "id"), "consoleToken", tok);
                    }
            }
            throw new UserFacingException("Unknown admin request '" + method + "'.", "See: keyway-server help");
        }

        // ------------------------------------------------------------------ monitoring, alerts, sync

        public void Alert(string tenant, string text, JsonObject details)
        {
            Audit.Append(tenant, "keyway", "alert", null, "sent", O("text", text));
            Log.Info("ALERT [" + tenant + "] " + text);
            Policy p = PolicyFor(tenant);
            if (p.Alerts != null && !string.IsNullOrEmpty(p.Alerts.Webhook)) Webhook.Post(p.Alerts.Webhook, text, details);
        }

        JsonNode SyncGitHub(Tenant t, Policy pol, bool manual)
        {
            if (!pol.Groups.Values.Any(g => !string.IsNullOrEmpty(g.GithubTeam)))
            {
                if (manual) throw new UserFacingException("No group in the policy names a githubTeam.", "Add \"githubTeam\": \"org/team\" to a group.");
                return null;
            }
            Func<string, string> get = GitHubGetter;
            if (get == null)
            {
                string token = Environment.GetEnvironmentVariable("KEYWAY_GITHUB_TOKEN");
                if (string.IsNullOrEmpty(token))
                {
                    if (manual) throw new UserFacingException("KEYWAY_GITHUB_TOKEN is not set for the server.", "Give the server a GitHub token with read:org.");
                    return null;
                }
                get = GitHubSync.RealGetter(token);
            }
            try
            {
                Dictionary<string, List<string>> r = GitHubSync.Fetch(pol, get);
                t.SyncedGroups = r; t.SyncedAt = Clock.Unix();
                St.Save();
                Audit.Append(t.Id, "keyway", "sync.github", null, "ok", O("groups", r.Count, "members", r.Values.Sum(x => x.Count)));
                JsonObject o = new JsonObject();
                foreach (KeyValuePair<string, List<string>> kv in r) { JsonArray a = new JsonArray(); foreach (string u in kv.Value) a.Add(u); o[kv.Key] = a; }
                return o;
            }
            catch (Exception e)
            {
                Audit.Append(t.Id, "keyway", "sync.github", null, "failed", O("error", e.GetBaseException().Message));
                if (manual) throw;
                return null;
            }
        }

        public void MonitorOnce()
        {
            long now = Clock.Unix();
            RecordEligibility(AllTenantIds(), "monitor");
            FlushAuthFailures();
            List<Tenant> tenants; lock (St.Sync) tenants = St.D.Tenants.ToList();
            foreach (Tenant t in tenants)
            {
                Policy pol = PolicyFor(t.Id);
                IdentityMonitor(t, pol, now);
                OpsMonitor(t, pol, now);
                int offMin = pol.Alerts != null && pol.Alerts.OfflineAfterMinutes > 0 ? pol.Alerts.OfflineAfterMinutes : 5;
                List<Node> nodes; lock (St.Sync) nodes = St.D.Nodes.Where(x => x.TenantId == t.Id && (x.Kind == "connector" || x.Kind == "agent") && !x.Revoked).ToList();
                foreach (Node n in nodes)
                {
                    bool on = LiveMux(n.Id) != null;
                    if (!on && !n.AlertedOffline && n.LastSeen > 0 && now - n.LastSeen > offMin * 60L)
                    { n.AlertedOffline = true; St.Save(); Alert(t.Id, n.Kind + " " + n.Name + " (" + (n.Site ?? "-") + ") has been offline for " + (now - n.LastSeen) / 60 + " min", null); }
                    else if (on && n.AlertedOffline)
                    { n.AlertedOffline = false; St.Save(); Alert(t.Id, n.Kind + " " + n.Name + " is back online", null); }
                }
                bool changed = false;
                lock (St.Sync)
                    foreach (Approval a in St.D.Approvals.Where(x => x.TenantId == t.Id && x.Status == "approved" && x.Until < now)) { a.Status = "expired"; changed = true; }
                if (changed) St.Save();
                if (now - lastSync > 900) SyncGitHub(t, pol, false);
                if (t.SyncedAt > 0 && now - t.SyncedAt > GitHubSync.FailClosedDays * 86400L && now - lastSync > 900)
                    Alert(t.Id, "GitHub team sync has not succeeded for " + GitHubSync.FailClosedDays + " days: synced group memberships are suspended (fail closed)", null);
            }
            if (now - lastSync > 900) lastSync = now;
        }

        void MonitorLoop()
        {
            while (!stop)
            {
                Thread.Sleep(Cfg.MonitorSeconds * 1000);
                try { MonitorOnce(); } catch (Exception e) { Log.Warn("monitor: " + e.Message); }
            }
        }

        public bool CheckConsoleToken(string tenant, string token)
        {
            Tenant t = St.Tenant(tenant ?? "");
            if (t == null || token == null) return false;
            return Bin.Eq(Bin.Utf8(t.ConsoleTokenHash), Bin.Utf8(Bin.Hex(Bin.Sha256(Bin.Utf8(token)))));
        }

        public void Dispose()
        {
            stop = true;
            try { if (ctl != null) ctl.Stop(); } catch (Exception) { }
            if (Relay != null) Relay.Dispose();
            if (console != null) console.Dispose();
            if (api != null) api.Dispose();
            if (ws != null) ws.Dispose();
            StopSiem();
            foreach (Mux m in conns.Keys.ToList()) try { m.Dispose(); } catch (Exception) { }
            // Let requests already running (e.g. a connector's session.end audit entry) finish before the key goes away.
            for (int i = 0; i < 40 && Interlocked.CompareExchange(ref rpcInFlight, 0, 0) > 0; i++) Thread.Sleep(50);
            if (Key != null) Key.Dispose();
            try { if (St != null) St.Save(); } catch (Exception) { }
            try { if (activeLock != null) activeLock.Dispose(); } catch (Exception) { }   // last: a standby may start now
            activeLock = null;
        }
    }
}
