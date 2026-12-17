// SPDX-License-Identifier: AGPL-3.0-only
// keyway-server: control plane + built-in relay + web console in one process, plus the admin CLI.
using System;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using Keyway.Core;
using Keyway.Node;
using Keyway.Server;

static class Program
{
    const string Usage = @"keyway-server (EXPERIMENTAL, UNAUDITED; crypto kw-pq-hybrid-v1: ML-KEM-1024+ECDH-P384, ML-DSA+ECDSA-P384)

Set up and run
  init  [--data DIR] [--region NAME] [--listen 127.0.0.1:7443] [--relay-listen 127.0.0.1:7444] [--console-listen 127.0.0.1:7480]
        [--public-relay HOST:PORT] [--mode self-hosted|hosted]
  serve [--data DIR] [--verbose] [--api 127.0.0.1:7481 [--api-public] [--api-cert FILE.pfx --api-cert-password-env VAR] [--api-insecure-http]]
        [--standby [--listen H:P] [--relay-listen H:P] [--console-listen H:P]]   HA: wait for the active server on this data folder to stop, then take over
        (clients list both addresses: --server HOST1:7443,HOST2:7453)
        --api starts the API listener (SSO callback, SCIM, REST); it is off by default
        [--ws 127.0.0.1:7445 [--ws-public] [--ws-cert FILE.pfx]]   WebSocket front door: clients use ws(s)://HOST/control, relays ws(s)://HOST/relay
        --public-relay may list several addresses, e.g. relay.example.com:7444,wss://kw.example.com/relay
  --machine                       use the system folder (C:\ProgramData\Keyway\server, /var/lib/keyway/server, ...) for a service
  service install|uninstall|status|print [--machine] [--init X] [--ha [--listen H:P ...]]   start at boot (systemd, OpenRC, launchd, rc.d, Windows SCM); --ha: every HA node runs serve --standby
  relay --name NAME --listen HOST:PORT --control-key KWPK|@FILE      run a relay on your own network (BYO routing)

Admin (uses DATA/root.key; the server must be running)        common options: [--data DIR] [--tenant ID]
  status
  token create --kind user|connector|agent [--user NAME] [--site SITE] [--hours 24] [--uses 1 | --reusable]
               [--tags a,b] [--ephemeral]        tags are used in rules as who: tag:NAME; ephemeral devices vanish when offline
  invite create --user NAME [--days 7] [--hours 72]   single-use guest invite (group guests; the device expires after --days)
  nodes tag ID --tags a,b | nodes expiry ID --days N (0 = never)
  scim token | scim users                SCIM 2.0 at <api>/scim/v2/TENANT/ with the bearer token
  nodes [list] | nodes revoke ID | nodes sign ID
  access renew --user NAME --rule RULE   restart the usage-expiry clock for a grant that locked (audited)
  sessions [list] | sessions kill SID | sessions kill --user NAME | sessions kill --device ID   live sessions; kill ends them now
  sessions watch SID             live view of a RECORDED session (what the resource sends; audited)
  policy get | policy check FILE | policy set FILE
  audit [list] [--limit N] | audit verify
  approvals [list] | approvals approve ID | approvals deny ID
  mfa enroll USER | mfa reset USER   reset is the lost-phone path (works with the web and SSO down; raises an alert)
  report access RESOURCE
  runbook run NAME [--target *|site:S|node:ID|name:N] | runbook list
  runbook approve BATCH | runbook deny BATCH   four-eyes approval (policy commands.needApproval); not your own request
      built-in runbooks (allow-listed in each agent.json): vm:start:VM, vm:stop:VM, vm:status:VM, backup (with restore test), patch
  access explain --user NAME [--resource R]   what a user may reach and why (no device assumed)
  compliance export --out FILE.json   signed evidence bundle: policy, people and access, devices, audit check, region
  mcp --api URL --api-key-env VAR [--allow-writes]   MCP server on stdio for AI agents, using a REST API key
                                 (read-only unless --allow-writes and a sessions:write key; --use-root-key instead needs root.key online)
  release keygen --out FILE | release sign --key FILE FILE... | release verify FILE --pub KWPK
  secrets set NAME [--from-env VAR] (else reads one line from stdin) | secrets delete NAME | secrets list
                                 sealed values for injectHeaders (F29); values are never shown or logged
  apikey create NAME [--scope read|sessions:write,nodes:write,policy:write,tokens:write,runs:write,approvals:write] [--days 90]
                 | apikey revoke NAME | apikey list   REST API keys (/api/v1, /openapi.json); every key can read
  patch rollout [--target ...]   patch agents one at a time inside maintenance.window; stops at the first failure
  drift accept NODE-ID
  sso unbind USER                        forget the SSO account bound to USER (after the IdP account was replaced)
  relays list | relays add NAME HOST:PORT
  sync github
  admins set USER[,USER...]
  console-token
  siem client-cert [show|rotate|activate] [--pem]   the organization's SIEM client certificate for tls:// and relps://
                                         (show makes one if there is none; rotate stages a new one, activate switches)
  tenants list | tenants create ID [--name NAME]
  rpc METHOD [JSON]

Offline tools
  lock init --out FILE                   create an offline lock key (node-signing lock); prints the public key to pin on connectors
  lock sign --key FILE --device ID       sign a device with the lock key (asks the running server for its key, then attaches the signature)
  lock disable --key FILE | lock rotate --key OLD --new NEWFILE     statements for `keyway-connector lock off|rotate`
  breakglass --client FINGERPRINT --connector NODE-ID --resource NAME --address HOST:PORT [--hours 4]
  recording show FILE [--tenant ID]
  audit verify --offline";

    static int Main(string[] argv)
    {
        return Cli.Run(delegate
        {
            Args a = new Args(argv);
            if (a.Has("verbose")) Log.Verbose = true;
            string data = a.Get("data", Environment.GetEnvironmentVariable("KEYWAY_DATA") ??
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".keyway-server"));
            if (a.Has("machine")) { KeyFile.MachineScope = true; data = a.Get("data", Os.MachineDir("keyway-server")); }
            string cmd = a[0];
            switch (cmd)
            {
                case null: case "help": case "-h": Console.WriteLine(Usage); return 0;
                case "init": NodeCli.PrepareMachineHome(a, data); return Init(a, data);
                case "serve": return Serve(a, data);
                case "service":
                    // R1: HA nodes always start as standby: whichever takes the lock first is active, and a fenced or crashed
                    // node that the service manager restarts rejoins as standby instead of failing with "another server is active".
                    return NodeCli.ServiceCmd("keyway-server", "Keyway control plane, relay and console", a, data,
                        a.Has("ha") ? "serve --standby" + NodeCli.PassThrough(a, "listen", "relay-listen", "console-listen") : "serve", true, "data");
                case "relay": return RelayCmd(a);
                case "breakglass": return Breakglass(a, data);
                case "recording": return Recording(a, data);
                case "lock": return LockCmd(a, data);
                case "mcp":
                    Console.Error.WriteLine("Keyway MCP server on stdio (" + (a.Has("allow-writes") ? "read + end sessions" : "read-only") + "). Point your MCP client at: keyway-server mcp --data " + data);
                    {
                        Func<string, JsonObject, JsonNode> call;
                        if (a.Has("use-root-key")) {
                            Console.Error.WriteLine("WARNING: --use-root-key: this MCP server uses root.key, so the root key is online while it runs and its calls are audited as the root identity. Prefer --api URL --api-key-env VAR with a read-scope key.");
                            call = delegate (string m, JsonObject p) { return AdminCall(a, data, m, p); };
                        }
                        else
                        {
                            string keyEnv = a.Need("api-key-env", "--api URL --api-key-env VAR (a REST API key from `apikey create mcp --scope read`), or --use-root-key");
                            string key = Environment.GetEnvironmentVariable(keyEnv);
                            if (string.IsNullOrEmpty(key)) throw new UserFacingException("Environment variable " + keyEnv + " is empty.", "Put the API key in it; it is never read from the command line.");
                            call = AdminMcp.Rest(a.Need("api", "--api http://127.0.0.1:7481"), key);
                        }
                        AdminMcp.Create(call, a.Has("allow-writes")).Run(Console.In, Console.Out);
                    }
                    return 0;
                case "release": return ReleaseCmd(a);
                case "compliance":
                    if (a[1] == "export" && a.Has("out"))
                    {
                        JsonNode ev = AdminCall(a, data, "compliance.export", new JsonObject());
                        File.WriteAllText(a.Get("out"), ev.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
                        Console.WriteLine("Wrote " + a.Get("out") + " (signed by the server key; audited).");
                        return 0;
                    }
                    break;
                case "policy":
                    if (a[1] == "check") { Policy p = Policy.Parse(File.ReadAllText(a[2] ?? "")); Console.WriteLine("ok: " + p.Resources.Count + " resources, " + p.Rules.Count + " rules"); return 0; }
                    break;
                case "audit":
                    if (a[1] == "verify" && a.Has("offline"))
                    {
                        long n; string problem = AuditLog.Verify(Path.Combine(data, "audit.jsonl"), PublicKey.Parse(File.ReadAllText(Path.Combine(data, "server.pub")).Trim()), out n);
                        Console.WriteLine(problem == null ? "audit log intact: " + n + " entries, chain and signatures verified" : "AUDIT LOG TAMPERED: " + problem);
                        return problem == null ? 0 : 4;
                    }
                    break;
            }
            return Admin(a, data);
        });
    }

    /// F54: release keys and signatures. The key file is private to you (like any key file); keep it offline.
    static int ReleaseCmd(Args a)
    {
        switch (a[1])
        {
            case "keygen":
                {
                    string f = a.Need("out", "--out release.key");
                    if (File.Exists(f)) throw new UserFacingException(f + " exists; refusing to overwrite a release key.", "Choose another --out.");
                    using (SigningKey k = SigningKey.Generate(false)) { KeyFile.SaveSigning(f, k); Console.WriteLine("Release key written to " + f + ". Publish this public key:\n" + k.Public.Encode() + "\n(fingerprint " + k.Public.Fingerprint + ")"); }
                    return 0;
                }
            case "sign":
                using (SigningKey k = KeyFile.LoadSigning(a.Need("key", "--key release.key")))
                    for (int i = 2; a[i] != null; i++) { File.WriteAllText(a[i] + ".kwsig", Release.Sign(k, a[i], File.ReadAllBytes(a[i]))); Console.WriteLine("signed " + a[i] + " -> " + a[i] + ".kwsig"); }
                return 0;
            case "verify":
                {
                    string f = a[2];
                    string why = Release.Verify(PublicKey.Parse(a.Need("pub", "--pub kwpk1....")), f, File.ReadAllBytes(f), File.ReadAllText(a.Get("sig", f + ".kwsig")));
                    Console.WriteLine(why == null ? "OK: " + f + " is signed by the release key" : "NOT VALID: " + why);
                    return why == null ? 0 : 4;
                }
        }
        throw new UserFacingException("Usage: release keygen --out FILE | release sign --key FILE FILE... | release verify FILE --pub KWPK [--sig FILE.kwsig]", "");
    }

    static int Init(Args a, string data)
    {
        ServerConfig c = new ServerConfig();
        c.DataRegion = a.Get("region");
        c.Listen = a.Get("listen", c.Listen);
        c.RelayListen = a.Get("relay-listen", c.RelayListen);
        c.ConsoleListen = a.Get("console-listen", c.ConsoleListen);
        c.PublicRelay = a.Get("public-relay");
        c.Mode = a.Get("mode", c.Mode);
        string token = KeywayServer.Init(data, c);
        Console.WriteLine("Keyway server created in " + data);
        Console.WriteLine("  root key   : " + PublicKey.Parse(File.ReadAllText(Path.Combine(data, "root.pub")).Trim()).Fingerprint + "  (root.key: keep it offline once set up)");
        Console.WriteLine("  server key : " + PublicKey.Parse(File.ReadAllText(Path.Combine(data, "server.pub")).Trim()).Fingerprint);
        Console.WriteLine("  console    : http://" + c.ConsoleListen + "/  tenant 'default'");
        Console.WriteLine("  console token (shown once, not stored): " + token);
        Console.WriteLine("Next: keyway-server serve --data \"" + data + "\"");
        return 0;
    }

    static int Serve(Args a, string data)
    {
        KeywayServer s = new KeywayServer(data);
        s.Configure = delegate (ServerConfig c)
        {
            if (a.Has("api")) c.ApiListen = a.Get("api");
            if (a.Has("api-public")) c.ApiPublic = true;
            if (a.Has("api-insecure-http")) c.ApiInsecureHttp = true;
            if (a.Has("api-cert")) { c.ApiCert = a.Get("api-cert"); c.ApiCertPasswordEnv = a.Get("api-cert-password-env"); }
            if (a.Has("ws")) c.WsListen = a.Get("ws");
            if (a.Has("ws-public")) c.WsPublic = true;
            if (a.Has("listen")) c.Listen = a.Get("listen");
            if (a.Has("relay-listen")) c.RelayListen = a.Get("relay-listen");
            if (a.Has("console-listen")) c.ConsoleListen = a.Get("console-listen");
            if (a.Has("ws-cert")) { c.WsCert = a.Get("ws-cert"); c.WsCertPasswordEnv = a.Get("ws-cert-password-env"); }
        };
        s.CheckServeConfig();   // P5: a bad server.json fails now, not at the takeover
        if (a.Has("standby"))
            return NodeCli.RunLoop("keyway-server", a, delegate { s.StartStandby(delegate { s.StartWatchdog(); Console.WriteLine("Standby took over: now ACTIVE."); }); Console.WriteLine("Standby: waiting for the active server on this data folder to stop. Ctrl+C to stop."); }, s.Dispose);
        return NodeCli.RunLoop("keyway-server", a, delegate { s.Start(); s.StartWatchdog(); Console.WriteLine("Running. Ctrl+C to stop."); }, s.Dispose);
    }

    static int RelayCmd(Args a)
    {
        string key = a.Need("control-key", "--control-key kwpk1.mldsa65-p384....  (or @server.pub)");
        if (key.StartsWith("@")) key = File.ReadAllText(key.Substring(1)).Trim();
        PublicKey ck = PublicKey.Parse(key);
        RelayHub r = new RelayHub(a.Need("listen", "--listen 0.0.0.0:7444"), a.Need("name", "--name office-relay"), delegate { return new[] { ck }; });
        Console.WriteLine("relay running; it only accepts sessions authorized by control key " + ck.Fingerprint + ". Ctrl+C to stop.");
        Cli.WaitForever();
        r.Dispose();
        return 0;
    }

    static int Breakglass(Args a, string data)
    {
        using (SigningKey root = KeyFile.LoadSigning(Path.Combine(data, "root.key")))
        {
            JsonObject b = new JsonObject();
            b["sid"] = "bg_" + Bin.B64Url(Bin.Random(9));
            b["client"] = a.Need("client", "--client kw1:...");
            b["connector"] = a.Need("connector", "--connector n_...");
            b["resource"] = a.Need("resource", "--resource rdp-office");
            b["address"] = a.Need("address", "--address 10.0.0.5:3389");
            b["user"] = "breakglass";
            int hours = Math.Min(Math.Max(a.Int("hours", 4), 1), 72);
            string grant = Ticket.Issue(root, "breakglass", b, hours * 3600);
            Console.WriteLine(grant);
            Console.Error.WriteLine("Break-glass grant valid " + hours + " h, single use, for " + b["client"] + ". Give it to the user over a safe channel.");
            Console.Error.WriteLine("They use: keyway breakglass --grant FILE --connector-addr HOST:PORT --connector-key KWPK --port N");
            return 0;
        }
    }

    static JsonNode AdminCall(Args a, string data, string method, JsonObject p)
    {
        p["tenant"] = a.Get("tenant", "default");
        ServerConfig cfg = JsonSerializer.Deserialize<ServerConfig>(File.ReadAllText(Path.Combine(data, "server.json")), Store.Json);
        PublicKey serverKey = PublicKey.Parse(File.ReadAllText(Path.Combine(data, "server.pub")).Trim());
        using (SigningKey root = KeyFile.LoadSigning(Path.Combine(data, "root.key")))
        using (TcpClient c = Wire.Dial(a.Get("server", cfg.Listen), 5000))
        {
            SecureChannel ch = Wire.Connect(c.GetStream(), root, "admin", delegate (PublicKey k) { return k.Equals(serverKey); });
            using (Mux m = new Mux(ch, true)) { m.Start(); JsonNode r = m.Call(method, p, 60000); return r == null ? null : r.DeepClone(); }
        }
    }

    /// A11: the lock key never touches the server. Keep FILE offline (it is protected like the root key).
    static int LockCmd(Args a, string data)
    {
        switch (a[1])
        {
            case "init":
                {
                    string f = a.Need("out", "--out lock.key");
                    if (File.Exists(f)) throw new UserFacingException(f + " already exists.", "Pick another file name; never overwrite a lock key.");
                    using (SigningKey k = SigningKey.Generate(false))
                    {
                        KeyFile.SaveSigning(f, k);
                        Console.WriteLine(k.Public.Encode());
                        Console.Error.WriteLine("Lock key written to " + f + " (fingerprint " + k.Public.Fingerprint + "). Keep it offline.");
                        Console.Error.WriteLine("On each connector: keyway-connector lock pin --tenant " + a.Get("tenant", "default") + " --key <the line above>");
                        Console.Error.WriteLine("Sign every device that must keep working BEFORE pinning: keyway-server lock sign --key " + f + " --device ID");
                    }
                    return 0;
                }
            case "sign":
                {
                    string id = a.Need("device", "--device n_...");
                    string tenant = a.Get("tenant", "default");
                    string fp = null;
                    foreach (JsonNode x in (JsonArray)AdminCall(a, data, "nodes.list", new JsonObject()))
                        if ((string)x["id"] == id) fp = (string)x["fingerprint"];
                    if (fp == null) throw new UserFacingException("No device " + id + " in tenant " + tenant + ".", "List them with: keyway-server nodes");
                    string sig;
                    using (SigningKey k = KeyFile.LoadSigning(a.Need("key", "--key lock.key"))) sig = NodeLock.SignDevice(k, tenant, fp);
                    JsonObject p = new JsonObject(); p["id"] = id; p["sig"] = sig;
                    AdminCall(a, data, "lock.attach", p);
                    Console.WriteLine("Signed " + id + " (" + fp + ") with the lock key.");
                    return 0;
                }
            case "disable":
                using (SigningKey k = KeyFile.LoadSigning(a.Need("key", "--key lock.key"))) Console.WriteLine(NodeLock.DisableStatement(k, a.Get("tenant", "default")));
                Console.Error.WriteLine("On each connector: keyway-connector lock off --statement <the line above>");
                return 0;
            case "rotate":
                {
                    string nf = a.Need("new", "--new newlock.key");
                    if (!File.Exists(nf)) using (SigningKey nk = SigningKey.Generate(false)) KeyFile.SaveSigning(nf, nk);
                    using (SigningKey k = KeyFile.LoadSigning(a.Need("key", "--key lock.key")))
                    using (SigningKey nk = KeyFile.LoadSigning(nf))
                    {
                        Console.WriteLine(NodeLock.RotateStatement(k, a.Get("tenant", "default"), nk.Public));
                        Console.Error.WriteLine("On each connector: keyway-connector lock rotate --key " + nk.Public.Encode() + " --statement <the line above>");
                        Console.Error.WriteLine("Then re-sign devices with the new key: keyway-server lock sign --key " + nf + " --device ID");
                    }
                    return 0;
                }
        }
        throw new UserFacingException("Usage: lock init|sign|disable|rotate", "");
    }

    static int Recording(Args a, string data)
    {
        if (a[1] != "show") throw new UserFacingException("Usage: recording show FILE [--tenant ID]", "");
        string file = a[2] ?? "";
        string tenant = a.Get("tenant", "default");
        using (SealKey k = SealKey.ImportPrivate(KeyFile.Read(Path.Combine(data, "tenants", tenant, "recording.key"))))
        {
            string sid = Path.GetFileNameWithoutExtension(file);
            byte[] plain = k.Open(File.ReadAllBytes(file), "recording/" + sid);
            Console.Write(Keyway.Node.Recorder.Describe(plain, 120));
        }
        return 0;
    }

    /// F31: prints what the resource sends in a RECORDED session as it happens (audited as session.watch).
    static int Watch(Args a, string data, string sid)
    {
        if (sid == null) throw new UserFacingException("Which session?", "keyway-server sessions (list), then sessions watch SID");
        long since = 0; byte[] carry = new byte[0];
        Stream o = Console.OpenStandardOutput();
        Console.Error.WriteLine("Watching " + sid + " (output from the resource; Ctrl+C to stop).");
        while (true)
        {
            JsonObject p = new JsonObject(); p["sid"] = sid; p["since"] = since;
            JsonNode r = AdminCall(a, data, "sessions.watch", p);
            if (r["ended"] != null && (bool)r["ended"]) { Console.Error.WriteLine("\n[session ended]"); return 0; }
            byte[] d = Bin.Concat(carry, Convert.FromBase64String((string)r["data"]));
            since = (long)r["next"];
            int pos = since - d.Length == 0 && d.Length >= 6 && Bin.Str(Bin.Slice(d, 0, 6)) == "KWREC1" ? 6 : 0;
            while (pos + 13 <= d.Length)
            {
                int n = (int)((uint)d[pos + 9] << 24 | (uint)d[pos + 10] << 16 | (uint)d[pos + 11] << 8 | d[pos + 12]);
                if (pos + 13 + n > d.Length) break;
                if (d[pos + 8] == 1) o.Write(d, pos + 13, n);
                pos += 13 + n;
            }
            o.Flush();
            carry = Bin.Slice(d, pos, d.Length - pos);
            System.Threading.Thread.Sleep(700);
        }
    }

    static int Admin(Args a, string data)
    {
        string cmd = a[0], sub = a[1];
        string method; JsonObject p = new JsonObject();
        switch (cmd)
        {
            case "status": method = "status"; break;
            case "token":
                if (sub != "create") throw new UserFacingException("Usage: token create --kind ...", "");
                method = "token.create";
                p["kind"] = a.Get("kind", "user"); p["user"] = a.Get("user"); p["site"] = a.Get("site");
                p["hours"] = a.Int("hours", 24); p["uses"] = a.Int("uses", 1);
                p["tags"] = a.Get("tags"); p["ephemeral"] = a.Has("ephemeral"); p["reusable"] = a.Has("reusable"); p["allowUserTags"] = a.Has("allow-user-tags");
                break;
            case "invite":
                if (sub != "create") throw new UserFacingException("Usage: invite create --user NAME [--days 7]", "");
                method = "token.create";
                p["kind"] = "user"; p["user"] = a.Get("user"); p["guest"] = true; p["accessDays"] = a.Int("days", 7); p["hours"] = a.Int("hours", 72);
                break;
            case "scim": method = sub == "users" ? "scim.users" : "scim.token"; break;
            case "nodes":
                if (sub == null || sub == "list") method = "nodes.list";
                else { method = "nodes." + sub; p["id"] = a[2]; p["tags"] = a.Get("tags"); p["days"] = a.Int("days", 0); }
                break;
            case "sessions":
                if (sub == null || sub == "list") method = "sessions.list";
                else if (sub == "kill") { method = "sessions.kill"; p["sid"] = a[2]; p["user"] = a.Get("user"); p["device"] = a.Get("device"); p["reason"] = a.Get("reason"); }
                else if (sub == "watch") return Watch(a, data, a[2]);
                else throw new UserFacingException("Usage: sessions [list] | sessions kill SID | --user NAME | --device ID | sessions watch SID", "");
                break;
            case "policy":
                if (sub == "get") method = "policy.get";
                else if (sub == "set") { method = "policy.set"; p["json"] = File.ReadAllText(a[2] ?? ""); }
                else throw new UserFacingException("Usage: policy get | check FILE | set FILE", "");
                break;
            case "audit":
                if (sub == "verify") method = "audit.verify";
                else { method = "audit.list"; p["limit"] = a.Int("limit", 50); }
                break;
            case "approvals":
                if (sub == null || sub == "list") method = "approvals.list";
                else { method = "approvals.decide"; p["id"] = a[2]; p["approve"] = sub == "approve"; }
                break;
            case "mfa":   // `mfa USER` (old form) or `mfa enroll USER`; `mfa reset USER` (vote 9)
                if (sub == "reset") { method = "mfa.reset"; p["user"] = a[2]; }
                else { method = "mfa.enroll"; p["user"] = sub == "enroll" ? a[2] : a[1]; }
                break;
            case "report": method = "report.access"; p["resource"] = a[2]; break;
            case "runbook":
                if (sub == "run") { method = "runbook.run"; p["name"] = a[2]; p["target"] = a.Get("target", "*"); }
                else if (sub == "approve" || sub == "deny") { method = "runbook." + sub; p["batch"] = a[2]; }
                else method = "runbook.list";
                break;
            case "secrets":
                if (sub == "set")
                {
                    // The value never goes on the command line (shell history, process list): from an environment variable or stdin.
                    string v = a.Has("from-env") ? Environment.GetEnvironmentVariable(a.Get("from-env")) : Console.In.ReadLine();
                    if (string.IsNullOrEmpty(v)) throw new UserFacingException("No value.", "secrets set NAME --from-env VAR, or pipe the value on stdin");
                    method = "secrets.set"; p["name"] = a[2]; p["value"] = v.Trim();
                }
                else if (sub == "delete") { method = "secrets.delete"; p["name"] = a[2]; }
                else method = "secrets.list";
                break;
            case "apikey":
                if (sub == "create") { method = "apikey.create"; p["name"] = a[2]; p["scope"] = a.Get("scope", "read"); p["days"] = a.Int("days", 90); }
                else if (sub == "revoke") { method = "apikey.revoke"; p["name"] = a[2]; }
                else method = "apikey.list";
                break;
            case "compliance":
                method = "compliance.export";
                break;
            case "access":
                if (sub == "explain") { method = "access.explain"; p["user"] = a.Get("user"); p["resource"] = a.Get("resource"); break; }
                if (sub != "renew") throw new UserFacingException("Usage: access renew --user NAME --rule RULE | access explain --user NAME [--resource R]", "");
                method = "access.renew"; p["user"] = a.Get("user"); p["rule"] = a.Get("rule");
                break;
            case "patch":
                if (sub != "rollout") throw new UserFacingException("Usage: patch rollout [--target *|site:S|name:N]", "");
                method = "patch.rollout"; p["target"] = a.Get("target", "*");
                break;
            case "drift": method = "drift.accept"; p["id"] = a[2]; break;
            case "sso": method = "sso.unbind"; p["user"] = a[2]; break;
            case "relays":
                if (sub == "add") { method = "relays.add"; p["name"] = a[2]; p["address"] = a[3]; }
                else method = "relays.list";
                break;
            case "sync": method = "sync.github"; break;
            case "siem":
                if (sub != "client-cert") throw new UserFacingException("Usage: siem client-cert [show|rotate|activate] [--pem]", "");
                method = "siem.clientcert"; p["action"] = a[2] ?? "show";
                break;
            case "console-token": method = "console.token"; break;
            case "admins":
                {
                    method = "admins.set";
                    JsonArray u = new JsonArray();
                    foreach (string x in (a[2] ?? "").Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)) u.Add(x.Trim());
                    p["users"] = u;
                    break;
                }
            case "tenants":
                if (sub == "create") { method = "tenants.create"; p["id"] = a[2]; p["name"] = a.Get("name"); }
                else method = "tenants.list";
                break;
            case "rpc":
                method = sub;
                if (a[2] != null) p = (JsonObject)JsonNode.Parse(a[2]);
                break;
            default:
                throw new UserFacingException("Unknown command '" + cmd + "'.", "Run keyway-server help");
        }
        p["tenant"] = a.Get("tenant", "default");
        ServerConfig cfg = JsonSerializer.Deserialize<ServerConfig>(File.ReadAllText(Path.Combine(data, "server.json")), Store.Json);
        PublicKey serverKey = PublicKey.Parse(File.ReadAllText(Path.Combine(data, "server.pub")).Trim());
        using (SigningKey root = KeyFile.LoadSigning(Path.Combine(data, "root.key")))
        using (TcpClient c = Wire.Dial(a.Get("server", cfg.Listen), 5000))
        {
            SecureChannel ch = Wire.Connect(c.GetStream(), root, "admin", delegate (PublicKey k) { return k.Equals(serverKey); });
            using (Mux m = new Mux(ch, true))
            {
                m.Start();
                JsonNode r = m.Call(method, p, 60000);
                if (method == "token.create")
                {
                    Console.WriteLine((string)r["token"]);
                    if (r["invite"] != null) Console.Error.WriteLine("Guest invite. Send the guest this command over a safe channel: " + r["invite"] + " --server HOST:PORT");
                    Console.Error.WriteLine("(" + r["kind"] + " token, " + ((int)r["uses"] < 0 ? "reusable" : r["uses"] + " use(s)") + ((bool)r["ephemeral"] ? ", ephemeral" : "") + ", expires " + DateTimeOffset.FromUnixTimeSeconds((long)r["expiresAt"]).UtcDateTime.ToString("u") + ")");
                }
                else if (method == "audit.verify")
                {
                    Console.WriteLine((bool)r["ok"] ? "audit log intact: " + r["entries"] + " entries, chain and signatures verified" : "AUDIT LOG TAMPERED: " + r["problem"]);
                    return (bool)r["ok"] ? 0 : 4;
                }
                else if (method == "siem.clientcert")
                {
                    // Vote 13: what the operator pastes into rsyslog. The key itself never leaves the server.
                    JsonObject act = r["active"] as JsonObject, next = r["pending"] as JsonObject;
                    if (a.Has("pem"))   // only the PEM text, active then staged, ready to append to a CA file (OpenSSL imrelp)
                    {
                        foreach (JsonObject x in new JsonObject[] { act, next }) if (x != null) Console.Write((string)x["pem"] + "\n");
                        return 0;
                    }
                    foreach (JsonObject x in new JsonObject[] { act, next })
                    {
                        if (x == null) continue;
                        Console.WriteLine((x == act ? "Active" : "Staged (activate after pinning it)") + ": " + x["subject"]);
                        Console.WriteLine("  SHA-1   " + x["sha1"]);
                        Console.WriteLine("  SHA-256 " + x["sha256"] + "  (audit and inventory; imrelp pins SHA-1)");
                        Console.WriteLine("  expires " + DateTimeOffset.FromUnixTimeSeconds((long)x["notAfter"]).UtcDateTime.ToString("u") + " (" + x["daysLeft"] + " days)");
                    }
                    string pp = (string)r["permittedPeer"], scheme = (string)r["scheme"];
                    // The line for the input that receives this scheme; both when no tls:// or relps:// target is set yet.
                    if (scheme != "tls") Console.WriteLine("rsyslog imrelp input: tls.authmode=\"fingerprint\" " + pp);
                    if (scheme != "relps")
                    {
                        // gtls on purpose: rsyslog 8.2512's ossl imtcp driver does not reliably check permittedPeer (relp-interop.sh).
                        Console.WriteLine("rsyslog imtcp input: streamDriver.name=\"gtls\" streamDriver.mode=\"1\" streamDriver.authMode=\"x509/fingerprint\" " + pp.Substring(4));
                        Console.WriteLine("  (the GnuTLS driver on purpose: rsyslog's OpenSSL driver for imtcp does not reliably check permittedPeer)");
                    }
                }
                else Cli.Print(r);
            }
        }
        return 0;
    }
}
