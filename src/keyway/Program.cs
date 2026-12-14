// SPDX-License-Identifier: Apache-2.0
// keyway: the user's command-line client.
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Keyway.Core;
using Keyway.Node;

static class Program
{
    const string Usage = @"keyway (EXPERIMENTAL, UNAUDITED; post-quantum hybrid crypto kw-pq-hybrid-v1)

  enroll --server HOST:PORT --token TOKEN [--name DEVICE]
  login --sso --server HOST:PORT --fingerprint kw1:... [--tenant ID] [--no-browser]   sign in with your organization's SSO (OIDC)
  login --sso | login --token TOKEN   re-authenticate this device when its sign-in expired (same key)
  posture                        collect and report this device's posture (OS, disk encryption, firewall, screen lock)
  status                         who you are, your groups, MFA state
  ls                             what you can reach now, and what needs MFA or approval (with reasons)
  mcp [--allow-connect]          MCP server on stdio for AI agents, as you (read-only unless --allow-connect: forwards, requests)
  up [--port 1080] [--local-auth auto|owner|secret] [--exit-node CONNECTOR]   local SOCKS5 / HTTP CONNECT proxy for every resource by name
  up --autostart install|show|remove   start keyway up when you sign in (per user; owner check on Windows, secret elsewhere)
                                 (curl --proxy socks5h://127.0.0.1:1080 http://NAME.keyway/ ; PAC: http://127.0.0.1:1080/proxy.pac)
  open RESOURCE [--port N]       forward 127.0.0.1:N to the resource (Ctrl+C to stop)
  rdp RESOURCE [--port N] [--file X.rdp]   forward and start Remote Desktop (mstsc, Windows App, FreeRDP, Remmina);
                                 --file writes an .rdp file (username filled in, no password) instead
  vnc RESOURCE [--port N]        forward and start a VNC viewer (Screen Sharing on macOS)
  web RESOURCE [--port N] [--https]  forward and open the browser
  proxy RESOURCE                 pipe stdin/stdout (OpenSSH ProxyCommand)
  offline                        cache offline grants (if the policy allows devices.offlineHours)
  send FILE --to USER            send a file to another person's device (they run keyway receive)
  receive [--dir DIR] [--max-mb 4096]   accept files (into Downloads/Keyway/SENDER by default)
  ui [--port N] [--no-browser]   local web page: status, resources, open, request, MFA
  dev-setup [--dir DIR]          generate ssh_config, .rdp files, keyway.env (fixed local ports), pg_service.conf,
                                 kubeconfig cluster stubs (no credentials) and a README for your resources
  dns [--listen 127.0.0.1:15353]  split DNS: NAME.keyway resolves to a local address that reaches the resource
  share NAME --port N            share 127.0.0.1:N on this device as share:YOU/NAME (who may use it: policy rules)
  ssh-config                     print ~/.ssh/config entries for your SSH resources
  ssh-cert RESOURCE --key FILE.pub [--minutes 60]    get a short-lived SSH certificate
  request RESOURCE --reason TEXT [--minutes N]        just-in-time access request
  approvals                      your access requests
  mfa verify CODE                step-up with the code from your authenticator app
  account [--console] [--no-open]   sign in to the web app (My account) with this device: opens a one-time link
  me [devices|ssh|access|requests|sessions|activity]   your own account (same as My account in the web app)
  me ssh add FILE.pub [--name N] [--code C] | me ssh remove FINGERPRINT | me devices revoke ID
  me mfa setup [--code C] [--light] | me mfa confirm CODE | me mfa remove --code C
                                 two-factor: shows a QR code to scan (--code: one from the current app when replacing it)
  wake RESOURCE                  send Wake-on-LAN through the site's connector
  ping RESOURCE [--target IP:PORT] [--count 3]   open real sessions (policy-checked, audited) and time them
  netcheck                       can this device reach the control plane and the relays? (no resource is touched)
  breakglass --grant FILE --connector-addr HOST:PORT --connector-key KWPK [--port N]
  admin METHOD [JSON]            admin API from an admin user's device
Options: --home DIR (default ~/.keyway or KEYWAY_HOME), --verbose";

    static int Main(string[] argv)
    {
        return Cli.Run(delegate
        {
            Args a = new Args(argv);
            if (a.Has("verbose")) Log.Verbose = true;
            string home = a.Get("home", NodeHome.DefaultDir("keyway"));
            string cmd = a[0];
            if (cmd == null || cmd == "help" || cmd == "-h") { Console.WriteLine(Usage); return 0; }
            if (cmd == "enroll")
            {
                using (NodeHome h = NodeHome.Enroll(home, a.Need("server", "--server 127.0.0.1:7443"), a.Need("token", "--token kwe1...."), "user", a.Get("name", Environment.MachineName.ToLowerInvariant())))
                    Console.WriteLine("Enrolled as " + h.Cfg["user"] + " (device " + h.Cfg["name"] + ", " + h.Key.Public.Fingerprint + "). Server pinned: " + h.ServerKey.Fingerprint);
                return 0;
            }
            if (cmd == "login")
            {
                Action<string> show = delegate (string url)
                {
                    Console.WriteLine("Open this address to sign in (it expires in 10 minutes):");
                    Console.WriteLine("  " + url);
                    if (a.Has("no-browser")) Console.WriteLine("(open it in a browser yourself; --no-browser)"); else if (!Os.OpenUrl(url)) Console.WriteLine("(no browser could be started here; open it on any device)");
                    Console.WriteLine("Waiting for the sign-in to finish...");
                };
                if (a.Has("sso"))
                {
                    using (NodeHome h = NodeHome.EnrollSso(home, a.Get("server"), a.Get("fingerprint"), a.Get("tenant", "default"), a.Get("name", Environment.MachineName.ToLowerInvariant()), show))
                        Console.WriteLine("Signed in as " + h.Cfg["user"] + " (device " + h.Cfg["name"] + "). " + Expiry(h));
                    return 0;
                }
                if (a.Has("token") && NodeHome.Exists(home))
                {
                    using (NodeHome h = NodeHome.Open(home)) { NodeHome.Reauth(h, a.Get("token")); Console.WriteLine("Re-authenticated " + h.Cfg["name"] + ". " + Expiry(h)); }
                    return 0;
                }
                throw new UserFacingException("Usage: keyway login --sso --server HOST:PORT --fingerprint kw1:...  or  keyway login --token TOKEN (existing device)", "First enrollment with a token: keyway enroll --server ... --token ...");
            }
            if (cmd == "breakglass") return Breakglass(a, home);
            using (NodeHome h = NodeHome.Open(home))
            using (Client c = new Client(h))
            {
                switch (cmd)
                {
                    case "whoami": Cli.Print(c.Call("whoami", null)); return 0;
                    case "status": { JsonNode who = c.Call("whoami", null); Cli.Print(who); SourceLine(who); UpStatus(home); return 0; }
                    case "posture":
                        {
                            JsonObject f = c.PostureCached(true);
                            JsonObject p = new JsonObject(); p["posture"] = f;
                            Cli.Print(c.Call("posture.report", p));
                            Console.WriteLine("(self-reported: the server trusts this device's own answers; unknown facts count as not compliant)");
                            return 0;
                        }
                    case "up": return Up(c, a, home);
                    case "ping": return Ping(c, a);
                    case "netcheck": return NetCheck(c);
                    case "ls": return Ls(c);
                    case "mcp":
                        {
                            Console.Error.WriteLine("Keyway MCP server on stdio as " + h.Cfg["name"] + (a.Has("allow-connect") ? " (can open forwards and request access)" : " (read-only)") + ".");
                            using (ClientMcp m = new ClientMcp(c, a.Has("allow-connect"))) m.Server.Run(Console.In, Console.Out);
                            return 0;
                        }
                    case "open": return Open(c, a, null);
                    case "rdp": return Open(c, a, "rdp");
                    case "vnc": return Open(c, a, "vnc");
                    case "web": return Open(c, a, a.Has("https") ? "https" : "http");
                    case "proxy": return Proxy(c, a);
                    case "share": return Share(c, a);
                    case "dns": return Dns(c, a);
                    case "ui":
                        using (LocalUi ui = new LocalUi(c, a.Int("port", 0), delegate (string m) { Console.Error.WriteLine(DateTime.Now.ToString("HH:mm:ss") + " " + m); }))
                        {
                            Console.WriteLine("Keyway UI: " + ui.Url);
                            Console.WriteLine("(the link carries a one-time secret; only this computer can open it). Ctrl+C to stop.");
                            if (!a.Has("no-browser")) Os.OpenUrl(ui.Url);
                            Cli.WaitForever();
                        }
                        return 0;
                    case "dev-setup":
                        {
                            string dir = a.Get("dir", Path.Combine(home, "dev"));
                            foreach (string f in DevSetup.Write(dir, (JsonArray)c.Call("ls", null), Os.SelfCommand("keyway.dll"), home, a.Int("rdp-port", 13389))) Console.WriteLine("wrote " + f);
                            Console.WriteLine("Nothing in your home folder was changed; see README.txt for the one line to add.");
                            return 0;
                        }
                    case "send":
                        {
                            string file = a[1], to = a.Need("to", "--to USER");
                            string sum = FileInbox.Send(c, to, file, null);
                            Console.WriteLine("Sent " + Path.GetFileName(file) + " to " + to + " (SHA-256 " + sum.Substring(0, 16) + "..., checked by the receiver).");
                            return 0;
                        }
                    case "receive":
                        {
                            string dir = a.Get("dir", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads", "Keyway"));
                            JsonNode me = c.Call("whoami", null);
                            using (FileInbox inbox = new FileInbox(dir, a.Int("max-mb", 4096) * 1024L * 1024L, delegate (string m) { Console.WriteLine(DateTime.Now.ToString("HH:mm:ss") + " " + m); }))
                            {
                                Connector s = new Connector(c.Home);
                                s.Shares = new System.Collections.Generic.Dictionary<string, string>(); s.Shares[FileInbox.ShareName] = "127.0.0.1:" + inbox.Port;
                                s.SharesWithSender.Add(FileInbox.ShareName);
                                s.Start();
                                Console.WriteLine("Receiving files for " + me["user"] + " into " + dir + " (one folder per sender). Ctrl+C to stop.");
                                Console.WriteLine("Senders need a rule like to: [\"share:*/inbox\"]; files go device to device and are never stored on the server.");
                                Cli.WaitForever();
                                s.Dispose();
                            }
                            return 0;
                        }
                    case "offline":
                        {
                            JsonObject g = c.RefreshOffline();
                            Console.WriteLine(((JsonArray)g["grants"]).Count + " offline grant(s) cached until " + DateTimeOffset.FromUnixTimeSeconds((long)g["until"]).ToString("yyyy-MM-dd HH:mm") + " UTC (direct path only; used automatically when the control plane is unreachable).");
                            return 0;
                        }
                    case "ssh-config": return SshConfig(c, home);
                    case "ssh-cert": return SshCertCmd(c, a);
                    case "request":
                        {
                            JsonObject p = new JsonObject(); p["resource"] = a[1]; p["reason"] = a.Need("reason", "--reason \"fix the backup job\""); p["minutes"] = a.Int("minutes", 60);
                            JsonObject r = (JsonObject)c.Call("request", p);
                            Console.WriteLine("request " + r["id"] + ": " + r["status"] + ((string)r["status"] == "approved" ? " for " + r["minutes"] + " min" : (string)r["status"] == "pending" ? " (an admin has been notified)" : ""));
                            return 0;
                        }
                    case "approvals": Cli.Print(c.Call("approvals", null)); return 0;
                    case "mfa":
                        {
                            JsonObject p = new JsonObject(); p["code"] = a[2] ?? a[1];
                            c.Call("mfa.verify", p);
                            Console.WriteLine("MFA verified.");
                            return 0;
                        }
                    case "account":   // vote 9: a single-use 60-second sign-in link; the token is in the fragment, so no server or proxy logs it
                        {
                            JsonObject r = (JsonObject)c.Call("web.link", null);
                            string url = r["web"] != null && !a.Has("console") ? (string)r["web"] : (string)r["console"];
                            if (url == null) throw new UserFacingException("The server has no web address set.", "An admin sets webUrl in server.json, or use the console on the server itself.");
                            Console.WriteLine("Sign-in link for " + (r["web"] != null && !a.Has("console") ? "the web app" : "the server's console (works only on the server itself)") + ", valid once for " + r["expiresIn"] + " seconds:");
                            Console.WriteLine("  " + url);
                            Console.WriteLine("Check that the page names you and this device before you confirm. Never send this link to anyone.");
                            if (!a.Has("no-open"))
                                try { System.Diagnostics.ProcessStartInfo psi = new System.Diagnostics.ProcessStartInfo(OperatingSystem.IsWindows() ? url : OperatingSystem.IsMacOS() ? "open" : "xdg-open"); if (!OperatingSystem.IsWindows()) psi.ArgumentList.Add(url); psi.UseShellExecute = OperatingSystem.IsWindows(); System.Diagnostics.Process.Start(psi); }
                                catch (Exception) { Console.WriteLine("(Could not open a browser; open the link yourself.)"); }
                            return 0;
                        }
                    case "me":   // vote 9: the same self-service as My account in the web app
                        {
                            string sub = a[1], act = a[2];
                            JsonObject p = new JsonObject();
                            if (a.Get("code") != null) p["code"] = a.Get("code");
                            string m;
                            if (sub == null) m = "me.summary";
                            else if (sub == "ssh" && act == "add") { m = "me.ssh.add"; p["key"] = File.ReadAllText(a[3] ?? "").Trim(); p["name"] = a.Get("name"); }
                            else if (sub == "ssh" && act == "remove") { m = "me.ssh.remove"; p["fingerprint"] = a[3]; }
                            else if (sub == "ssh") m = "me.ssh.list";
                            else if (sub == "mfa" && act == "setup")
                            {
                                JsonNode r = c.Call("me.mfa.begin", p);
                                Console.WriteLine("Scan this with your authenticator app" + (a.Has("light") ? "" : " (for a light terminal background, add --light)") + ":");
                                Console.WriteLine();
                                Console.Write(QrCode.EncodeText((string)r["uri"]).ToTerminal(a.Has("light")));
                                Console.WriteLine();
                                Console.WriteLine("Or enter this secret by hand: " + r["secret"]);
                                Console.WriteLine("Then, within 10 minutes: keyway me mfa confirm CODE   (the code the app shows). Nothing changes until you do.");
                                return 0;
                            }
                            else if (sub == "mfa" && act == "confirm") { m = "me.mfa.confirm"; p["code"] = a[3]; }
                            else if (sub == "mfa" && act == "remove") m = "me.mfa.remove";
                            else if (sub == "devices" && act == "revoke") { m = "me.devices.revoke"; p["id"] = a[3]; }
                            else if (sub == "devices" || sub == "access" || sub == "requests" || sub == "sessions" || sub == "activity") m = "me." + sub;
                            else throw new UserFacingException("Unknown: keyway me " + sub, "Run keyway help");
                            Cli.Print(c.Call(m, p));
                            return 0;
                        }
                    case "wake":
                        {
                            JsonObject p = new JsonObject(); p["resource"] = a[1];
                            JsonNode r = c.Call("wake", p);
                            Console.WriteLine("Wake-on-LAN sent via " + r["via"] + ".");
                            return 0;
                        }
                    case "admin":
                        using (Mux m = h.Connect("admin"))
                        {
                            Cli.Print(m.Call(a[1], a[2] == null ? new JsonObject() : (JsonObject)JsonNode.Parse(a[2]), 60000));
                            return 0;
                        }
                }
            }
            throw new UserFacingException("Unknown command '" + cmd + "'.", "Run keyway help");
        });
    }

    static string Expiry(NodeHome h)
    {
        JsonNode e = h.Cfg["keyExpiresAt"];
        long v = e == null ? 0 : (long)e;
        return v <= 0 ? "The sign-in does not expire." : "The sign-in expires " + DateTimeOffset.FromUnixTimeSeconds(v).UtcDateTime.ToString("yyyy-MM-dd HH:mm") + " UTC.";
    }

    static int Ls(Client c)
    {
        JsonArray a = (JsonArray)c.Call("ls", null);
        if (a.Count == 0) { Console.WriteLine("Nothing is shared with you yet."); return 0; }
        Console.WriteLine(string.Format("{0,-22} {1,-6} {2,-12} {3}", "RESOURCE", "PROTO", "SITE", "ACCESS"));
        foreach (JsonNode n in a)
        {
            string access = (bool)n["allowed"] ? "yes" + (n["account"] != null ? " (as " + n["account"] + ")" : "") : (string)n["reason"];
            Console.WriteLine(string.Format("{0,-22} {1,-6} {2,-12} {3}", n["resource"], n["protocol"], n["site"], access));
            if (!(bool)n["allowed"] && n["hint"] != null) Console.WriteLine(string.Format("{0,-42} -> {1}", "", n["hint"]));
        }
        return 0;
    }

    static int Open(Client c, Args a, string launch)
    {
        string res = a[1];
        if (res == null) throw new UserFacingException("Which resource?", "keyway ls");
        c.Call("whoami", null);   // fail fast with a clear message if the server is unreachable or the device revoked
        TcpListener l = c.Forward(res, a.Int("port", 0), delegate (string m) { Console.Error.WriteLine(m); });
        int port = ((System.Net.IPEndPoint)l.LocalEndpoint).Port;
        Console.WriteLine("Forwarding 127.0.0.1:" + port + " -> " + res + "  (Ctrl+C to stop)");
        if (launch == "rdp" && a.Has("file"))
        {
            JsonNode me = c.Call("ls", null).AsArray().FirstOrDefault(x => (string)x["resource"] == res);
            File.WriteAllText(a.Get("file"), DevSetup.RdpFile(port, me == null ? null : (string)me["account"]));
            Console.WriteLine("Wrote " + a.Get("file") + " (open it with your RDP client while this keeps running).");
            launch = null;
        }
        if (launch != null) Console.Error.WriteLine(Os.Launch(launch, port));
        Cli.WaitForever();
        l.Stop();
        return 0;
    }

    /// A4: share a service on THIS device (127.0.0.1:PORT) with people the policy allows (share:USER/NAME rules).
    static int Share(Client c, Args a)
    {
        string name = a[1];
        if (name == null) throw new UserFacingException("Name the share.", "keyway share dev-web --port 3000");
        int port = a.Int("port", 0);
        if (port < 1 || port > 65535) throw new UserFacingException("Which local port?", "keyway share " + name + " --port 3000");
        JsonNode me = c.Call("whoami", null);
        Connector s = new Connector(c.Home);
        s.Shares = new System.Collections.Generic.Dictionary<string, string>();
        s.Shares[name] = "127.0.0.1:" + port;
        s.OnLog = delegate (string m) { Console.Error.WriteLine(DateTime.Now.ToString("HH:mm:ss") + " " + m); };
        s.Start();
        Console.WriteLine("Sharing 127.0.0.1:" + port + " as share:" + me["user"] + "/" + name + " (Ctrl+C to stop).");
        Console.WriteLine("Others reach it with: keyway open share:" + me["user"] + "/" + name + "   or   " + name + "." + me["user"] + ".share.keyway through keyway up");
        Console.WriteLine("Only people a rule allows (to: [\"share:" + me["user"] + "/" + name + "\"]) get in; every session is audited.");
        Cli.WaitForever();
        s.Dispose();
        return 0;
    }

    /// A23: answers NAME.keyway on a loopback high port; the OS sends only the keyway domain here.
    static int Dns(Client c, Args a)
    {
        c.Call("whoami", null);
        using (SplitDns d = new SplitDns(c, a.Get("listen", "127.0.0.1:15353"), OwnerChecks.ForThisOs(), delegate (string m) { Console.Error.WriteLine(DateTime.Now.ToString("HH:mm:ss") + " " + m); }))
        {
            Console.WriteLine("Keyway DNS on 127.0.0.1:" + d.Port + " (UDP): answers *.keyway only, REFUSED for everything else, never forwards.");
            Console.WriteLine("Point the keyway domain at it (one time, as admin):");
            Console.WriteLine("  macOS:   printf 'nameserver 127.0.0.1\\nport " + d.Port + "\\n' | sudo tee /etc/resolver/keyway");
            Console.WriteLine("  Linux (systemd-resolved): [Resolve] DNS=127.0.0.1:" + d.Port + " Domains=~keyway  in /etc/systemd/resolved.conf.d/keyway.conf, then restart systemd-resolved");
            Console.WriteLine("  Windows: the NRPT only uses port 53; run `keyway dns --listen 127.0.0.1:53` as admin, then");
            Console.WriteLine("           Add-DnsClientNrptRule -Namespace .keyway -NameServers 127.0.0.1");
            Console.WriteLine("Then: ssh NAME.keyway, psql -h NAME.keyway ... (each connection is a policy-checked, audited session). Ctrl+C to stop.");
            Cli.WaitForever();
        }
        return 0;
    }

    static int Up(Client c, Args a, string home)
    {
        if (a.Has("autostart"))
        {
            if (a.Has("no-local-auth")) throw new UserFacingException("Autostart never runs without local auth.", "Leave out --no-local-auth.");
            string sc = Os.SelfCommand("keyway.dll");
            string[] argv = sc.StartsWith("\"") ? new string[] { sc.Substring(1, sc.IndexOf('"', 1) - 1) } : new string[] { sc.Split(' ')[0] };
            string restCmd = sc.Substring(sc.StartsWith("\"") ? sc.IndexOf('"', 1) + 1 : argv[0].Length).Trim().Trim('"');
            if (restCmd.Length > 0) argv = new string[] { argv[0], restCmd };
            AutostartPlan ap = Autostart.Plan(Os.Family, argv, Path.GetFullPath(home), a.Int("port", 1080), Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
            string what = a.Get("autostart");
            if (what == "remove") { if (File.Exists(ap.File)) File.Delete(ap.File); Console.WriteLine("Removed " + ap.File + "."); return 0; }
            if (what == "show") { Console.WriteLine(ap.File); Console.WriteLine(ap.Content); return 0; }
            if (what != "install") throw new UserFacingException("--autostart install, show or remove.", "");
            Directory.CreateDirectory(Path.GetDirectoryName(ap.File));
            File.WriteAllText(ap.File, ap.Content);
            Console.WriteLine("Wrote " + ap.File);
            Console.WriteLine("Local auth for the autostarted proxy: " + (ap.Mode == "owner" ? "owner check (only your own programs can use it)" : "per-user secret (programs must send the secret in proxy.secret)"));
            Console.WriteLine(ap.Enable);
            return 0;
        }
        bool noAuth = a.Has("no-local-auth");
        string mode = a.Get("local-auth", "auto");
        if (mode != "auto" && mode != "owner" && mode != "secret") throw new UserFacingException("--local-auth must be auto, owner or secret.", "");
        ILocalOwnerCheck oc = null; string secret = null;
        if (!noAuth)
        {
            if (mode != "secret") oc = OwnerChecks.ForThisOs();
            if (mode == "owner" && oc == null) throw new UserFacingException("This OS has no socket owner check that Keyway can use.", "Use --local-auth secret (or leave it out).");
            if (oc == null) secret = LocalProxy.LoadOrCreateSecret(home);
        }
        JsonNode me = c.Call("whoami", null);
        using (LocalProxy p = new LocalProxy(c, a.Int("port", 1080), oc, secret, noAuth, delegate (string m) { Console.Error.WriteLine(DateTime.Now.ToString("HH:mm:ss") + " " + m); }))
        {
            p.ExitNode = a.Get("exit-node");
            string state = Path.Combine(home, "up.json");
            JsonObject st = new JsonObject(); st["pid"] = Environment.ProcessId; st["port"] = p.Port; st["localAuth"] = p.Mode; st["localAuthDetail"] = p.ModeDescription; st["started"] = Clock.Unix();
            Files.WriteAtomicText(state, st.ToJsonString());
            Console.WriteLine("Keyway is up for " + me["user"] + ": SOCKS5 and HTTP CONNECT on 127.0.0.1:" + p.Port + " (and [::1]:" + p.Port + ").");
            Console.WriteLine("Local auth: " + p.ModeDescription);
            Console.WriteLine("Resources: " + string.Join(", ", p.Names().Select(x => x + ".keyway")));
            Console.WriteLine("Try:  curl --proxy socks5h://127.0.0.1:" + p.Port + " http://NAME.keyway/");
            Console.WriteLine("Browser (PAC):  http://127.0.0.1:" + p.Port + "/proxy.pac" + (secret != null ? "?k=SECRET   (secret in " + Path.Combine(home, "proxy.secret") + ")" : ""));
            if (p.ExitNode != null) Console.WriteLine("Exit node: other destinations leave through '" + p.ExitNode + "' (if a rule allows exit:" + p.ExitNode + "). Set your system or browser proxy to this port.");
            Console.WriteLine("Shares: NAME.USER.share.keyway reaches what USER shares with `keyway share` (if a rule allows it).");
            Console.WriteLine("Every connection is a separate Keyway session checked by policy. Ctrl+C to stop.");
            try { Cli.WaitForever(); }
            finally { try { File.Delete(state); } catch (Exception) { } }
        }
        return 0;
    }

    static int Ping(Client c, Args a)
    {
        string res = a[1];
        if (res == null) throw new UserFacingException("Usage: keyway ping RESOURCE [--target IP:PORT] [--count 3]", "");
        c.Purpose = "ping";
        int n = Math.Max(1, Math.Min(10, a.Int("count", 3))), ok = 0;
        for (int i = 0; i < n; i++)
        {
            Stopwatch sw = Stopwatch.StartNew();
            try
            {
                string route; JsonObject info;
                using (Stream s = c.Connect(res, a.Get("target"), out route, out info))
                    Console.WriteLine(res + ": session up in " + sw.ElapsedMilliseconds + " ms via " + route + " (policy, ticket and post-quantum handshake included)");
                ok++;
            }
            catch (UserFacingException e) { Console.WriteLine(res + ": refused after " + sw.ElapsedMilliseconds + " ms: " + e.Message); if (!string.IsNullOrEmpty(e.Hint)) Console.WriteLine("  hint: " + e.Hint); return 2; }
            catch (Exception e) { Console.WriteLine(res + ": failed after " + sw.ElapsedMilliseconds + " ms: " + e.Message); }
        }
        Console.WriteLine(ok + "/" + n + " sessions opened. Each one was checked by policy and written to the audit log.");
        return ok == n ? 0 : 1;
    }

    static long TcpMs(string address)
    {
        Stopwatch sw = Stopwatch.StartNew();
        using (TcpClient t = Wire.Dial(address, 5000)) return sw.ElapsedMilliseconds;
    }

    static int NetCheck(Client c)
    {
        int bad = 0;
        string server = c.Home.Server;
        try { Console.WriteLine("control " + server + ": TCP " + TcpMs(server) + " ms"); }
        catch (Exception e) { Console.WriteLine("control " + server + ": UNREACHABLE: " + e.Message); return 1; }
        Stopwatch sw = Stopwatch.StartNew();
        JsonObject ni = (JsonObject)c.Call("netinfo", null);
        Console.WriteLine("control: authenticated request in " + sw.ElapsedMilliseconds + " ms (" + ni["crypto"] + ")");
        foreach (JsonNode r in (JsonArray)ni["relays"])
        {
            try { Console.WriteLine("relay " + r["name"] + " " + r["address"] + " (" + r["owner"] + "): TCP " + TcpMs((string)r["address"]) + " ms"); }
            catch (Exception e) { bad++; Console.WriteLine("relay " + r["name"] + " " + r["address"] + ": UNREACHABLE: " + e.Message); }
        }
        Console.WriteLine("routing: " + ni["routing"] + (((bool)ni["preferDirect"]) ? ", direct path preferred when a connector offers one" : ""));
        return bad == 0 ? 0 : 1;
    }

    /// Vote 8 (X2): the server is AGPL-3.0, so device users see where to get its source. A URL only when the operator set one;
    /// otherwise where it is served, so this never prints an address the device may not be able to reach.
    static void SourceLine(JsonNode who)
    {
        JsonObject s = who == null ? null : who["source"] as JsonObject;
        if (s == null) return;
        string url = s["url"] == null ? null : s["url"].ToString();
        bool have = s["available"] != null && s["available"].GetValue<bool>();
        string note = s["note"] == null ? "" : s["note"].ToString() + " ";
        Console.WriteLine("server source (AGPL-3.0): " + (url != null ? url
            : have ? "served at /source on the server's console and API listeners, which may not be reachable from this device; ask your administrator"
            : note + "Ask your administrator for the source."));
    }

    static void UpStatus(string home)
    {
        string state = Path.Combine(home, "up.json");
        if (!File.Exists(state)) { Console.WriteLine("local proxy (keyway up): not running"); return; }
        JsonObject st = (JsonObject)JsonNode.Parse(File.ReadAllText(state));
        bool alive = false;
        try { alive = !Process.GetProcessById((int)st["pid"]).HasExited; } catch (Exception) { }
        if (!alive) { Console.WriteLine("local proxy (keyway up): not running (stale state file)"); return; }
        Console.WriteLine("local proxy (keyway up): 127.0.0.1:" + st["port"] + ", local auth: " + st["localAuth"] + " - " + st["localAuthDetail"]);
    }

    static int Proxy(Client c, Args a)
    {
        string route; JsonObject info;
        Stream remote = c.Connect(a[1], out route, out info);
        Stream stdin = Console.OpenStandardInput(), stdout = Console.OpenStandardOutput();
        Pipe.Run(new DuplexStd(stdin, stdout), remote, null);
        return 0;
    }

    static int SshConfig(Client c, string home)
    {
        JsonArray a = (JsonArray)c.Call("ls", null);
        string exe = Os.SelfCommand("keyway.dll");
        foreach (JsonNode n in a)
        {
            if ((string)n["protocol"] != "ssh") continue;
            Console.WriteLine("Host " + n["resource"] + ".keyway");
            if (n["account"] != null) Console.WriteLine("    User " + n["account"]);
            Console.WriteLine("    ProxyCommand " + exe + " proxy " + n["resource"] + " --home " + Os.Quote(home));
            Console.WriteLine();
        }
        return 0;
    }

    static int SshCertCmd(Client c, Args a)
    {
        string keyFile = a.Need("key", "--key ~/.ssh/id_ed25519.pub");
        JsonObject p = new JsonObject(); p["resource"] = a[1]; p["publicKey"] = File.ReadAllText(keyFile).Trim(); p["minutes"] = a.Int("minutes", 60);
        JsonObject r = (JsonObject)c.Call("sshcert", p);
        string certFile = keyFile.EndsWith(".pub") ? keyFile.Substring(0, keyFile.Length - 4) + "-cert.pub" : keyFile + "-cert.pub";
        File.WriteAllText(certFile, (string)r["certificate"] + "\n");
        Console.WriteLine("Wrote " + certFile + " (principal " + r["principal"] + ", valid " + r["minutes"] + " min).");
        Console.WriteLine("The server must trust: " + r["caPublic"]);
        return 0;
    }

    static int Breakglass(Args a, string home)
    {
        using (NodeHome h = NodeHome.Open(home))
        {
            string grant = File.ReadAllText(a.Need("grant", "--grant grant.txt")).Trim();
            string key = a.Need("connector-key", "--connector-key kwpk1....");
            if (key.StartsWith("@")) key = File.ReadAllText(key.Substring(1)).Trim();
            PublicKey ck = PublicKey.Parse(key);
            string addr = a.Need("connector-addr", "--connector-addr 10.0.0.2:7450");
            TcpListener l = new TcpListener(System.Net.IPAddress.Loopback, a.Int("port", 0));
            l.Start();
            Console.WriteLine("Break-glass forward on 127.0.0.1:" + ((System.Net.IPEndPoint)l.LocalEndpoint).Port + " (grant is single use: one connection). Ctrl+C to stop.");
            TcpClient local = l.AcceptTcpClient();
            TcpClient t = Wire.Dial(addr, 5000);
            Stream remote = Client.Present(h.Key, t.GetStream(), ck, grant);
            Pipe.Run(local.GetStream(), remote, null);
            l.Stop();
            return 0;
        }
    }
}

sealed class DuplexStd : Stream
{
    readonly Stream i, o;
    public DuplexStd(Stream i, Stream o) { this.i = i; this.o = o; }
    public override int Read(byte[] b, int off, int c) { return i.Read(b, off, c); }
    public override void Write(byte[] b, int off, int c) { o.Write(b, off, c); o.Flush(); }
    public override bool CanRead { get { return true; } }
    public override bool CanWrite { get { return true; } }
    public override bool CanSeek { get { return false; } }
    public override long Length { get { throw new NotSupportedException(); } }
    public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
    public override void Flush() { o.Flush(); }
    public override long Seek(long x, SeekOrigin so) { throw new NotSupportedException(); }
    public override void SetLength(long v) { throw new NotSupportedException(); }
}
