// SPDX-License-Identifier: Apache-2.0
// keyway-connector: runs inside a site; outbound-only connection to the control plane.
using System;
using System.Collections.Generic;
using System.Linq;
using Keyway.Core;
using Keyway.Node;

static class Program
{
    const string Usage = @"keyway-connector (EXPERIMENTAL, UNAUDITED)

  enroll --server HOST:PORT --token TOKEN [--name NAME]
  run [--direct-listen HOST:PORT] [--allow HOST:PORT,cidr:NET/LEN:PORTS,...] [--wol 255.255.255.255:9] [--verbose]
      [--exit [--exit-allow-private CIDR,...] [--exit-block FILE]]   also act as an exit node (internet egress for exit:NAME rules);
                                  FILE: domains to refuse (one per line or hosts-file format), subdomains included
      [--forward RESOURCE@HOST:PORT,...]   site-to-site: hosts here reach another site's resource through this connector
      [--publish RESOURCE@HOST:PORT --publish-cert FILE.pfx [--publish-cert-password-env VAR] [--public]]
                     publish a resource marked ""public"": true to the internet over TLS (it must be in --allow exactly)
  lock pin --tenant ID --key kwpk1...   pin the organization's lock public key (node-signing lock, A11)
  lock status | lock off --statement S | lock rotate --key kwpk1... --statement S
Options: --home DIR (default ~/.keyway-connector or KEYWAY_HOME), --machine (system folder, for services)
" + NodeCli.ServiceHelp + @"

--direct-listen enables the shortest path (clients on the same network connect straight to the connector) and
break-glass grants. Without --allow, the connector reaches any address the control plane's signed ticket names.
Subnet (cidr) resources work only for addresses inside a cidr: entry, e.g. --allow cidr:10.0.4.0/24:22+443+8000-8100
(ports joined with +). The * entry never covers them; loopback, link-local and this machine's own addresses need an exact /32 or /128 entry.";

    /// A5: --forward RESOURCE@HOST:PORT[,RESOURCE@HOST:PORT...]; HOST is 127.0.0.1 unless you name another address.
    static List<string[]> ParseForwards(string spec)
    {
        List<string[]> r = new List<string[]>();
        if (string.IsNullOrEmpty(spec)) return r;
        foreach (string raw in spec.Split(','))
        {
            string x = raw.Trim(); int at = x.IndexOf('@');
            if (at <= 0) throw new UserFacingException("--forward entries are RESOURCE@HOST:PORT, not '" + x + "'.", "e.g. --forward paris-db@0.0.0.0:15432 (or paris-db@127.0.0.1:15432)");
            string addr = x.Substring(at + 1);
            if (!addr.Contains(":")) addr = "127.0.0.1:" + addr;
            string h; int p; Wire.SplitHostPort(addr, out h, out p);
            System.Net.IPAddress ip;
            if (!System.Net.IPAddress.TryParse(h, out ip)) throw new UserFacingException("--forward needs an IP address to listen on, not '" + h + "'.", "0.0.0.0 for the whole LAN, 127.0.0.1 for this machine only");
            r.Add(new string[] { x.Substring(0, at), addr });
        }
        return r;
    }

    /// A11: the lock key is pinned from local input only. Changing it needs a statement signed by the pinned key.
    static int LockCmd(Args a, string home)
    {
        string tenant;
        switch (a[1])
        {
            case "pin":
                NodeLock.Pin(home, a.Need("tenant", "--tenant default"), PublicKey.Parse(a.Need("key", "--key kwpk1.mldsa65-p384....")));
                Console.WriteLine("Lock key pinned. From now on this connector refuses sessions from devices the lock key has not signed.");
                return 0;
            case "off":
                NodeLock.Disable(home, a.Need("statement", "--statement kwlx1.off...."));
                Console.WriteLine("Lock removed (statement verified with the pinned key).");
                return 0;
            case "rotate":
                NodeLock.Rotate(home, PublicKey.Parse(a.Need("key", "--key kwpk1....")), a.Need("statement", "--statement kwlx1.rot...."));
                Console.WriteLine("Lock key rotated (statement verified with the old key).");
                return 0;
            default:
                {
                    PublicKey k = NodeLock.Pinned(home, out tenant);
                    Console.WriteLine(k == null ? "No lock key pinned: sessions are checked against the control plane's tickets only." : "Locked to organization " + tenant + ", lock key " + k.Fingerprint);
                    return 0;
                }
        }
    }

    static int Main(string[] argv)
    {
        return Cli.Run(delegate
        {
            Args a = new Args(argv);
            if (a.Has("verbose")) Log.Verbose = true;
            string home = NodeCli.Home(a, "keyway-connector", NodeHome.DefaultDir("keyway-connector"));
            switch (a[0])
            {
                case "enroll":
                    NodeCli.PrepareMachineHome(a, home);
                    using (NodeHome h = NodeHome.Enroll(home, a.Need("server", "--server 127.0.0.1:7443"), a.Need("token", "--token kwe1...."), "connector", a.Get("name", Environment.MachineName.ToLowerInvariant())))
                        Console.WriteLine("Connector enrolled for site " + h.Cfg["site"] + " (" + h.Key.Public.Fingerprint + "). Next: keyway-connector run");
                    return 0;
                case "run":
                    {
                        NodeHome h = NodeHome.Open(home);
                        Connector c = new Connector(h);
                        c.DirectListen = a.Get("direct-listen");
                        c.WolTarget = a.Get("wol", c.WolTarget);
                        if (a.Has("allow")) c.AllowTargets = a.Get("allow").Split(',').Select(x => x.Trim()).ToList();
                        if (a.Has("publish"))
                        {
                            foreach (string[] f in ParseForwards(a.Get("publish"))) c.Publish[f[0]] = f[1];
                            string pfx = a.Need("publish-cert", "--publish-cert FILE.pfx");
                            string pwEnv = a.Get("publish-cert-password-env");
                            c.PublishCert = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12FromFile(pfx, pwEnv == null ? null : Environment.GetEnvironmentVariable(pwEnv));
                            c.PublishPublic = a.Has("public");
                        }
                        if (a.Has("exit"))
                        {
                            c.Exit = true;
                            if (a.Has("exit-block")) { c.ExitBlock = Connector.LoadBlocklist(a.Get("exit-block")); Console.WriteLine("exit domain filter: " + c.ExitBlock.Count + " domains"); }
                            if (a.Has("exit-allow-private")) foreach (string x in a.Get("exit-allow-private").Split(',')) { System.Net.IPNetwork nn; if (!Cidr.TryNetwork(x.Trim(), out nn)) throw new UserFacingException("Bad --exit-allow-private entry '" + x + "'.", "Use CIDRs, e.g. 10.20.0.0/16"); c.ExitAllowPrivate.Add(x.Trim()); }
                            Console.WriteLine("Exit node: ON. Destinations are resolved here; private and local addresses are refused" + (c.ExitAllowPrivate.Count > 0 ? " except " + string.Join(", ", c.ExitAllowPrivate) : "") + ".");
                        }
                        c.OnRevoked = delegate { NodeCli.SignalRevoked(home, "connector " + h.Cfg["name"]); };
                        List<string[]> fw = ParseForwards(a.Get("forward"));
                        Client site = new Client(h); site.ControlPurpose = "site";
                        AcceptGate fg = new AcceptGate("forward", GateSettings.FromEnvironment());
                        List<System.Net.Sockets.TcpListener> fl = new List<System.Net.Sockets.TcpListener>();
                        return NodeCli.RunLoop("keyway-connector", a, home, delegate
                        {
                            c.Start();
                            foreach (string[] f in fw)
                            {
                                string fh; int fp; Wire.SplitHostPort(f[1], out fh, out fp);
                                fl.Add(site.Forward(f[0], System.Net.IPAddress.Parse(fh), fp, fg, delegate (string m) { Log.Info("forward " + f[0] + ": " + m); }));
                                Console.WriteLine("Site-to-site: " + f[1] + " -> " + f[0] + " (policy rule with who: [\"site:" + h.Cfg["site"] + "\"] required; every connection audited)");
                            }
                        }, delegate { foreach (System.Net.Sockets.TcpListener x in fl) x.Stop(); site.Dispose(); c.Dispose(); });
                    }
                case "lock":
                    return LockCmd(a, home);
                case "service":
                    return NodeCli.ServiceCmd("keyway-connector", "Keyway connector", a, home,
                        "run" + NodeCli.PassThrough(a, "direct-listen", "allow", "wol", "forward", "exit-allow-private", "exit-block", "publish", "publish-cert", "publish-cert-password-env") + (a.Has("exit") ? " --exit" : "") + (a.Has("public") ? " --public" : ""), true);
                default:
                    Console.WriteLine(Usage);
                    return a[0] == null || a[0] == "help" ? 0 : 1;
            }
        });
    }
}
