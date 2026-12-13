// SPDX-License-Identifier: Apache-2.0
// A13: publish one resource to the internet from its site's connector, with TLS from a PFX file (Funnel-like).
// Guards (C2, C4): off unless --publish; the policy must mark the resource "public": true (checked by the control
// plane, audited); the target must be listed EXACTLY in this connector's --allow (the "*" entry never covers a
// published target), and its resolved address must not be this machine's own; binds 127.0.0.1 unless the listen
// address names another one AND --public is given; every connection passes an AcceptGate and is audited as a visit.
// D5 exception: the public TLS is classical (browsers do not speak KWP/1).
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;

namespace Keyway.Node
{
    public sealed partial class Connector
    {
        /// resource -> listen address, e.g. { "web": "0.0.0.0:8443" }.
        public Dictionary<string, string> Publish = new Dictionary<string, string>();
        public X509Certificate2 PublishCert;
        public bool PublishPublic;
        public readonly AcceptGate PublishGate = new AcceptGate("publish", GateSettings.FromEnvironment());
        readonly Dictionary<string, TcpListener> published = new Dictionary<string, TcpListener>();
        public readonly Dictionary<string, int> PublishedPorts = new Dictionary<string, int>();

        void StartPublish(Mux m)
        {
            foreach (KeyValuePair<string, string> kv in Publish)
            {
                lock (published) if (published.ContainsKey(kv.Key)) continue;
                try
                {
                    string host; int port;
                    Wire.SplitHostPort(kv.Value, out host, out port);
                    IPAddress ip = IPAddress.Parse(host);
                    if (!IPAddress.IsLoopback(ip) && !PublishPublic) throw new UserFacingException("Refusing to publish on " + kv.Value + " without --public.", "Add --public to listen beyond this machine.");
                    if (PublishCert == null) throw new UserFacingException("Publishing needs a TLS certificate.", "--publish-cert FILE.pfx (password in the env var named by --publish-cert-password-env)");
                    JsonObject p = new JsonObject(); p["resource"] = kv.Key; p["listen"] = kv.Value;
                    string address = (string)m.Call("publish.check", p, 15000)["address"];
                    string why = PublishTargetRefusal(address);
                    if (why != null) throw new UserFacingException("Not publishing " + kv.Key + ": " + why + ".", "List the exact target in --allow (" + address + ").");
                    TcpListener l = new TcpListener(ip, port);
                    l.Start();
                    lock (published) { published[kv.Key] = l; PublishedPorts[kv.Key] = ((IPEndPoint)l.LocalEndpoint).Port; }
                    string res = kv.Key;
                    Thread t = new Thread(delegate () { PublishLoop(l, res, address); }); t.IsBackground = true; t.Start();
                    L("published " + res + " on https://" + host + ":" + ((IPEndPoint)l.LocalEndpoint).Port + "/ -> " + address + " (anyone who can reach that address can use it)");
                }
                catch (Exception e) { L("publish " + kv.Key + ": " + e.Message); }
            }
        }

        string PublishTargetRefusal(string address)
        {
            if (!AllowTargets.Any(a => string.Equals(a, address, StringComparison.OrdinalIgnoreCase))) return address + " is not listed exactly in --allow";
            string host; int port;
            Wire.SplitHostPort(address, out host, out port);
            IPAddress[] ips;
            try { IPAddress lit; ips = IPAddress.TryParse(host, out lit) ? new IPAddress[] { lit } : Dns.GetHostAddresses(host); }
            catch (Exception e) { return "cannot resolve " + host + ": " + e.Message; }
            List<IPAddress> own = OwnAddresses();
            foreach (IPAddress ip in ips)
            {
                IPAddress n = Cidr.Normalize(ip);
                if (own.Any(o => Cidr.Normalize(o).Equals(n)) && !IPAddress.IsLoopback(n)) return host + " is this connector itself";
                if (n.IsIPv6LinkLocal || (n.AddressFamily == AddressFamily.InterNetwork && n.GetAddressBytes()[0] == 169 && n.GetAddressBytes()[1] == 254)) return host + " is link-local (" + n + ")";
            }
            return null;
        }

        void PublishLoop(TcpListener l, string resource, string address)
        {
            while (!stop)
            {
                TcpClient c;
                try { c = l.AcceptTcpClient(); } catch (Exception) { return; }
                AcceptGate.Lease lease = PublishGate.Admit(c);
                if (lease == null) continue;
                ThreadPool.QueueUserWorkItem(delegate
                {
                    string from = ((IPEndPoint)c.Client.RemoteEndPoint).Address.ToString();
                    try
                    {
                        SslStream ssl = new SslStream(c.GetStream(), false);
                        ssl.AuthenticateAsServer(PublishCert, false, SslProtocols.Tls12 | SslProtocols.Tls13, false);
                        lease.Done();
                        TcpClient target = Wire.Dial(address, 10000);
                        Mux m = ctl;
                        if (m != null && !m.IsDead) { JsonObject v = new JsonObject(); v["resource"] = resource; v["from"] = from; ThreadPool.QueueUserWorkItem(delegate { try { m.Call("publish.visit", v, 5000); } catch (Exception) { } }); }
                        Pipe.Run(ssl, target.GetStream(), null);
                    }
                    catch (Exception e) { lease.Dispose(); Log.Debug("publish " + resource + " from " + from + ": " + e.Message); try { c.Close(); } catch (Exception) { } }
                });
            }
        }

        void StopPublish()
        {
            lock (published) { foreach (TcpListener l in published.Values) try { l.Stop(); } catch (Exception) { } published.Clear(); }
        }
    }
}
