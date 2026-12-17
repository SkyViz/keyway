// SPDX-License-Identifier: Apache-2.0
// R4: RELP export against an in-repo fake collector that speaks the librelp framing. It proves the client's framing,
// windowing, acknowledgement handling and cursor rules; it does not prove interoperability with real rsyslog imrelp.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;
using Keyway.Server;

namespace Keyway.Tests
{
    /// A minimal RELP collector. Answer decides the rsp for each syslog message by its "seq" (null = stay silent).
    sealed class FakeRelp : IDisposable
    {
        public readonly int Port;
        readonly TcpListener l;
        volatile bool stop;
        public readonly List<int> Got = new List<int>();   // seq of every acknowledged message, in order (duplicates possible)
        public readonly List<string> Raw = new List<string>();
        public int Opens, Closes;
        public Func<int, string> Answer = delegate (int seq) { return "200 OK"; };
        public int ServerCloseAfter = -1;   // send "0 serverclose 0" after this many messages on a connection (once)
        public int DropAfter = -1;          // just drop the connection after this many messages (once)
        public bool SwapFirstPair;          // answer the first two messages of the first connection in the wrong order
        public X509Certificate2 Tls;          // relps: serve TLS with this certificate and ask for a client certificate
        public readonly List<string> Peers = new List<string>();   // per TLS session: the client certificate SHA-1, or "none"

        public FakeRelp()
        {
            l = new TcpListener(IPAddress.Loopback, 0); l.Start();
            Port = ((IPEndPoint)l.LocalEndpoint).Port;
            Thread t = new Thread(delegate ()
            {
                while (!stop)
                {
                    TcpClient c;
                    try { c = l.AcceptTcpClient(); } catch (Exception) { return; }
                    Thread h = new Thread(delegate () { try { Serve(c); } catch (Exception) { } finally { c.Close(); } });
                    h.IsBackground = true; h.Start();
                }
            });
            t.IsBackground = true; t.Start();
        }

        static string Token(Stream s, out bool lf)
        {
            StringBuilder sb = new StringBuilder();
            while (true) { int b = s.ReadByte(); if (b < 0) throw new IOException("eof"); if (b == ' ' || b == '\n') { lf = b == '\n'; return sb.ToString(); } sb.Append((char)b); }
        }

        static void Write(Stream s, string txnr, string data)
        {
            byte[] d = Encoding.UTF8.GetBytes(data);
            byte[] f = Encoding.ASCII.GetBytes(txnr + " rsp " + d.Length + (d.Length > 0 ? " " : ""));
            s.Write(f, 0, f.Length); s.Write(d, 0, d.Length); s.WriteByte((byte)'\n'); s.Flush();
        }

        void Serve(TcpClient c)
        {
            Stream s = c.GetStream();
            if (Tls != null)
            {
                SslStream ssl = new SslStream(s, false, delegate { return true; });
                ssl.AuthenticateAsServer(Tls, true, SslProtocols.Tls12 | SslProtocols.Tls13, false);
                lock (this) Peers.Add(ssl.RemoteCertificate == null ? "none" : ssl.RemoteCertificate.GetCertHashString());
                s = ssl;
            }
            int onThis = 0;
            List<KeyValuePair<string, string>> held = new List<KeyValuePair<string, string>>();
            while (!stop)
            {
                bool lf;
                string txnr = Token(s, out lf), cmd = Token(s, out lf), lenS = Token(s, out lf);
                int len = int.Parse(lenS);
                byte[] data = new byte[len];
                int got = 0; while (got < len) { int n = s.Read(data, got, len - got); if (n <= 0) throw new IOException("eof"); got += n; }
                if (!lf && s.ReadByte() != '\n') throw new IOException("no trailer");
                string text = Encoding.UTF8.GetString(data);
                if (cmd == "open") { lock (this) Opens++; Write(s, txnr, "200 OK\nrelp_version=0\nrelp_software=fake\ncommands=syslog"); continue; }
                if (cmd == "close") { lock (this) Closes++; Write(s, txnr, ""); return; }
                if (cmd != "syslog") throw new IOException("unexpected " + cmd);
                lock (this) Raw.Add(text);
                int seq = (int)JsonNode.Parse(text.Substring(text.IndexOf('{')))["seq"];
                onThis++;
                if (DropAfter >= 0 && onThis > DropAfter) { DropAfter = -1; return; }
                if (ServerCloseAfter >= 0 && onThis > ServerCloseAfter) { ServerCloseAfter = -1; byte[] sc = Encoding.ASCII.GetBytes("0 serverclose 0\n"); s.Write(sc, 0, sc.Length); return; }
                string answer = Answer(seq);
                if (answer == null) continue;   // silent
                if (SwapFirstPair && held.Count == 0) { held.Add(new KeyValuePair<string, string>(txnr, answer)); continue; }
                if (SwapFirstPair && held.Count == 1) { SwapFirstPair = false; Write(s, txnr, answer); continue; }   // txnr 3 before 2: the client must reconnect
                if (answer.StartsWith("200")) lock (this) Got.Add(seq);
                Write(s, txnr, answer);
            }
        }

        public void Dispose() { stop = true; l.Stop(); }
    }

    public static class RelpTests
    {
        static void WaitFor(Func<bool> c, string what, int seconds) { for (int i = 0; i < seconds * 20; i++) { if (c()) return; Thread.Sleep(50); } throw new Exception("timed out waiting for " + what); }

        /// An audit-format file with entries seq 1..n (unsigned: the forwarder reads only "b").
        static void Append(string path, int from, int to, int detailBytes)
        {
            StringBuilder sb = new StringBuilder();
            for (int i = from; i <= to; i++)
            {
                JsonObject b = new JsonObject(); b["seq"] = i; b["ts"] = "2026-12-13T00:00:00Z"; b["tenant"] = "default"; b["actor"] = "t"; b["action"] = "test"; b["result"] = "ok";
                if (detailBytes > 0) { JsonObject d = new JsonObject(); d["blob"] = new string('x', detailBytes); b["details"] = d; }
                JsonObject line = new JsonObject(); line["b"] = b.ToJsonString(); line["h"] = "x"; line["s"] = "x";
                sb.Append(line.ToJsonString()).Append('\n');
            }
            File.AppendAllText(path, sb.ToString());
        }

        static SiemForwarder Forwarder(FakeRelp f, string dir, List<string> alerts, List<string> trouble)
        {
            string audit = Path.Combine(dir, "audit.jsonl");
            File.WriteAllText(audit, "");
            PolicySiem s = new PolicySiem(); s.Syslog = "relp://127.0.0.1:" + f.Port;
            SiemForwarder fw = new SiemForwarder(audit, "default", Path.Combine(dir, "siem.cursor"), delegate { return s; }, delegate (string m) { lock (alerts) alerts.Add(m); });
            fw.OnTrouble = delegate (string a, JsonObject d) { lock (trouble) trouble.Add(a); };
            return fw;
        }

        static string Audit(string dir) { return Path.Combine(dir, "audit.jsonl"); }

        [Test]
        public static void DeliversInOrderWithAcksAndTrims()
        {
            string dir = TestDir.New("relp1");
            List<string> alerts = new List<string>(), trouble = new List<string>();
            using (FakeRelp f = new FakeRelp())
            using (SiemForwarder fw = Forwarder(f, dir, alerts, trouble))
            {
                Append(Audit(dir), 1, 75, 0);
                Append(Audit(dir), 76, 76, 20000);   // too big for the collector's 8 KB limit
                fw.Wake();
                WaitFor(delegate { return fw.Offset == new FileInfo(Audit(dir)).Length; }, "all exported", 20);
                lock (f) Assert.Equal(string.Join(",", Enumerable.Range(1, 76)), string.Join(",", f.Got), "every entry, once, in order");
                Assert.Equal(1, f.Opens, "one session (windowed, 32 in flight)");
                lock (f) Assert.True(f.Raw[0].StartsWith("<109>1 "), "bare RFC 5424 (no octet-count prefix): " + f.Raw[0].Substring(0, 12));
                lock (f) Assert.True(Encoding.UTF8.GetByteCount(f.Raw[75]) <= 8192, "an oversized entry is cut to 8 KB, not refused forever");
                // The loop moves Offset a moment before it clears BehindSince: wait for it (failed once on a slow Windows runner).
                WaitFor(delegate { return fw.BehindSince == 0; }, "caught up", 10);
            }
        }

        [Test]
        public static void NewTargetEndsTheOldSessionWithClose()
        {
            // rsyslog imrelp logs a session that just disappears as "session broken" (tools/relp-interop.sh found it):
            // when the policy moves the export, the idle session to the old collector ends with "close".
            string dir = TestDir.New("relp-move");
            List<string> alerts = new List<string>();
            using (FakeRelp a = new FakeRelp())
            using (FakeRelp b = new FakeRelp())
            {
                string audit = Audit(dir);
                File.WriteAllText(audit, "");
                PolicySiem s = new PolicySiem(); s.Syslog = "relp://127.0.0.1:" + a.Port;
                using (SiemForwarder fw = new SiemForwarder(audit, "default", Path.Combine(dir, "siem.cursor"), delegate { return s; }, delegate (string m) { lock (alerts) alerts.Add(m); }))
                {
                    Append(audit, 1, 3, 0); fw.Wake();
                    WaitFor(delegate { return fw.Offset == new FileInfo(audit).Length; }, "first batch to a", 20);
                    lock (a) Assert.Equal(0, a.Closes, "the session stays open between batches");
                    s = new PolicySiem(); s.Syslog = "relp://127.0.0.1:" + b.Port;
                    Append(audit, 4, 5, 0); fw.Wake();
                    WaitFor(delegate { return fw.Offset == new FileInfo(audit).Length; }, "second batch to b", 20);
                    // The old session's close is sent before the new session opens; its count may land just after the
                    // client stops waiting for the answer (2 s) on a slow runner, so wait for it rather than check at once.
                    WaitFor(delegate { lock (a) return a.Closes == 1; }, "the old collector got close", 10);
                    lock (b) Assert.Equal("4,5", string.Join(",", b.Got), "the new collector got the rest");
                    lock (b) Assert.Equal(0, b.Closes, "the new session is still open");
                }
                lock (b) Assert.Equal(1, b.Closes, "shutdown ends it with close too");
            }
        }

        /// A collector certificate for 127.0.0.1. Loaded through PKCS#12 so Windows SChannel can use its key.
        static X509Certificate2 CollectorCert()
        {
            using (ECDsa k = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                CertificateRequest req = new CertificateRequest("CN=127.0.0.1", k, HashAlgorithmName.SHA256);
                SubjectAlternativeNameBuilder san = new SubjectAlternativeNameBuilder(); san.AddIpAddress(IPAddress.Loopback);
                req.CertificateExtensions.Add(san.Build());
                OidCollection eku = new OidCollection(); eku.Add(new Oid("1.3.6.1.5.5.7.3.1")); req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, false));
                using (X509Certificate2 c = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1)))
                    return X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pkcs12, "t"), "t");
            }
        }

        [Test]
        public static void GeneratedCertificateHasTheRightShape()
        {
            // Vote 13: ECDSA P-256, clientAuth, digitalSignature, not a CA, valid from an hour ago for
            // two years; the key never in the clear on Windows; rotate stages, activate swaps. Vote 15: a random name per
            // certificate, CN=keyway-siem-<8 hex>, never the org id.
            string dir = TestDir.New("siem-cert");
            SiemClientCert st = new SiemClientCert(dir, "acme");
            Assert.True(st.Ensure() && !st.Ensure(), "made once");
            using (X509Certificate2 c = st.Read(false))
            {
                Assert.True(System.Text.RegularExpressions.Regex.IsMatch(c.Subject, "^CN=keyway-siem-[0-9a-f]{8}$") && !c.Subject.Contains("acme"), "a random name, not the org: " + c.Subject);
                Assert.True(c.GetECDsaPublicKey().KeySize == 256, "P-256");
                X509EnhancedKeyUsageExtension eku = c.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single();
                Assert.True(eku.EnhancedKeyUsages.Cast<Oid>().Single().Value == "1.3.6.1.5.5.7.3.2", "clientAuth only");
                Assert.True(c.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages == X509KeyUsageFlags.DigitalSignature, "digitalSignature");
                Assert.False(c.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority, "not a CA");
                Assert.True(c.NotBefore.ToUniversalTime() < DateTime.UtcNow.AddMinutes(-55), "valid from an hour ago (clock skew)");
                Assert.True(Math.Abs((c.NotAfter.ToUniversalTime() - DateTime.UtcNow).TotalDays - SiemClientCert.ValidDays) < 1, "two years");
                Assert.True(SiemClientCert.PermittedPeer(c) == "tls.permittedPeer=[\"SHA1:" + SiemClientCert.Sha1(c) + "\"]" && SiemClientCert.Sha1(c).Length == 59, "SHA1:XX:.. form");
            }
            string key = File.ReadAllText(Path.Combine(dir, "siem-client.key"));
            Assert.False(key.Contains("pkcs8") || key.Contains("PRIVATE"), "the key file is not plain");
            if (!OperatingSystem.IsWindows()) Assert.True(File.GetUnixFileMode(Path.Combine(dir, "siem-client.key")) == (UnixFileMode.UserRead | UnixFileMode.UserWrite), "0600 on Unix");
            using (X509Certificate2 k = st.LoadForTls()) Assert.True(k.HasPrivateKey, "loads with its key");
            string first; using (X509Certificate2 c = st.Read(false)) first = SiemClientCert.Sha1(c);
            st.Rotate();
            using (X509Certificate2 a = st.Read(false)) using (X509Certificate2 n = st.Read(true))
                Assert.True(SiemClientCert.Sha1(a) == first && SiemClientCert.Sha1(n) != first, "rotate stages a second one");
            st.Activate();
            using (X509Certificate2 a = st.Read(false)) Assert.True(SiemClientCert.Sha1(a) != first && !st.HasPending, "activate swaps");
            // An activate that stopped after moving the key (vote 14): loading says to run it again, and that finishes it.
            st.Rotate();
            File.Move(Path.Combine(dir, "siem-client-next.key"), Path.Combine(dir, "siem-client.key"), true);
            Assert.True(Assert.Throws<UserFacingException>(delegate { st.LoadForTls(); }, "half-switched").Hint.Contains("activate` again"), "says to run activate again");
            st.Activate();
            using (X509Certificate2 k = st.LoadForTls()) Assert.True(k.HasPrivateKey && !st.HasPending, "a second activate finishes the switch");
            File.WriteAllText(Path.Combine(dir, "siem-client.key"), "garbage");
            Assert.True(Assert.Throws<UserFacingException>(delegate { st.LoadForTls(); }, "a key that cannot be unlocked").Hint.Contains("rotate"), "and says what to do");
        }

        [Test]
        public static void ClientCertificateGoesToTheCollector()
        {
            // Vote 13 (P4): over a real TLS handshake on this OS (SChannel on Windows, OpenSSL on Linux), relps:// and
            // tls:// show the organization's certificate; after activate the old RELP session ends with close and the
            // next one shows the new certificate.
            string dir = TestDir.New("relps-cert");
            SiemClientCert st = new SiemClientCert(Path.Combine(dir, "org"), "default");
            st.Ensure();
            X509Certificate2 mine = st.LoadForTls(), next = null;
            using (X509Certificate2 server = CollectorCert())
            using (FakeRelp f = new FakeRelp())
            {
                f.Tls = server;
                string audit = Audit(dir);
                File.WriteAllText(audit, "");
                PolicySiem s = new PolicySiem(); s.Syslog = "relps://127.0.0.1:" + f.Port; s.ClientCert = "generated";
                using (SiemForwarder fw = new SiemForwarder(audit, "default", Path.Combine(dir, "siem.cursor"), delegate { return s; }, delegate (string m) { }))
                {
                    fw.CollectorCheck = delegate { return true; };
                    fw.ClientCert = delegate { return mine; };
                    Append(audit, 1, 3, 0); fw.Wake();
                    WaitFor(delegate { return fw.Offset == new FileInfo(audit).Length; }, "relps with a client certificate", 20);
                    lock (f) Assert.Equal(mine.Thumbprint, f.Peers.Single(), "the collector saw our certificate");
                    st.Rotate(); st.Activate();
                    next = st.LoadForTls();
                    fw.ClientCert = delegate { return next; };
                    Append(audit, 4, 5, 0); fw.Wake();
                    WaitFor(delegate { return fw.Offset == new FileInfo(audit).Length; }, "relps with the new certificate", 20);
                    lock (f) Assert.True(f.Closes == 1 && f.Peers.Count == 2 && f.Peers[1] == next.Thumbprint, "old session closed, new one with the new certificate");
                    lock (f) Assert.Equal("1,2,3,4,5", string.Join(",", f.Got), "nothing lost or repeated");
                }

                // tls:// syslog: the same certificate.
                TcpListener l = new TcpListener(IPAddress.Loopback, 0); l.Start();
                string seen = null, got = null;
                Thread t = new Thread(delegate ()
                {
                    try
                    {
                        using (TcpClient c = l.AcceptTcpClient())
                        using (SslStream ssl = new SslStream(c.GetStream(), false, delegate { return true; }))
                        {
                            ssl.AuthenticateAsServer(server, true, SslProtocols.Tls12 | SslProtocols.Tls13, false);
                            seen = ssl.RemoteCertificate == null ? "none" : ssl.RemoteCertificate.GetCertHashString();
                            byte[] b = new byte[4096]; int n = ssl.Read(b, 0, b.Length); got = Encoding.UTF8.GetString(b, 0, n);
                        }
                    }
                    catch (Exception ex) { seen = "error: " + ex.Message; }
                });
                t.IsBackground = true; t.Start();
                string audit2 = Path.Combine(dir, "audit2.jsonl");
                File.WriteAllText(audit2, "");
                PolicySiem s2 = new PolicySiem(); s2.Syslog = "tls://127.0.0.1:" + ((IPEndPoint)l.LocalEndpoint).Port; s2.ClientCert = "generated";
                using (SiemForwarder fw = new SiemForwarder(audit2, "default", Path.Combine(dir, "siem2.cursor"), delegate { return s2; }, delegate (string m) { }))
                {
                    fw.CollectorCheck = delegate { return true; };
                    fw.ClientCert = delegate { return next; };
                    Append(audit2, 1, 1, 0); fw.Wake();
                    Assert.True(t.Join(20000), "the tls:// collector got a batch");
                }
                l.Stop();
                Assert.Equal(next.Thumbprint, seen, "tls:// showed our certificate");
                Assert.True(got != null && got.Contains("<1"), "and the syslog line came over it");
            }
            mine.Dispose(); next.Dispose();
        }

        /// A syslog collector over TCP that serves one connection at a time and records each octet-counted record's seq.
        /// Refuse: a TLS collector that refuses every client certificate. CloseAfterFirst: close each connection after its first read.
        sealed class FakeSyslog : IDisposable
        {
            public readonly int Port; readonly TcpListener l; volatile bool stop;
            public readonly List<int> Got = new List<int>(); public int Conns, Refused, Closes;
            public X509Certificate2 Tls;                     // TLS 1.3 only: the case where a refusal comes after the client's handshake
            public volatile bool Refuse, CloseAfterFirst, Chatter;   // Chatter: send a line the client must ignore
            public FakeSyslog()
            {
                l = new TcpListener(IPAddress.Loopback, 0); l.Start(); Port = ((IPEndPoint)l.LocalEndpoint).Port;
                Thread t = new Thread(delegate ()
                {
                    while (!stop)
                    {
                        TcpClient c; try { c = l.AcceptTcpClient(); } catch (Exception) { return; }
                        try { Serve(c); } catch (Exception) { } finally { c.Close(); lock (this) Closes++; }
                    }
                });
                t.IsBackground = true; t.Start();
            }
            void Serve(TcpClient c)
            {
                lock (this) Conns++;
                Stream s = c.GetStream();
                if (Tls != null)
                {
                    bool refuse = Refuse;
                    SslStream ssl = new SslStream(s, false, delegate { return !refuse; });
                    try { ssl.AuthenticateAsServer(Tls, true, SslProtocols.Tls13, false); }
                    catch (Exception) { lock (this) Refused++; throw; }
                    s = ssl;
                }
                if (Chatter) { byte[] hi = Encoding.ASCII.GetBytes("hello from the collector\n"); s.Write(hi, 0, hi.Length); s.Flush(); }
                byte[] b = new byte[65536]; StringBuilder all = new StringBuilder();
                while (true)
                {
                    int n = s.Read(b, 0, b.Length); if (n <= 0) return;
                    all.Append(Encoding.UTF8.GetString(b, 0, n));
                    while (true)   // RFC 6587 octet counting: "LEN SP MSG"
                    {
                        string t = all.ToString(); int sp = t.IndexOf(' '); if (sp < 0) break;
                        int len = int.Parse(t.Substring(0, sp)); if (Encoding.UTF8.GetByteCount(t.Substring(sp + 1)) < len) break;
                        byte[] rest = Encoding.UTF8.GetBytes(t.Substring(sp + 1));
                        string msg = Encoding.UTF8.GetString(rest, 0, len);
                        lock (this) Got.Add((int)JsonNode.Parse(msg.Substring(msg.IndexOf('{')))["seq"]);
                        all.Clear().Append(Encoding.UTF8.GetString(rest, len, rest.Length - len));
                    }
                    if (CloseAfterFirst) return;
                }
            }
            public void Dispose() { stop = true; l.Stop(); }
        }

        [Test]
        public static void SyslogNeverWritesToACollectorThatRefusedOrClosed()
        {
            // Vote 16 C, found by the rsyslog interop (vote 17): tcp:// and tls:// have no acknowledgement, so a write into a
            // connection the collector had already refused (TLS 1.3 checks our certificate after our side of the handshake)
            // or closed was counted as sent and lost. The forwarder must see the refusal or close first and keep the entries.
            string dir = TestDir.New("syslog-refused");
            SiemClientCert st = new SiemClientCert(Path.Combine(dir, "org"), "default");
            st.Ensure();
            using (X509Certificate2 mine = st.LoadForTls())
            using (X509Certificate2 server = CollectorCert())
            using (FakeSyslog f = new FakeSyslog())
            {
                f.Tls = server; f.Refuse = true;   // TLS 1.3 only: with 1.2 the refusal fails the handshake, and the old code passed too
                string audit = Audit(dir); File.WriteAllText(audit, "");
                PolicySiem s = new PolicySiem(); s.Syslog = "tls://127.0.0.1:" + f.Port; s.ClientCert = "generated";
                using (SiemForwarder fw = new SiemForwarder(audit, "default", Path.Combine(dir, "siem.cursor"), delegate { return s; }, delegate (string m) { }))
                {
                    fw.CollectorCheck = delegate { return true; };
                    fw.ClientCert = delegate { return mine; };
                    Append(audit, 1, 3, 0); fw.Wake();
                    WaitFor(delegate { lock (f) return f.Refused >= 2; }, "two refused sessions", 20);
                    Assert.Equal(0L, fw.Offset, "nothing counted as sent to a collector that refused our certificate");
                    Assert.True(Interlocked.Read(ref fw.Failures) >= 1, "and the refusal is a failure");
                    f.Refuse = false;
                    WaitFor(delegate { return fw.Offset == new FileInfo(audit).Length; }, "delivery once the collector accepts", 20);
                    lock (f) Assert.Equal("1,2,3", string.Join(",", f.Got), "all three arrived, once");
                }
            }

            // tcp:// to a collector that closes each connection after reading the first batch: the next batch goes on a new
            // connection, quietly (counted in reconnects, not as a failure).
            using (FakeSyslog f = new FakeSyslog())
            {
                f.CloseAfterFirst = true;
                string audit = Path.Combine(dir, "audit2.jsonl"); File.WriteAllText(audit, "");
                PolicySiem s = new PolicySiem(); s.Syslog = "tcp://127.0.0.1:" + f.Port;
                using (SiemForwarder fw = new SiemForwarder(audit, "default", Path.Combine(dir, "siem2.cursor"), delegate { return s; }, delegate (string m) { }))
                {
                    for (int round = 0; round < 3; round++)
                    {
                        Append(audit, round * 2 + 1, round * 2 + 2, 0); fw.Wake();
                        int want = round * 2 + 2, closes = round + 1;
                        WaitFor(delegate { lock (f) return f.Got.Count >= want && f.Closes >= closes; }, "round " + round, 20);
                        WaitFor(delegate { return fw.ConnectionEnded; }, "the forwarder saw the close, round " + round, 10);
                    }
                    lock (f) Assert.Equal("1,2,3,4,5,6", string.Join(",", f.Got), "nothing written into a closed connection");
                    lock (f) Assert.True(f.Conns >= 3, "a new connection per batch: " + f.Conns);
                    Assert.Equal(0L, Interlocked.Read(ref fw.Failures), "a collector closing an idle connection is not a failure");
                    Assert.True(Interlocked.Read(ref fw.Reconnects) >= 2, "but it is counted: " + fw.Reconnects);
                }
            }

            // A collector that sends stray bytes, and a connection idle longer than the socket timeout: still one connection,
            // no failure, no reconnect (the pending read is async, so the receive timeout does not apply to it).
            int oldTimeout = SiemForwarder.SyslogTimeoutMs;
            SiemForwarder.SyslogTimeoutMs = 500;
            try
            {
                using (FakeSyslog f = new FakeSyslog())
                {
                    f.Chatter = true;
                    string audit = Path.Combine(dir, "audit3.jsonl"); File.WriteAllText(audit, "");
                    PolicySiem s = new PolicySiem(); s.Syslog = "tcp://127.0.0.1:" + f.Port;
                    using (SiemForwarder fw = new SiemForwarder(audit, "default", Path.Combine(dir, "siem3.cursor"), delegate { return s; }, delegate (string m) { }))
                    {
                        Append(audit, 1, 2, 0); fw.Wake();
                        WaitFor(delegate { lock (f) return f.Got.Count >= 2; }, "first batch past the stray bytes", 20);
                        Thread.Sleep(1500);   // three times the receive timeout, idle
                        Append(audit, 3, 4, 0); fw.Wake();
                        WaitFor(delegate { lock (f) return f.Got.Count >= 4; }, "second batch after idling", 20);
                        lock (f) Assert.Equal("1,2,3,4", string.Join(",", f.Got), "all four");
                        lock (f) Assert.Equal(1, f.Conns, "one connection");
                        Assert.Equal(0L, Interlocked.Read(ref fw.Failures), "no failure");
                        Assert.Equal(0L, Interlocked.Read(ref fw.Reconnects), "no reconnect");
                    }
                }
            }
            finally { SiemForwarder.SyslogTimeoutMs = oldTimeout; }
        }

        sealed class SlowStop : IDisposable
        {
            readonly int ms; readonly bool fail; public volatile bool Done;
            public SlowStop(int ms, bool fail) { this.ms = ms; this.fail = fail; }
            public void Dispose() { Thread.Sleep(ms); if (fail) throw new IOException("collector gone"); Done = true; }
        }

        [Test]
        public static void ShutdownStopsExportsSideBySide()
        {
            // Vote 12 (P4): server shutdown waits for the slowest tenant, not the sum, within one deadline, and one
            // tenant that throws does not hold up the others.
            SlowStop a = new SlowStop(1200, false), b = new SlowStop(1200, false), c = new SlowStop(100, true), d = new SlowStop(8000, false);
            var w = System.Diagnostics.Stopwatch.StartNew();
            int late = SiemForwarder.DisposeSideBySide(new List<IDisposable> { a, b, c }, 5000);
            Assert.Equal(0, late, "all three finished");
            Assert.True(a.Done && b.Done, "both slow ones closed");
            Assert.True(w.ElapsedMilliseconds < 2300, "side by side, not one after another: " + w.ElapsedMilliseconds + " ms");
            w.Restart();
            late = SiemForwarder.DisposeSideBySide(new List<IDisposable> { new SlowStop(200, false), d }, 1500);
            Assert.Equal(1, late, "the stuck one is reported");
            Assert.True(w.ElapsedMilliseconds < 2500, "the deadline holds: " + w.ElapsedMilliseconds + " ms");
        }

        [Test]
        public static void RefusedMessageHoldsTheCursorAndAlerts()
        {
            string dir = TestDir.New("relp2");
            List<string> alerts = new List<string>(), trouble = new List<string>();
            using (FakeRelp f = new FakeRelp())
            using (SiemForwarder fw = Forwarder(f, dir, alerts, trouble))
            {
                bool refuse = true;
                f.Answer = delegate (int seq) { return seq == 10 && refuse ? "500 cannot store" : "200 OK"; };
                Append(Audit(dir), 1, 20, 0);
                long nine = 0;
                using (StreamReader r = new StreamReader(Audit(dir))) for (int i = 0; i < 9; i++) nine += Encoding.UTF8.GetByteCount(r.ReadLine()) + 1;
                fw.Wake();
                WaitFor(delegate { lock (trouble) return trouble.Contains("siem.poison"); }, "poison alert after 3 refusals", 30);
                Assert.Equal(nine, fw.Offset, "the cursor stops right before the refused entry (acknowledged prefix only)");
                lock (alerts) Assert.True(alerts.Any(a => a.Contains("stuck")), "the operator is alerted");
                Assert.True(fw.BehindSince > 0, "and the lag is visible");
                refuse = false;
                WaitFor(delegate { return fw.Offset == new FileInfo(Audit(dir)).Length; }, "export resumes", 40);
                lock (f) Assert.True(Enumerable.Range(1, 20).All(i => f.Got.Contains(i)), "every entry delivered at least once");
            }
        }

        [Test]
        public static void SilentServerCloseDropAndReorder()
        {
            int oldRsp = SiemForwarder.RelpRspTimeoutMs;
            SiemForwarder.RelpRspTimeoutMs = 700;
            try
            {
                string dir = TestDir.New("relp3");
                List<string> alerts = new List<string>(), trouble = new List<string>();
                using (FakeRelp f = new FakeRelp())
                using (SiemForwarder fw = Forwarder(f, dir, alerts, trouble))
                {
                    bool silent = true;
                    f.Answer = delegate (int seq) { return silent ? null : "200 OK"; };
                    Append(Audit(dir), 1, 10, 0);
                    fw.Wake();
                    WaitFor(delegate { return fw.Failures > 0; }, "a silent collector times out", 10);
                    Assert.Equal(0L, fw.Offset, "nothing acknowledged, nothing skipped");
                    silent = false;
                    WaitFor(delegate { return fw.Offset == new FileInfo(Audit(dir)).Length; }, "delivered after the collector answers", 30);

                    f.ServerCloseAfter = 3;
                    Append(Audit(dir), 11, 20, 0); fw.Wake();
                    WaitFor(delegate { return fw.Offset == new FileInfo(Audit(dir)).Length; }, "delivered across a serverclose", 30);
                    f.DropAfter = 2;
                    Append(Audit(dir), 21, 30, 0); fw.Wake();
                    WaitFor(delegate { return fw.Offset == new FileInfo(Audit(dir)).Length; }, "delivered across a dropped connection", 30);
                    f.SwapFirstPair = true;
                    Append(Audit(dir), 31, 40, 0); fw.Wake();
                    WaitFor(delegate { return fw.Offset == new FileInfo(Audit(dir)).Length; }, "delivered after an out-of-order answer", 30);
                    lock (f) Assert.True(Enumerable.Range(1, 40).All(i => f.Got.Contains(i)), "at-least-once: every entry acknowledged");
                    Assert.True(f.Opens >= 4, "each problem ended the session and a new one was opened: " + f.Opens);
                }
            }
            finally { SiemForwarder.RelpRspTimeoutMs = oldRsp; }
        }
    }
}
