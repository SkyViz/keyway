// SPDX-License-Identifier: Apache-2.0
// `keyway up`: a local proxy that reaches every resource you may use by name, with no driver and no admin rights
// (panel decision A1, rounds 1-2; local auth = R3 option c).
//
//   - listens on 127.0.0.1 and ::1 only; answers SOCKS5 (CONNECT), HTTP CONNECT and GET /proxy.pac, nothing else
//     (no absolute-URI forwarding, so it can never be used as an open web proxy)
//   - names: NAME.keyway or a bare NAME that is one of your resources. IP:port only inside one of your subnet (cidr)
//     resources (T1). Unknown names and other IPs are refused, never dialled directly: nothing leaves except through Keyway.
//   - every proxied connection is one KWP/1 session opened through `open` (policy, MFA, approval, ticket, audit)
//   - local auth (fail closed): other users on the same machine must not use your Keyway identity.
//       owner  (Windows, Linux) the OS says which user owns the connecting socket (exact 4-tuple); only yours pass
//       secret (other systems)  SOCKS5 username/password or Proxy-Authorization Basic with a per-user secret file (0600)
//       any lookup error, missing PID, access denied or unreadable secret = refused, with the reason
//       --no-local-auth is never the default and warns on every start
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;

namespace Keyway.Node
{
    public enum OwnerResult { SameUser, OtherUser, Unknown }

    /// Decides whether the process at the other end of a loopback connection runs as the same user as this one.
    public interface ILocalOwnerCheck
    {
        string Name { get; }
        OwnerResult Check(IPEndPoint client, IPEndPoint server, out string detail);
    }

    public static class OwnerChecks
    {
        /// The owner check for this OS, or null if there is none (then the secret mode is used).
        public static ILocalOwnerCheck ForThisOs()
        {
            if (OperatingSystem.IsWindows()) return new WindowsOwnerCheck();
            if (OperatingSystem.IsLinux() && File.Exists("/proc/net/tcp")) return new LinuxOwnerCheck();
            return null;
        }
    }

    /// Windows: GetExtendedTcpTable gives the PID that owns the client's socket; its token gives the user SID.
    public sealed class WindowsOwnerCheck : ILocalOwnerCheck
    {
        public string Name { get { return "owner check (Windows TCP table + process token)"; } }

        [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int af, int tableClass, uint reserved);
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(int access, bool inherit, int pid);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, int access, out IntPtr token);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

        const int TCP_TABLE_OWNER_PID_ALL = 5, AF_INET = 2, AF_INET6 = 23;

        public OwnerResult Check(IPEndPoint client, IPEndPoint server, out string detail)
        {
            detail = null;
            if (!OperatingSystem.IsWindows()) { detail = "not Windows"; return OwnerResult.Unknown; }
            int pid;
            try { pid = FindPid(client, server); }
            catch (Exception e) { detail = "TCP table lookup failed: " + e.Message; return OwnerResult.Unknown; }
            if (pid < 0) { detail = "no socket owner found for " + client + " -> " + server; return OwnerResult.Unknown; }
            if (pid == Environment.ProcessId) return OwnerResult.SameUser;
            if (pid == 0) { detail = "the socket has no owning process"; return OwnerResult.Unknown; }
            IntPtr proc = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
            if (proc == IntPtr.Zero) { detail = "cannot open process " + pid + " (error " + Marshal.GetLastWin32Error() + ")"; return OwnerResult.Unknown; }
            try
            {
                IntPtr tok;
                if (!OpenProcessToken(proc, 0x0008 /* TOKEN_QUERY */, out tok)) { detail = "cannot read the token of process " + pid + " (error " + Marshal.GetLastWin32Error() + ")"; return OwnerResult.Unknown; }
                try
                {
                    using (System.Security.Principal.WindowsIdentity them = new System.Security.Principal.WindowsIdentity(tok))
                    using (System.Security.Principal.WindowsIdentity me = System.Security.Principal.WindowsIdentity.GetCurrent())
                    {
                        if (them.User != null && me.User != null && them.User.Equals(me.User)) return OwnerResult.SameUser;
                        detail = "process " + pid + " runs as another user (" + (them.User == null ? "?" : them.User.Value) + ")";
                        return OwnerResult.OtherUser;
                    }
                }
                finally { CloseHandle(tok); }
            }
            catch (Exception e) { detail = "token check failed: " + e.Message; return OwnerResult.Unknown; }
            finally { CloseHandle(proc); }
        }

        static int Port(uint p) { return (int)(((p & 0xff) << 8) | ((p >> 8) & 0xff)); }

        /// The PID owning the socket whose local end is `client` and remote end is `server` (exact 4-tuple), or -1.
        static int FindPid(IPEndPoint client, IPEndPoint server)
        {
            bool v6 = client.AddressFamily == AddressFamily.InterNetworkV6;
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, v6 ? AF_INET6 : AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            for (int attempt = 0; attempt < 3; attempt++)
            {
                size += 4096;
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    uint rc = GetExtendedTcpTable(buf, ref size, false, v6 ? AF_INET6 : AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
                    if (rc == 122) continue;   // ERROR_INSUFFICIENT_BUFFER: the table grew, try again
                    if (rc != 0) throw new IOException("GetExtendedTcpTable error " + rc);
                    int n = Marshal.ReadInt32(buf);
                    byte[] raw = new byte[size];
                    Marshal.Copy(buf, raw, 0, size);
                    int rowSize = v6 ? 56 : 24;
                    for (int i = 0; i < n; i++)
                    {
                        int o = 4 + i * rowSize;
                        IPAddress la, ra; int lp, rp, pid;
                        if (v6)
                        {
                            la = new IPAddress(Bin.Slice(raw, o, 16)); lp = Port(BitConverter.ToUInt32(raw, o + 20));
                            ra = new IPAddress(Bin.Slice(raw, o + 24, 16)); rp = Port(BitConverter.ToUInt32(raw, o + 44));
                            pid = BitConverter.ToInt32(raw, o + 52);
                        }
                        else
                        {
                            la = new IPAddress(Bin.Slice(raw, o + 4, 4)); lp = Port(BitConverter.ToUInt32(raw, o + 8));
                            ra = new IPAddress(Bin.Slice(raw, o + 12, 4)); rp = Port(BitConverter.ToUInt32(raw, o + 16));
                            pid = BitConverter.ToInt32(raw, o + 20);
                        }
                        if (lp == client.Port && rp == server.Port && la.Equals(client.Address) && ra.Equals(server.Address)) return pid;
                    }
                    return -1;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            throw new IOException("the TCP table kept growing");
        }
    }

    /// Linux: /proc/net/tcp and tcp6 list each socket with its owner uid; compare with our effective uid.
    /// Both tables are searched whatever the address family the listener sees: a dual-stack (AF_INET6) socket that
    /// connects to 127.0.0.1 is listed in tcp6 as ::ffff:127.0.0.1 (.NET's `new TcpClient()` makes exactly that, and
    /// so do many other programs). Searching tcp alone refused every such client as "no socket owner found".
    /// Runs against real sockets in the CI ubuntu job (LocalProxyTests.LinuxOwnerCheckSeesOurOwnSockets).
    public sealed class LinuxOwnerCheck : ILocalOwnerCheck
    {
        public string Name { get { return "owner check (Linux /proc/net/tcp uid)"; } }
        public Func<string, string> ReadFile = File.ReadAllText;

        public OwnerResult Check(IPEndPoint client, IPEndPoint server, out string detail)
        {
            detail = null;
            try
            {
                long me = EffectiveUid(ReadFile("/proc/self/status"));
                long uid = -1;
                foreach (string path in new string[] { "/proc/net/tcp", "/proc/net/tcp6" })
                {
                    string table;
                    try { table = ReadFile(path); }
                    catch (FileNotFoundException) { continue; }   // a kernel without IPv6 has no tcp6
                    uid = FindUid(table, client, server);
                    if (uid >= 0) break;
                }
                if (uid < 0) { detail = "no socket owner found for " + client + " -> " + server; return OwnerResult.Unknown; }
                if (uid == me) return OwnerResult.SameUser;
                detail = "the connection belongs to uid " + uid;
                return OwnerResult.OtherUser;
            }
            catch (Exception e) { detail = "/proc lookup failed: " + e.Message; return OwnerResult.Unknown; }
        }

        public static long EffectiveUid(string status)
        {
            foreach (string line in status.Split('\n'))
                if (line.StartsWith("Uid:"))
                {
                    string[] f = line.Substring(4).Split(new char[] { '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries);
                    return long.Parse(f[1]);
                }
            throw new IOException("no Uid line");
        }

        static IPAddress ProcAddr(string hex)
        {
            byte[] b = new byte[hex.Length / 2];
            for (int w = 0; w < hex.Length / 8; w++)
            {
                byte[] word = BitConverter.GetBytes(Convert.ToUInt32(hex.Substring(w * 8, 8), 16));
                Buffer.BlockCopy(word, 0, b, w * 4, 4);
            }
            return new IPAddress(b);
        }

        static bool Same(IPAddress a, IPAddress b)
        {
            if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
            if (b.IsIPv4MappedToIPv6) b = b.MapToIPv4();
            return a.Equals(b);
        }

        /// Finds the socket with local = client and remote = server; returns its uid, or -1.
        public static long FindUid(string table, IPEndPoint client, IPEndPoint server)
        {
            foreach (string line in table.Split('\n').Skip(1))
            {
                string[] f = line.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (f.Length < 8) continue;
                string[] l = f[1].Split(':'), r = f[2].Split(':');
                if (Convert.ToInt32(l[1], 16) != client.Port || Convert.ToInt32(r[1], 16) != server.Port) continue;
                if (!Same(ProcAddr(l[0]), client.Address) || !Same(ProcAddr(r[0]), server.Address)) continue;
                return long.Parse(f[7]);
            }
            return -1;
        }
    }

    public sealed class LocalProxy : IDisposable
    {
        public const string SecretUser = "keyway";
        readonly Client client;
        readonly List<TcpListener> listeners = new List<TcpListener>();
        readonly ILocalOwnerCheck owner;
        readonly string secret;        // secret mode only
        readonly bool noAuth;
        readonly Action<string> log;
        readonly object namesLock = new object();
        HashSet<string> names = new HashSet<string>();
        List<string[]> subnets = new List<string[]>();   // T1: { resource, cidr, ports }
        long namesAt = -1000000;
        volatile bool stop;

        public int Port { get; private set; }
        /// "owner", "secret" or "none" (shown by `keyway status`).
        public string Mode { get { return noAuth ? "none" : owner != null ? "owner" : "secret"; } }
        public string ModeDescription { get { return noAuth ? "NONE (--no-local-auth): any local user can use your Keyway identity" : owner != null ? owner.Name : "per-user secret (" + SecretUser + " / secret file)"; } }
        public long Accepted, Refused;

        /// owner: the owner check (null = secret mode). secret: the secret (secret mode). noAuth: --no-local-auth.
        public LocalProxy(Client client, int port, ILocalOwnerCheck owner, string secret, bool noAuth, Action<string> log)
        {
            this.client = client; this.owner = owner; this.secret = secret; this.noAuth = noAuth; this.log = log ?? delegate { };
            if (!noAuth && owner == null && string.IsNullOrEmpty(secret))
                throw new UserFacingException("The local proxy has no way to tell you apart from other users on this machine, so it will not start.",
                    "The secret file is missing or unreadable. Run `keyway up` again to create it, or check its permissions.");
            TcpListener v4 = new TcpListener(IPAddress.Loopback, port);
            v4.Start();
            listeners.Add(v4);
            Port = ((IPEndPoint)v4.LocalEndpoint).Port;
            try { TcpListener v6 = new TcpListener(IPAddress.IPv6Loopback, Port); v6.Start(); listeners.Add(v6); }
            catch (Exception e) { Log.Debug("no ::1 listener: " + e.Message); }
            if (noAuth) this.log("WARNING: --no-local-auth: every local user and program can use your Keyway access through port " + Port + ".");
            foreach (TcpListener l in listeners)
            {
                TcpListener ll = l;
                Thread t = new Thread(delegate () { Loop(ll); }); t.IsBackground = true; t.Name = "kw-up"; t.Start();
            }
        }

        /// The per-user secret for secret mode: created once (0600 from creation on Unix, user-only ACL on Windows).
        public static string LoadOrCreateSecret(string home)
        {
            string f = Path.Combine(home, "proxy.secret");
            if (!File.Exists(f)) Files.WriteAtomic(f, Bin.Utf8(Bin.B64Url(Bin.Random(32)) + "\n"));
            string s = File.ReadAllText(f).Trim();
            if (s.Length < 32) throw new UserFacingException("The proxy secret in " + f + " is damaged.", "Delete the file and run `keyway up` again.");
            return s;
        }

        void Loop(TcpListener l)
        {
            while (!stop)
            {
                TcpClient c;
                try { c = l.AcceptTcpClient(); } catch (Exception) { if (stop) return; continue; }
                ThreadPool.QueueUserWorkItem(delegate { Handle(c); });
            }
        }

        string Refuse(string why) { Interlocked.Increment(ref Refused); log("refused: " + why); return why; }

        void Handle(TcpClient c)
        {
            Stream s = null;
            try
            {
                c.NoDelay = true;
                c.ReceiveTimeout = 15000;
                s = c.GetStream();
                IPEndPoint remote = (IPEndPoint)c.Client.RemoteEndPoint, local = (IPEndPoint)c.Client.LocalEndPoint;
                string ownerRefusal = null;
                if (!IPAddress.IsLoopback(remote.Address)) ownerRefusal = "not a loopback connection";
                else if (!noAuth && owner != null)
                {
                    string detail;
                    OwnerResult r = owner.Check(remote, local, out detail);
                    if (r == OwnerResult.OtherUser) ownerRefusal = "another user's program tried to use your Keyway access (" + detail + ")";
                    else if (r == OwnerResult.Unknown) ownerRefusal = "could not confirm the connecting program is yours (" + detail + "), so it was refused";
                }
                int first = s.ReadByte();
                if (first == 5) Socks(c, s, ownerRefusal);
                else if (first == 'C' || first == 'G') Http(c, s, (char)first, ownerRefusal, local.Port);
                else { Refuse("unknown protocol (first byte " + first + "); only SOCKS5, HTTP CONNECT and GET /proxy.pac are served"); c.Close(); }
            }
            catch (Exception e) { log("error: " + e.Message); try { c.Close(); } catch (Exception) { } }
        }

        // ------------------------------------------------------------------ name -> resource

        /// Maps NAME.keyway or a bare NAME to a resource you can see; anything else is refused (never dialled directly).
        public string Resolve(string host, out string why)
        {
            why = null;
            string h = (host ?? "").Trim().TrimEnd('.').ToLowerInvariant();
            if (h.EndsWith(".keyway")) h = h.Substring(0, h.Length - 7);
            if (h.EndsWith(".share"))   // A4: NAME.USER.share.keyway -> share:USER/NAME (the server checks policy)
            {
                string u = h.Substring(0, h.Length - 6); int d = u.LastIndexOf('.');
                if (d > 0 && d < u.Length - 1) return "share:" + u.Substring(d + 1) + "/" + u.Substring(0, d);
                why = host + " is not NAME.USER.share.keyway"; return null;
            }
            IPAddress ip;
            if (IPAddress.TryParse(h.Trim('[', ']'), out ip)) { why = host + " is an IP address; it is reachable only inside one of your subnet resources"; return null; }
            if (h.Length == 0 || h.Contains(".")) { why = host + " is not a Keyway resource; `keyway up` never connects anywhere except through Keyway"; return null; }
            if (Known(h, false) || Known(h, true)) return h;
            why = "no resource named '" + h + "' (run `keyway ls` to see yours)";
            return null;
        }

        bool Known(string name, bool refresh)
        {
            long now = Environment.TickCount64;
            lock (namesLock)
            {
                if (!refresh && names.Contains(name)) return true;
                if (!refresh && now - namesAt < 60000) return names.Contains(name);
                if (refresh && now - namesAt < 5000) return names.Contains(name);
            }
            HashSet<string> fresh = new HashSet<string>();
            List<string[]> nets = new List<string[]>();
            foreach (JsonNode n in (JsonArray)client.Call("ls", null))
            {
                string r = ((string)n["resource"]).ToLowerInvariant();
                if (n["cidr"] != null) nets.Add(new string[] { r, (string)n["cidr"], (string)n["ports"] });
                else fresh.Add(r);   // subnet resources are reached by IP, not by name
            }
            lock (namesLock) { names = fresh; subnets = nets; namesAt = now; return names.Contains(name); }
        }

        /// T1: the subnet resource of yours that covers ip:port, or null with the reason.
        public string ResolveIp(IPAddress ip, int port, out string why)
        {
            why = null;
            ip = Cidr.Normalize(ip);
            for (int pass = 0; pass < 2; pass++)
            {
                if (pass == 1) Known("", true);
                List<string[]> nets; lock (namesLock) nets = subnets;
                bool ambiguous;
                string best = PickSubnet(nets, ip, port, out ambiguous);
                if (ambiguous) { why = Cidr.Format(ip, port) + " matches more than one subnet resource with the same prefix (overlapping sites?); ask your admin to make them distinct"; return null; }
                if (best != null) return best;
            }
            why = "no subnet resource of yours covers " + Cidr.Format(ip, port) + " (run `keyway ls`); `keyway up` never connects anywhere except through Keyway";
            return null;
        }

        /// Longest prefix wins; two resources with the same longest prefix (e.g. overlapping sites) are ambiguous: none.
        public static string PickSubnet(IEnumerable<string[]> nets, IPAddress ip, int port, out bool ambiguous)
        {
            string best = null; int bestLen = -1; ambiguous = false;
            ip = Cidr.Normalize(ip);
            foreach (string[] s in nets)
            {
                IPNetwork net;
                if (!Cidr.TryNetwork(s[1], out net) || !net.Contains(ip) || !Cidr.PortIn(s[2], port)) continue;
                if (net.PrefixLength > bestLen) { best = s[0]; bestLen = net.PrefixLength; ambiguous = false; }
                else if (net.PrefixLength == bestLen) ambiguous = true;
            }
            return ambiguous ? null : best;
        }

        /// A6: when set, destinations that are not Keyway names (and not inside your subnets) leave through this exit
        /// node instead of being refused. Name resolution and the private-address check happen at the exit.
        public string ExitNode;

        bool UseExit(string host, ref string res, ref string target, IPAddress ip, int port)
        {
            if (res != null || ExitNode == null) return false;
            if (host != null && host.Trim().TrimEnd('.').ToLowerInvariant().EndsWith(".keyway")) return false;
            res = "exit:" + ExitNode;
            target = ip != null ? Cidr.Format(ip, port) : host + ":" + port;
            return true;
        }

        public List<string> Names() { Known("", true); lock (namesLock) return names.OrderBy(x => x).ToList(); }

        /// Opens one Keyway session (policy, MFA, ticket, audit) and pipes it to the local connection.
        void Tunnel(string resource, string target, Stream local, Action ok, Action<string, bool> fail)
        {
            Stream remote;
            string route; JsonObject info;
            try { remote = client.Connect(resource, target, out route, out info); }
            catch (UserFacingException e) { fail(Refuse(resource + ": " + e.Message), true); return; }
            catch (Exception e) { fail(Refuse(resource + ": " + e.Message), false); return; }
            Interlocked.Increment(ref Accepted);
            log(resource + (target == null ? "" : " " + target) + " via " + route);
            ok();
            Pipe.Run(local, remote, null);
        }

        // ------------------------------------------------------------------ SOCKS5 (RFC 1928, RFC 1929)

        static byte[] Need(Stream s, int n)
        {
            byte[] b = new byte[n]; int got = 0;
            while (got < n) { int r = s.Read(b, got, n - got); if (r <= 0) throw new EndOfStreamException(); got += r; }
            return b;
        }

        static void SocksReply(Stream s, byte code)
        {
            byte[] r = { 5, code, 0, 1, 0, 0, 0, 0, 0, 0 };
            s.Write(r, 0, r.Length); s.Flush();
        }

        void Socks(TcpClient c, Stream s, string ownerRefusal)
        {
            int nm = Need(s, 1)[0];
            byte[] methods = Need(s, nm);
            bool secretMode = !noAuth && owner == null;
            byte want = secretMode ? (byte)2 : (byte)0;
            if (Array.IndexOf(methods, want) < 0)
            {
                s.Write(new byte[] { 5, 0xff }, 0, 2);
                Refuse(secretMode ? "SOCKS5 client did not offer username/password; this proxy needs the user '" + SecretUser + "' and the secret" : "SOCKS5 client offered no usable method");
                c.Close(); return;
            }
            s.Write(new byte[] { 5, want }, 0, 2); s.Flush();
            if (secretMode)
            {
                byte[] v = Need(s, 2); byte[] user = Need(s, v[1]); int pl = Need(s, 1)[0]; byte[] pass = Need(s, pl);
                bool good = Bin.Str(user) == SecretUser && CryptographicOperations.FixedTimeEquals(pass, Bin.Utf8(secret));
                s.Write(new byte[] { 1, (byte)(good ? 0 : 1) }, 0, 2); s.Flush();
                if (!good) { Refuse("wrong SOCKS5 username or secret"); c.Close(); return; }
            }
            byte[] req = Need(s, 4);
            string host = null; IPAddress ip = null;
            if (req[3] == 3) host = Bin.Str(Need(s, Need(s, 1)[0]));
            else if (req[3] == 1) ip = new IPAddress(Need(s, 4));
            else if (req[3] == 4) ip = new IPAddress(Need(s, 16));
            byte[] pb = Need(s, 2);
            int port = pb[0] * 256 + pb[1];   // named resources use their own address and port; subnet resources use this one
            if (ownerRefusal != null) { SocksReply(s, 2); Refuse(ownerRefusal); c.Close(); return; }
            if (req[1] != 1) { SocksReply(s, 7); Refuse("only SOCKS5 CONNECT is supported"); c.Close(); return; }
            if (host == null && ip == null) { SocksReply(s, 8); Refuse("unsupported SOCKS5 address type"); c.Close(); return; }
            IPAddress literal;
            if (host != null && IPAddress.TryParse(host.Trim('[', ']'), out literal)) { ip = literal; host = null; }
            string why, target = null;
            string res = ip != null ? ResolveIp(ip, port, out why) : Resolve(host, out why);
            if (ip != null) target = Cidr.Format(ip, port);
            UseExit(host, ref res, ref target, ip, port);
            if (res == null) { SocksReply(s, 2); Refuse(why); c.Close(); return; }
            c.ReceiveTimeout = 0;
            Tunnel(res, target, s, delegate { SocksReply(s, 0); },
                delegate (string reason, bool policy) { try { SocksReply(s, (byte)(policy ? 2 : 5)); } catch (Exception) { } c.Close(); });
        }

        // ------------------------------------------------------------------ HTTP CONNECT and the PAC file

        static string ReadHead(Stream s, char first)
        {
            StringBuilder b = new StringBuilder(); b.Append(first);
            while (b.Length < 8192)
            {
                int x = s.ReadByte();
                if (x < 0) throw new EndOfStreamException();
                b.Append((char)x);
                if (b.Length >= 4 && b[b.Length - 1] == '\n' && b.ToString().EndsWith("\r\n\r\n")) return b.ToString();
            }
            throw new ProtocolException("request header too large");
        }

        static void HttpReply(Stream s, string status, string body, string extra)
        {
            byte[] bb = Bin.Utf8(body ?? "");
            string head = "HTTP/1.1 " + status + "\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: " + bb.Length + "\r\n" + (extra ?? "") + "\r\n";
            byte[] hb = Bin.Utf8(head);
            s.Write(hb, 0, hb.Length); s.Write(bb, 0, bb.Length); s.Flush();
        }

        static string Header(string[] lines, string name)
        {
            foreach (string l in lines.Skip(1))
            {
                int i = l.IndexOf(':');
                if (i > 0 && string.Equals(l.Substring(0, i).Trim(), name, StringComparison.OrdinalIgnoreCase)) return l.Substring(i + 1).Trim();
            }
            return null;
        }

        bool SecretOk(string proxyAuth)
        {
            if (proxyAuth == null || !proxyAuth.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase)) return false;
            try
            {
                byte[] got = Convert.FromBase64String(proxyAuth.Substring(6).Trim());
                return CryptographicOperations.FixedTimeEquals(got, Bin.Utf8(SecretUser + ":" + secret));
            }
            catch (FormatException) { return false; }
        }

        void Http(TcpClient c, Stream s, char first, string ownerRefusal, int port)
        {
            string head = ReadHead(s, first);
            string[] lines = head.Split(new string[] { "\r\n" }, StringSplitOptions.None);
            string[] rl = lines[0].Split(' ');
            if (rl.Length != 3) { HttpReply(s, "400 Bad Request", "bad request line\n", null); c.Close(); return; }
            if (ownerRefusal != null) { HttpReply(s, "403 Forbidden", "Keyway: " + Refuse(ownerRefusal) + "\n", null); c.Close(); return; }
            bool secretMode = !noAuth && owner == null;
            if (rl[0] == "GET")
            {
                string path = rl[1];
                if (!(path == "/proxy.pac" || path.StartsWith("/proxy.pac?")))
                {
                    HttpReply(s, "404 Not Found", "Keyway serves only /proxy.pac here; it is not a web proxy for absolute URLs.\n", null);
                    Refuse("GET " + path + " (only /proxy.pac is served)"); c.Close(); return;
                }
                // DNS rebinding: a web page must not be able to read this through a name that points at 127.0.0.1.
                string hostHdr = (Header(lines, "Host") ?? "").ToLowerInvariant();
                if (hostHdr != "127.0.0.1:" + port && hostHdr != "localhost:" + port && hostHdr != "[::1]:" + port)
                {
                    HttpReply(s, "403 Forbidden", "Keyway: wrong Host header\n", null); Refuse("PAC request with Host '" + hostHdr + "'"); c.Close(); return;
                }
                if (secretMode)
                {
                    int q = path.IndexOf("?k=");
                    string k = q < 0 ? "" : Uri.UnescapeDataString(path.Substring(q + 3));
                    if (!CryptographicOperations.FixedTimeEquals(Bin.Utf8(k), Bin.Utf8(secret))) { HttpReply(s, "403 Forbidden", "Keyway: add ?k=SECRET (from proxy.secret)\n", null); Refuse("PAC without the secret"); c.Close(); return; }
                }
                string pac = Pac(Names(), port);
                byte[] pb = Bin.Utf8(pac);
                byte[] hb = Bin.Utf8("HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: " + pb.Length + "\r\n\r\n");
                s.Write(hb, 0, hb.Length); s.Write(pb, 0, pb.Length); s.Flush();
                c.Close();
                return;
            }
            if (rl[0] != "CONNECT") { HttpReply(s, "405 Method Not Allowed", "Keyway answers CONNECT and GET /proxy.pac only.\n", null); Refuse(rl[0] + " request"); c.Close(); return; }
            if (secretMode && !SecretOk(Header(lines, "Proxy-Authorization")))
            {
                HttpReply(s, "407 Proxy Authentication Required", "Keyway: user '" + SecretUser + "' and the secret from proxy.secret are required.\n", "Proxy-Authenticate: Basic realm=\"keyway\"\r\n");
                Refuse("HTTP CONNECT without valid proxy credentials"); c.Close(); return;
            }
            string authority = rl[1];
            int colon = authority.LastIndexOf(':');
            string host = colon > 0 ? authority.Substring(0, colon) : authority;
            string why, target = null, res;
            IPAddress cip; int cport;
            if (Cidr.TryTarget(authority, out cip, out cport)) { res = ResolveIp(cip, cport, out why); target = Cidr.Format(cip, cport); }
            else res = Resolve(host, out why);
            if (res == null) { int ep = 0; if (colon > 0) int.TryParse(authority.Substring(colon + 1), out ep); if (ep > 0) UseExit(cip == null ? host : null, ref res, ref target, cip, ep); }
            if (res == null) { HttpReply(s, "403 Forbidden", "Keyway: " + Refuse(why) + "\n", null); c.Close(); return; }
            c.ReceiveTimeout = 0;
            Tunnel(res, target, s, delegate { byte[] ok = Bin.Utf8("HTTP/1.1 200 Connection established\r\n\r\n"); s.Write(ok, 0, ok.Length); s.Flush(); },
                delegate (string reason, bool policy) { try { HttpReply(s, policy ? "403 Forbidden" : "502 Bad Gateway", "Keyway: " + reason + "\n", null); } catch (Exception) { } c.Close(); });
        }

        /// PAC: Keyway names go to this proxy (HTTPS through CONNECT, everything else through SOCKS5); all else DIRECT.
        public static string Pac(IEnumerable<string> names, int port)
        {
            StringBuilder b = new StringBuilder();
            b.Append("// Generated by keyway up. Only Keyway resource names use the proxy; everything else is DIRECT.\n");
            b.Append("function FindProxyForURL(url, host) {\n  host = host.toLowerCase();\n  var names = {");
            bool firstName = true;
            foreach (string n in names) { b.Append(firstName ? "" : ",").Append("\"").Append(n.Replace("\\", "").Replace("\"", "")).Append("\":1"); firstName = false; }
            b.Append("};\n  if (dnsDomainIs(host, \".keyway\") || names.hasOwnProperty(host)) {\n");
            b.Append("    if (url.substring(0, 6) == \"https:\") return \"PROXY 127.0.0.1:" + port + "\";\n");
            b.Append("    return \"SOCKS5 127.0.0.1:" + port + "\";\n  }\n  return \"DIRECT\";\n}\n");
            return b.ToString();
        }

        public void Dispose()
        {
            stop = true;
            foreach (TcpListener l in listeners) { try { l.Stop(); } catch (Exception) { } }
        }
    }
}
