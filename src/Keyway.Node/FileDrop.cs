// SPDX-License-Identifier: Apache-2.0
// A14 file sending (`keyway send FILE --to USER`, `keyway receive`). The receiver shares "inbox" on its own device;
// the sender opens share:USER/inbox, so the bytes travel device to device inside KWP/1 (post-quantum hybrid,
// experimental, unaudited): through the relay as ciphertext, never stored on the server. Who may send to whom is
// policy (to: ["share:*/inbox"] or "share:bob/inbox"); every transfer is a normal audited session. The sender's
// name comes from the receiver's own connector (from the signed ticket), not from the sender.
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;

namespace Keyway.Node
{
    public sealed class FileInbox : IDisposable
    {
        public const string ShareName = "inbox";
        readonly TcpListener l;
        readonly string dir;
        readonly long maxBytes;
        readonly Action<string> log;
        volatile bool stop;
        public int Port { get; private set; }

        public FileInbox(string dir, long maxBytes, Action<string> log)
        {
            this.dir = dir; this.maxBytes = maxBytes; this.log = log ?? delegate (string m) { };
            Directory.CreateDirectory(dir);
            l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            Port = ((IPEndPoint)l.LocalEndpoint).Port;
            Thread t = new Thread(Loop); t.IsBackground = true; t.Start();
        }

        public static string SafeName(string name)
        {
            string n = Path.GetFileName((name ?? "").Replace('\\', '/').Split('/')[(name ?? "").Replace('\\', '/').Split('/').Length - 1]);
            StringBuilder sb = new StringBuilder();
            foreach (char c in n) if (c >= 32 && c != 127 && "<>:\"|?*".IndexOf(c) < 0) sb.Append(c);
            n = sb.ToString().Trim().TrimStart('.').TrimEnd('.', ' ');
            if (n.Length > 200) n = n.Substring(n.Length - 200);
            string stem = n.Split('.')[0].ToUpperInvariant();
            if (n.Length == 0 || stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || (stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) && char.IsDigit(stem[3]))) n = "file-" + n;
            return n;
        }

        static string ReadLine(Stream s, int max)
        {
            StringBuilder sb = new StringBuilder();
            while (true)
            {
                int b = s.ReadByte();
                if (b < 0) throw new EndOfStreamException();
                if (b == '\n') return sb.ToString();
                sb.Append((char)b);
                if (sb.Length > max) throw new ProtocolException("header too long");
            }
        }

        void Loop()
        {
            while (!stop)
            {
                TcpClient c;
                try { c = l.AcceptTcpClient(); } catch (Exception) { return; }
                ThreadPool.QueueUserWorkItem(delegate { using (c) Receive(c.GetStream()); });
            }
        }

        void Receive(Stream s)
        {
            string tmp = null;
            Action<string> reply = delegate (string m) { try { byte[] b = Bin.Utf8(m + "\n"); s.Write(b, 0, b.Length); } catch (Exception) { } };
            try
            {
                string from = ReadLine(s, 300);   // written by this device's own connector, from the signed ticket
                if (!from.StartsWith("KWFROM ")) { reply("ERR no sender"); return; }
                from = from.Substring(7);
                JsonObject h = (JsonObject)JsonNode.Parse(ReadLine(s, 4096));
                string name = SafeName((string)h["name"]);
                long size = (long)h["size"];
                if (size < 0 || size > maxBytes) { reply("ERR the file is larger than the receiver accepts (" + maxBytes + " bytes)"); return; }
                reply("GO");   // the sender waits for this before sending any data
                string udir = Path.Combine(dir, SafeName(from));
                Directory.CreateDirectory(udir);
                string target = Path.Combine(udir, name);
                for (int i = 1; File.Exists(target); i++) target = Path.Combine(udir, Path.GetFileNameWithoutExtension(name) + " (" + i + ")" + Path.GetExtension(name));
                tmp = target + ".part";
                byte[] buf = new byte[65536];
                long left = size;
                using (IncrementalHash sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
                {
                    using (FileStream f = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write))
                    {
                        while (left > 0)
                        {
                            int n = s.Read(buf, 0, (int)Math.Min(buf.Length, left));
                            if (n <= 0) throw new EndOfStreamException("sender stopped after " + (size - left) + " of " + size + " bytes");
                            f.Write(buf, 0, n); sha.AppendData(buf, 0, n); left -= n;
                        }
                    }
                    File.Move(tmp, target);
                    tmp = null;
                    string hex = Bin.Hex(sha.GetHashAndReset());
                    log("received " + Path.GetFileName(target) + " (" + size + " bytes) from " + from + " -> " + target);
                    reply("OK " + hex);
                }
            }
            catch (Exception e) { log("receive failed: " + e.Message); reply("ERR " + e.Message); }
            finally { if (tmp != null) try { File.Delete(tmp); } catch (Exception) { } }
        }

        public void Dispose() { stop = true; try { l.Stop(); } catch (Exception) { } }

        /// Sends one file; returns the receiver's SHA-256 after checking it matches ours.
        public static string Send(Client c, string toUser, string path, Action<long> progress)
        {
            FileInfo fi = new FileInfo(path);
            if (!fi.Exists) throw new UserFacingException("No file " + path + ".", "");
            string route; JsonObject info;
            using (Stream s = c.Connect("share:" + toUser + "/" + ShareName, out route, out info))
            using (FileStream f = fi.OpenRead())
            using (IncrementalHash sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                JsonObject h = new JsonObject(); h["name"] = fi.Name; h["size"] = fi.Length;
                byte[] hb = Bin.Utf8(h.ToJsonString() + "\n");
                s.Write(hb, 0, hb.Length);
                s.Flush();
                string go = ReadLine(s, 1000);
                if (go != "GO") throw new UserFacingException(toUser + "'s device did not accept the file: " + (go.StartsWith("ERR ") ? go.Substring(4) : go), "");
                byte[] buf = new byte[65536]; int n; long sent = 0;
                while ((n = f.Read(buf, 0, buf.Length)) > 0) { s.Write(buf, 0, n); sha.AppendData(buf, 0, n); sent += n; if (progress != null) progress(sent); }
                s.Flush();
                string mine = Bin.Hex(sha.GetHashAndReset());
                string r = ReadLine(s, 1000);
                if (!r.StartsWith("OK ")) throw new UserFacingException(toUser + "'s device did not accept the file: " + (r.StartsWith("ERR ") ? r.Substring(4) : r), "");
                if (r.Substring(3) != mine) throw new UserFacingException("The file arrived damaged (checksum mismatch).", "Send it again.");
                return mine;
            }
        }
    }
}
