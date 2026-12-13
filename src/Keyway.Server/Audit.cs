// SPDX-License-Identifier: AGPL-3.0-only
// Tamper-evident audit log (F: audit + recording). Append-only JSON lines; each line holds the exact body text,
// the SHA-384 chain hash (prev hash + body) and a hybrid post-quantum signature by the server key.
// `verify` recomputes the whole chain: any edit, deletion or reordering is detected.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed class AuditLog
    {
        readonly string path;
        readonly SigningKey key;
        readonly object l = new object();
        byte[] prev;
        long seq;

        /// R1: set when the constructor cut off a partial last line (a process killed mid-append, e.g. a self-fenced
        /// server); the cut bytes are kept next to the log. The server audits it after loading.
        public string Repaired;

        public AuditLog(string path, SigningKey key)
        {
            this.path = path; this.key = key;
            prev = new byte[48];
            if (File.Exists(path)) RepairTail();
            if (File.Exists(path))
            {
                foreach (string line in File.ReadLines(path))
                {
                    if (line.Trim().Length == 0) continue;
                    JsonObject o = (JsonObject)JsonNode.Parse(line);
                    prev = Bin.FromB64Url((string)o["h"]);
                    seq++;
                }
            }
        }

        void RepairTail()
        {
            using (FileStream f = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                if (f.Length == 0) return;
                f.Seek(-1, SeekOrigin.End);
                if (f.ReadByte() == '\n') return;
                long end = f.Length, cut = end - 1;
                while (cut > 0) { f.Seek(cut - 1, SeekOrigin.Begin); if (f.ReadByte() == '\n') break; cut--; }
                byte[] tail = new byte[end - cut];
                f.Seek(cut, SeekOrigin.Begin);
                int got = 0; while (got < tail.Length) { int n = f.Read(tail, got, tail.Length - got); if (n <= 0) break; got += n; }
                string keep = path + ".partial-" + Clock.Unix();
                File.WriteAllBytes(keep, tail);
                f.SetLength(cut);
                Repaired = "cut a partial last line of " + tail.Length + " bytes (kept in " + Path.GetFileName(keep) + ")";
            }
        }

        /// A18: called after each entry is written (the SIEM forwarder queues it; it never blocks or fails the append).
        public Action<JsonObject> OnAppend;

        public JsonObject Append(string tenant, string actor, string action, string target, string result, JsonObject details)
        {
            lock (l)
            {
                JsonObject b = new JsonObject();
                b["seq"] = seq + 1;
                b["ts"] = Clock.Now().ToString("yyyy-MM-ddTHH:mm:ssZ");
                b["tenant"] = tenant;
                b["actor"] = actor;
                b["action"] = action;
                b["target"] = target;
                b["result"] = result;
                if (details != null) b["details"] = details;
                string body = b.ToJsonString();
                byte[] h = Bin.Sha384(Bin.Lp(prev, Bin.Utf8(body)));
                JsonObject line = new JsonObject();
                line["b"] = body;
                line["h"] = Bin.B64Url(h);
                line["s"] = Bin.B64Url(key.Sign("audit", h));
                File.AppendAllText(path, line.ToJsonString() + "\n");
                prev = h; seq++;
                Action<JsonObject> hook = OnAppend;
                if (hook != null) { try { hook((JsonObject)b.DeepClone()); } catch (Exception) { } }
                return b;
            }
        }

        /// Returns null if intact, otherwise a description of the first problem.
        public static string Verify(string path, PublicKey serverKey, out long count)
        {
            count = 0;
            if (!File.Exists(path)) return null;
            byte[] prev = new byte[48];
            foreach (string line in File.ReadLines(path))
            {
                if (line.Trim().Length == 0) continue;
                count++;
                JsonObject o;
                try { o = (JsonObject)JsonNode.Parse(line); } catch (Exception) { return "entry " + count + " is not valid JSON"; }
                string body = (string)o["b"];
                byte[] h = Bin.Sha384(Bin.Lp(prev, Bin.Utf8(body)));
                if (!Bin.Eq(h, Bin.FromB64Url((string)o["h"]))) return "entry " + count + " was changed, removed or reordered (hash chain broken)";
                if (!serverKey.Verify("audit", h, Bin.FromB64Url((string)o["s"]))) return "entry " + count + " has an invalid signature";
                JsonObject b = (JsonObject)JsonNode.Parse(body);
                if ((long)b["seq"] != count) return "entry " + count + " has sequence " + b["seq"];
                prev = h;
            }
            return null;
        }

        public List<JsonObject> Tail(string tenant, int limit)
        {
            List<JsonObject> r = new List<JsonObject>();
            if (!File.Exists(path)) return r;
            lock (l)
            {
                foreach (string line in File.ReadLines(path))
                {
                    if (line.Trim().Length == 0) continue;
                    JsonObject b = (JsonObject)JsonNode.Parse((string)JsonNode.Parse(line)["b"]);
                    if (tenant == null || (string)b["tenant"] == tenant) r.Add(b);
                }
            }
            r.Reverse();
            return r.Take(limit).ToList();
        }
    }
}
