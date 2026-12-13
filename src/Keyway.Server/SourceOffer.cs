// SPDX-License-Identifier: AGPL-3.0-only
// F65, vote 8: the AGPL-3.0 section 13 offer of the Corresponding Source to everyone who uses this server over a network.
// tools/package.sh bundles the exact source tree that was built (source/keyway-VERSION-source.tar.gz, plus a .json
// manifest with the commit). The server serves it at GET /source and describes it at GET /source.json on the console and
// API listeners. An operator who publishes a modified copy elsewhere sets sourceUrl; sourceServe=false is only for the
// copyright holder's own deployments: it never releases anyone running a modified copy from section 13.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Server
{
    /// The bundled source archive, read once at start. Missing says, in a sentence, why there is none.
    public sealed class SourceArchive
    {
        public string Name, Sha256, Commit, Missing;
        public bool Dirty;
        public byte[] Data;

        /// Looks for keyway-VERSION-source.tar.gz in dir. An archive for another version is never offered (vote 8, P5).
        public static SourceArchive Find(string dir, string version)
        {
            SourceArchive a = new SourceArchive();
            string name = "keyway-" + version + "-source.tar.gz";
            string file = dir == null ? null : Path.Combine(dir, name);
            if (file == null || !File.Exists(file))
            {
                string other = dir != null && Directory.Exists(dir) ? Directory.GetFiles(dir, "keyway-*-source.tar.gz").Select(Path.GetFileName).FirstOrDefault() : null;
                a.Missing = other != null
                    ? "The bundled source archive (" + other + ") is for another version; this server is " + version + ". Reinstall the package, or set sourceUrl."
                    : "This build has no bundled source archive. Packages built with tools/package.sh include one in source/.";
                return a;
            }
            a.Name = name;
            a.Data = File.ReadAllBytes(file);
            a.Sha256 = Bin.Hex(SHA256.HashData(a.Data));
            string manifest = Path.Combine(dir, "keyway-" + version + "-source.json");
            if (File.Exists(manifest))
            {
                try
                {
                    JsonObject m = JsonNode.Parse(File.ReadAllText(manifest)) as JsonObject;
                    if (m != null && m["commit"] != null) a.Commit = m["commit"].ToString();
                    if (m != null && m["dirty"] != null) a.Dirty = m["dirty"].GetValue<bool>();
                }
                catch (Exception) { }
            }
            return a;
        }
    }

    public sealed partial class KeywayServer
    {
        public const string SourceLicense = "AGPL-3.0-only";
        /// Tests point this at a folder of their own; otherwise source/ next to the programs (or KEYWAY_SOURCE_DIR).
        public string SourceDir;
        SourceArchive source;
        readonly Dictionary<string, long[]> sourceHits = new Dictionary<string, long[]>();   // address -> {minute, downloads}
        const int SourcePerMinute = 20;

        /// Accepts only an absolute https URL with no user info, and nothing that could break a header (vote 8, P1/P2).
        public static void CheckSourceUrl(string url)
        {
            if (url == null) return;
            Uri u;
            if (!Uri.TryCreate(url, UriKind.Absolute, out u) || u.Scheme != "https" || !string.IsNullOrEmpty(u.UserInfo)
                || url.IndexOfAny(new char[] { '\r', '\n', ' ', '"', '<', '>' }) >= 0)
                throw new UserFacingException("sourceUrl in server.json must be an absolute https:// URL.", "For example https://example.com/keyway-source.tar.gz");
        }

        void LoadSourceOffer()
        {
            CheckSourceUrl(Cfg.SourceUrl);
            string dir = SourceDir ?? Environment.GetEnvironmentVariable("KEYWAY_SOURCE_DIR") ?? Path.Combine(AppContext.BaseDirectory, "source");
            source = SourceArchive.Find(dir, Version);
            if (!Cfg.SourceServe)
                Log.Warn("sourceServe is false: the AGPL-3.0 source offer (/source) is off. Only the copyright holder may rely on this; " +
                         "anyone running a modified copy must still offer its source to network users (AGPL-3.0 section 13).");
            else if (Cfg.SourceUrl == null && source.Data == null) Log.Info("source offer: " + source.Missing);
        }

        /// What every place that shows the offer uses; null when the offer is turned off.
        public JsonObject SourceInfo()
        {
            if (!Cfg.SourceServe) return null;
            JsonObject o = new JsonObject();
            o["license"] = SourceLicense;
            o["version"] = Version;
            o["path"] = "/source";
            if (Cfg.SourceUrl != null)
            {
                // The operator publishes the source elsewhere: say so, and don't describe a bundled file that isn't the offer.
                o["redirect"] = true; o["url"] = Cfg.SourceUrl; o["available"] = true;
                o["note"] = "This server's operator publishes its source at the URL above.";
                return o;
            }
            o["redirect"] = false; o["url"] = null;
            SourceArchive a = source;
            o["available"] = a != null && a.Data != null;
            if (a != null && a.Data != null)
            {
                o["file"] = a.Name; o["bytes"] = a.Data.Length; o["sha256"] = a.Sha256; o["commit"] = a.Commit; o["dirty"] = a.Dirty;
            }
            else o["note"] = a == null ? "Not loaded." : a.Missing;
            return o;
        }

        /// GET /source and GET /source.json on the console and API listeners; null for any other request.
        internal HttpResp SourceHttp(HttpReq req)
        {
            if (req.Method != "GET" || (req.Path != "/source" && req.Path != "/source.json")) return null;
            JsonObject info = SourceInfo();
            if (info == null) return HttpResp.Json(404, "{\"error\":\"not found\"}");
            if (req.Path == "/source.json") return HttpResp.Json(200, info.ToJsonString());
            // Vote 8b (P2): the same buckets as the admission gate (an IPv6 /64 counts once). A full table only drops earlier
            // minutes; if it is still full, new addresses wait for the next minute, so no one can reset anyone else's count.
            string ip = req.RemoteIp == null ? "?" : AcceptGate.KeyFor(req.RemoteIp);
            long minute = Clock.Unix() / 60;
            lock (sourceHits)
            {
                long[] h;
                if (!sourceHits.TryGetValue(ip, out h))
                {
                    if (sourceHits.Count >= 10000)
                        foreach (string old in sourceHits.Where(x => x.Value[0] != minute).Select(x => x.Key).ToList()) sourceHits.Remove(old);
                    if (sourceHits.Count >= 10000) return HttpResp.Text(429, "text/plain; charset=utf-8", "Too many downloads right now; try again in a minute.");
                    h = new long[] { minute, 0 }; sourceHits[ip] = h;
                }
                if (h[0] != minute) { h[0] = minute; h[1] = 0; }
                if (++h[1] > SourcePerMinute) return HttpResp.Text(429, "text/plain; charset=utf-8", "Too many downloads from your address; try again in a minute.");
            }
            if (Cfg.SourceUrl != null)
            {
                HttpResp go = HttpResp.Text(302, "text/plain; charset=utf-8", "The source is at " + Cfg.SourceUrl);
                go.ExtraHeaders.Add("Location: " + Cfg.SourceUrl);   // checked at load; nothing from the request is added
                return go;
            }
            SourceArchive a = source;
            if (a == null || a.Data == null) return HttpResp.Text(404, "text/plain; charset=utf-8", a == null ? "Not loaded." : a.Missing);
            if (req.Header("If-None-Match") == "\"" + a.Sha256 + "\"")   // vote 8b (P5): the client already has these bytes
            {
                HttpResp same = new HttpResp(); same.Status = 304; same.ContentType = "application/gzip";
                same.ExtraHeaders.Add("ETag: \"" + a.Sha256 + "\"");
                return same;
            }
            HttpResp r = new HttpResp();
            r.ContentType = "application/gzip";
            r.Body = a.Data;
            r.ExtraHeaders.Add("Content-Disposition: attachment; filename=\"" + a.Name + "\"");
            r.ExtraHeaders.Add("ETag: \"" + a.Sha256 + "\"");
            return r;
        }

        /// One line for Keyway's own HTML pages (/oidc/callback, /b/); empty when the offer is off.
        string SourceFooterHtml()
        {
            JsonObject info = SourceInfo();
            if (info == null) return "";
            // Vote 8b (P3): never a link to a 404. Without an archive or a sourceUrl, say why instead.
            if (Cfg.SourceUrl == null && !(bool)info["available"])
                return "<p><small>Keyway is free software under the GNU AGPL-3.0. " + System.Net.WebUtility.HtmlEncode((string)info["note"]) + " Ask the administrator for the source.</small></p>";
            string href = Cfg.SourceUrl != null ? System.Net.WebUtility.HtmlEncode(Cfg.SourceUrl) : "/source";
            return "<p><small>Keyway is free software under the GNU AGPL-3.0. <a href=\"" + href + "\">Get its source code</a>.</small></p>";
        }
    }
}
