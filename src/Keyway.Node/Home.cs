// SPDX-License-Identifier: Apache-2.0
// A node's home folder: its private key (DPAPI-protected on Windows) and node.json (server address and pinned keys).
// Shared by the keyway CLI, keyway-connector and keyway-agent.
using System;
using System.IO;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;

namespace Keyway.Node
{
    public sealed class NodeHome : IDisposable
    {
        public const string Version = "0.1.0-dev";
        public string Dir { get; private set; }
        public JsonObject Cfg { get; private set; }
        public SigningKey Key { get; private set; }

        public string Server { get { return (string)Cfg["server"]; } }
        public PublicKey ServerKey { get { return PublicKey.Parse((string)Cfg["serverKey"]); } }
        public PublicKey RootKey { get { return PublicKey.Parse((string)Cfg["rootKey"]); } }
        public string NodeId { get { return (string)Cfg["nodeId"]; } }
        public string Kind { get { return (string)Cfg["kind"]; } }

        NodeHome() { }

        public static string DefaultDir(string program)
        {
            string env = Environment.GetEnvironmentVariable("KEYWAY_HOME");
            if (!string.IsNullOrEmpty(env)) return env;
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), program == "keyway" ? ".keyway" : "." + program);
        }

        public static bool Exists(string dir) { return File.Exists(Path.Combine(dir, "node.json")); }

        public static NodeHome Open(string dir)
        {
            if (!Exists(dir)) throw new UserFacingException("Not enrolled yet (no " + Path.Combine(dir, "node.json") + ").", "Run enroll with the token your Keyway admin gave you.");
            NodeHome h = new NodeHome();
            h.Dir = dir;
            h.Cfg = (JsonObject)JsonNode.Parse(File.ReadAllText(Path.Combine(dir, "node.json")));
            h.Key = KeyFile.LoadSigning(Path.Combine(dir, "device.key"));
            return h;
        }

        public void SaveCfg() { Files.WriteAtomicText(Path.Combine(Dir, "node.json"), Cfg.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true })); }

        /// Trust-on-enroll: the token carries the server's key fingerprint, so the very first connection is already pinned (F51).
        public static NodeHome Enroll(string dir, string server, string token, string kind, string name)
        {
            Suite.RequireSupported();
            if (Exists(dir)) throw new UserFacingException("Already enrolled in " + dir + ".", "Use another --home folder, or delete this one to start over.");
            string[] parts = (token ?? "").Trim().Split('.');
            if (parts.Length != 4 || parts[0] != "kwe1" || !parts[3].StartsWith("kw1:"))
                throw new UserFacingException("That doesn't look like a Keyway enrollment token.", "It starts with kwe1. and has four parts separated by dots.");
            string pin = parts[3];
            SigningKey key = SigningKey.Generate(false);
            JsonObject r;
            IDisposable owner;
            Stream st = Transport.Open(server, 10000, out owner);
            using (owner)
            {
                SecureChannel ch = Wire.Connect(st, key, "enroll", delegate (PublicKey k) { return k.Fingerprint == pin; });
                using (Mux m = new Mux(ch, true))
                {
                    m.Start();
                    JsonObject p = new JsonObject();
                    p["token"] = token.Trim(); p["kind"] = kind; p["name"] = name; p["version"] = Version;
                    r = (JsonObject)m.Call("enroll", p, 30000);
                }
            }
            return Finish(dir, server, key, r, pin, name);
        }

        static JsonObject EnrollCall(string server, SigningKey key, string pin, string method, JsonObject p, int timeoutMs)
        {
            IDisposable owner;
            Stream st = Transport.Open(server, 10000, out owner);
            using (owner)
            {
                SecureChannel ch = Wire.Connect(st, key, "enroll", delegate (PublicKey k) { return k.Fingerprint == pin; });
                using (Mux m = new Mux(ch, true)) { m.Start(); return (JsonObject)m.Call(method, p, timeoutMs).DeepClone(); }
            }
        }

        /// A7: sign in with the organization's identity provider. `show` gets the URL to open in a browser.
        /// With an existing folder, the same device key re-authenticates (A12 key expiry); otherwise a new key is enrolled.
        public static NodeHome EnrollSso(string dir, string server, string pin, string tenant, string name, Action<string> show)
        {
            Suite.RequireSupported();
            bool existing = Exists(dir);
            NodeHome old = existing ? Open(dir) : null;
            if (existing) { server = old.Server; pin = old.ServerKey.Fingerprint; name = (string)old.Cfg["name"]; tenant = (string)old.Cfg["tenant"] ?? tenant; }
            if (pin == null || !pin.StartsWith("kw1:")) throw new UserFacingException("Give the server's fingerprint so its identity can be checked.", "--fingerprint kw1:... (from your admin or the server's status)");
            SigningKey key = existing ? old.Key : SigningKey.Generate(false);
            JsonObject sp = new JsonObject(); sp["tenant"] = tenant ?? "default"; sp["name"] = name; sp["version"] = Version;
            JsonObject st = EnrollCall(server, key, pin, "oidc.start", sp, 30000);
            show((string)st["url"]);
            long until = Clock.Unix() + (st["expiresIn"] == null ? 600 : (long)st["expiresIn"]);
            JsonObject pp = new JsonObject(); pp["state"] = (string)st["state"];
            while (true)
            {
                JsonObject r = EnrollCall(server, key, pin, "oidc.poll", (JsonObject)pp.DeepClone(), 30000);
                if (r["pending"] == null)
                {
                    if (existing) { old.Cfg["keyExpiresAt"] = r["keyExpiresAt"] == null ? null : r["keyExpiresAt"].DeepClone(); old.SaveCfg(); return old; }
                    return Finish(dir, server, key, r, pin, name);
                }
                if (Clock.Unix() > until) throw new UserFacingException("The sign-in was not completed in time.", "Run the command again.");
                Thread.Sleep(2000);
            }
        }

        /// A12: re-authenticate an expired device with a new token (the same key stays).
        public static void Reauth(NodeHome h, string token)
        {
            string[] parts = (token ?? "").Trim().Split('.');
            if (parts.Length != 4 || parts[0] != "kwe1" || parts[3] != h.ServerKey.Fingerprint)
                throw new UserFacingException("That token is not for this device's server.", "Ask your admin for a token for " + h.ServerKey.Fingerprint);
            JsonObject p = new JsonObject(); p["token"] = token.Trim(); p["kind"] = h.Kind; p["name"] = (string)h.Cfg["name"]; p["version"] = Version;
            JsonObject r = EnrollCall(h.Server, h.Key, h.ServerKey.Fingerprint, "enroll", p, 30000);
            h.Cfg["keyExpiresAt"] = r["keyExpiresAt"] == null ? null : r["keyExpiresAt"].DeepClone();
            h.SaveCfg();
        }

        static NodeHome Finish(string dir, string server, SigningKey key, JsonObject r, string pin, string name)
        {
            PublicKey serverKey = PublicKey.Parse((string)r["serverKey"]);
            PublicKey root = PublicKey.Parse((string)r["rootKey"]);
            if (serverKey.Fingerprint != pin) throw new ProtocolException("server key does not match the token");
            if (!root.Verify("server-cert", Bin.Utf8(serverKey.Encode()), Bin.FromB64Url((string)r["serverCert"])))
                throw new UserFacingException("The server's key is not certified by its organization root key.", "Don't use this server; contact your admin.");
            Os.CreatePrivateDir(dir);
            KeyFile.SaveSigning(Path.Combine(dir, "device.key"), key);
            NodeHome h = new NodeHome();
            h.Dir = dir; h.Key = key;
            h.Cfg = new JsonObject();
            h.Cfg["server"] = server;
            h.Cfg["serverKey"] = serverKey.Encode();
            h.Cfg["rootKey"] = root.Encode();
            foreach (string k in new[] { "nodeId", "tenant", "user", "site", "kind", "keyExpiresAt" }) h.Cfg[k] = r[k] == null ? null : r[k].DeepClone();
            h.Cfg["name"] = name;
            h.SaveCfg();
            return h;
        }

        /// Opens an authenticated control connection (pinned server key).
        public Mux Connect(string purpose)
        {
            string fp = ServerKey.Fingerprint;
            IDisposable c;
            Stream st = Transport.Open(Server, 10000, out c);
            try
            {
                SecureChannel ch = Wire.Connect(st, Key, purpose, delegate (PublicKey k) { return k.Fingerprint == fp; });
                Mux m = new Mux(ch, true);
                m.Start();
                return m;
            }
            catch (Exception) { c.Dispose(); throw; }
        }

        public void Dispose() { if (Key != null) Key.Dispose(); }
    }
}
