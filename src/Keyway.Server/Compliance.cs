// SPDX-License-Identifier: AGPL-3.0-only
// F58: compliance evidence export (one JSON bundle, signed by the server key) and access explanation ("what may user
// X reach, and why") for auditors, the REST API and the MCP server. The data region is what the operator declared at
// init (--region); Keyway cannot prove where the disk is.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed partial class KeywayServer
    {
        bool ComplianceAdmin(Tenant t, string tenant, string actor, string method, JsonObject p, out JsonNode result)
        {
            result = null;
            Policy pol = PolicyFor(tenant);
            if (method == "access.explain")
            {
                string user = S(p, "user");
                if (string.IsNullOrEmpty(user)) throw new UserFacingException("Which user?", "access explain --user alice [--resource NAME]");
                Subject s = new Subject(user, pol.GroupsOf(user, ExtraGroups(t, user)));
                s.Tags = new HashSet<string>(); s.ApprovedUntil = new Dictionary<string, long>(); s.LastUsed = new Dictionary<string, long>();
                JsonArray a = new JsonArray();
                IEnumerable<Decision> ds = S(p, "resource") != null ? (IEnumerable<Decision>)new Decision[] { pol.Evaluate(s, S(p, "resource")) } : pol.Discover(s);
                foreach (Decision d in ds)
                    a.Add(O("resource", d.Resource ?? S(p, "resource"), "allowed", d.Allowed, "rule", d.Rule, "reason", d.Reason, "needsMfa", d.NeedsMfa, "needsApproval", d.NeedsApproval, "account", d.Account));
                result = O("user", user, "groups", new JsonArray(s.Groups.OrderBy(x => x).Select(x => (JsonNode)JsonValue.Create(x)).ToArray()), "decisions", a,
                           "note", "Evaluated without a device: rules that need posture, a signed device or a recent MFA show as refused or needing MFA.");
                return true;
            }
            if (method != "compliance.export") return false;
            JsonObject b = new JsonObject();
            b["format"] = "keyway-evidence-1";
            b["generatedAt"] = Clock.Now().ToString("yyyy-MM-ddTHH:mm:ssZ");
            b["tenant"] = tenant;
            b["dataRegion"] = Cfg.DataRegion ?? "(not declared; set with keyway-server init --region)";
            b["crypto"] = Suite.Id + " (experimental, unaudited)";
            b["serverKey"] = Key.Public.Fingerprint;
            string polText = System.IO.File.ReadAllText(System.IO.Path.Combine(TenantDir(tenant), "policy.json"));
            b["policySha256"] = Bin.Hex(Bin.Sha256(Bin.Utf8(polText)));
            b["policy"] = JsonNode.Parse(polText);
            long entries;
            string chain = AuditLog.Verify(P("audit.jsonl"), Key.Public, out entries);
            b["auditLog"] = O("verified", chain == null, "problem", chain, "entries", entries, "recent", new JsonArray(Audit.Tail(tenant, 200).Select(x => (JsonNode)x).ToArray()));
            JsonArray nodes = new JsonArray();
            lock (St.Sync)
                foreach (Node n in St.D.Nodes.Where(x => x.TenantId == tenant))
                    nodes.Add(O("id", n.Id, "kind", n.Kind, "user", n.User, "name", n.Name, "site", n.Site, "revoked", n.Revoked, "createdAt", n.CreatedAt,
                                "lastSeen", n.LastSeen, "keyExpiresAt", n.KeyExpiresAt, "via", n.Via, "signed", n.Signed, "lockSigned", n.LockSig != null));
            b["nodes"] = nodes;
            HashSet<string> users = new HashSet<string>();
            lock (St.Sync) foreach (Node n in St.D.Nodes.Where(x => x.TenantId == tenant && x.Kind == "user" && x.User != null)) users.Add(n.User);
            foreach (KeyValuePair<string, PolicyGroup> g in pol.Groups) if (g.Value.Users != null) foreach (string u in g.Value.Users) users.Add(u);
            JsonArray people = new JsonArray();
            foreach (string u in users.OrderBy(x => x))
            {
                bool mfa; lock (St.Sync) mfa = St.D.Mfa.Any(x => x.TenantId == tenant && x.User == u);
                Subject s = new Subject(u, pol.GroupsOf(u, ExtraGroups(t, u)));
                s.Tags = new HashSet<string>(); s.ApprovedUntil = new Dictionary<string, long>(); s.LastUsed = new Dictionary<string, long>();
                JsonArray can = new JsonArray();
                foreach (Decision d in pol.Discover(s)) if (d.Allowed || d.NeedsMfa || d.NeedsApproval) can.Add(O("resource", d.Resource, "rule", d.Rule, "needsMfa", d.NeedsMfa, "needsApproval", d.NeedsApproval));
                people.Add(O("user", u, "admin", t.Admins.Contains(u) || s.Groups.Contains("admins"), "mfaEnrolled", mfa, "deactivated", ScimDeactivated(t, u), "access", can));
            }
            b["people"] = people;
            JsonArray keys = new JsonArray();
            foreach (ApiKey k in t.ApiKeys ?? new List<ApiKey>()) keys.Add(O("name", k.Name, "scope", k.Scope, "createdBy", k.CreatedBy, "expiresAt", k.ExpiresAt, "revoked", k.Revoked));
            b["apiKeys"] = keys;
            b["sessionRecording"] = O("rulesThatRecord", new JsonArray(pol.Rules.Where(r => r.Record).Select(r => (JsonNode)JsonValue.Create(r.Name)).ToArray()));
            string body = b.ToJsonString();
            Audit.Append(tenant, actor, "compliance.export", tenant, "ok", O("sha256", Bin.Hex(Bin.Sha256(Bin.Utf8(body)))));
            result = O("evidence", b, "signature", Bin.B64Url(Key.Sign("evidence", Bin.Utf8(body))), "signedBy", Key.Public.Encode(),
                       "howToCheck", "The signature covers evidence serialized exactly as returned (context 'evidence', server key).");
            return true;
        }
    }
}

namespace Keyway.Server
{
    public sealed partial class KeywayServer
    {
        /// F29: resolves a browser resource's injectHeaders to values. A missing secret refuses the request rather than
        /// forwarding without it.
        Dictionary<string, string> InjectFor(string tenant, PolicyResource r)
        {
            Dictionary<string, string> d = new Dictionary<string, string>();
            if (r.InjectHeaders == null) return d;
            Tenant t = St.Tenant(tenant);
            foreach (KeyValuePair<string, string> ih in r.InjectHeaders)
            {
                string name = ih.Value.Substring(7), sealedValue = null;
                lock (St.Sync) if (t.Secrets != null) t.Secrets.TryGetValue(name, out sealedValue);
                if (sealedValue == null) throw new UserFacingException("The secret '" + name + "' for this resource is not set on the server.", "keyway-server secrets set " + name);
                string v = Bin.Str(mfaSeal.Open(Bin.FromB64Url(sealedValue), "secret/" + tenant + "/" + name));
                if (v.IndexOfAny(new char[] { '\r', '\n' }) >= 0) throw new UserFacingException("The secret '" + name + "' contains a line break.", "");
                d[ih.Key] = v;
            }
            return d;
        }

        bool SecretsAdmin(Tenant t, string tenant, string actor, string method, JsonObject p, out JsonNode result)
        {
            result = null;
            if (!method.StartsWith("secrets.")) return false;
            string name = S(p, "name");
            if (method != "secrets.list" && (name == null || !System.Text.RegularExpressions.Regex.IsMatch(name, "^[a-z0-9][a-z0-9._-]{0,62}$"))) throw new UserFacingException("Secret names are lower-case letters, digits, . _ -.", "");
            switch (method)
            {
                case "secrets.set":
                    {
                        string v = S(p, "value");
                        if (string.IsNullOrEmpty(v) || v.Length > 8192 || v.IndexOfAny(new char[] { '\r', '\n' }) >= 0) throw new UserFacingException("The value must be 1 to 8192 characters on one line.", "");
                        string sealedValue = Bin.B64Url(SealKey.Seal(mfaSeal.PublicBlob, Bin.Utf8(v), "secret/" + tenant + "/" + name));
                        lock (St.Sync) { if (t.Secrets == null) t.Secrets = new Dictionary<string, string>(); t.Secrets[name] = sealedValue; }
                        St.Save();
                        Audit.Append(tenant, actor, "secrets.set", name, "ok", null);   // never the value
                        result = O("ok", true, "name", name);
                        return true;
                    }
                case "secrets.delete":
                    {
                        bool had; lock (St.Sync) had = t.Secrets != null && t.Secrets.Remove(name);
                        St.Save();
                        Audit.Append(tenant, actor, "secrets.delete", name, had ? "ok" : "absent", null);
                        result = O("ok", had);
                        return true;
                    }
                case "secrets.list":
                    {
                        JsonArray a = new JsonArray();
                        lock (St.Sync) if (t.Secrets != null) foreach (string k in t.Secrets.Keys.OrderBy(x => x)) a.Add(k);
                        result = a;
                        return true;
                    }
            }
            return false;
        }
    }
}
