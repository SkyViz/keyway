// SPDX-License-Identifier: AGPL-3.0-only
// Vote 9: "My account": what a person may do for themselves, and nothing else. One implementation for the web user panel and
// for devices (`keyway me ...` and the device RPCs), so the two can't drift. Every method acts on the caller's own user only;
// there is no parameter that names another person.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed partial class KeywayServer
    {
        public const int MaxSshKeysPerUser = 10, MfaPendingSeconds = 600;
        /// Vote 10b (P3): the setup is over; the web panel drops the QR code it shows and goes back to "Set up".
        public sealed class MfaSetupEndedException : UserFacingException { public MfaSetupEndedException(string m, string h) : base(m, h) { } }

        /// Vote 10: a pending setup lives in the store (sealed), so a restart or an HA takeover between the two steps keeps it.
        MfaPending PendingMfa(string tenant, string user)   // call locked on St.Sync
        {
            long now = Clock.Unix();
            St.D.MfaPending.RemoveAll(x => now - x.Created > MfaPendingSeconds || x.Created > now + 60);
            return St.D.MfaPending.FirstOrDefault(x => x.TenantId == tenant && x.User == user);
        }

        /// Vote 10: the otpauth link as QR rows ('1' = dark), drawn by the web panel and the CLI.
        static JsonArray QrRows(string text)
        {
            JsonArray a = new JsonArray();
            foreach (string r in QrCode.EncodeText(text).Rows()) a.Add(r);
            return a;
        }

        bool HasMfa(string tenant, string user) { lock (St.Sync) return St.D.Mfa.Any(x => x.TenantId == tenant && x.User == user); }

        /// Vote 9 (P1): changes that add a way in (a device token, an SSH key, a new authenticator) need a current code when the
        /// person has two-factor set up.
        void StepUp(string tenant, string user, JsonObject p, string actor)
        {
            if (HasMfa(tenant, user)) CheckUserTotp(tenant, user, S(p, "code"), actor);
        }

        static bool PolicyUsesMfa(Policy pol) { return pol.Rules != null && pol.Rules.Any(r => r.Require != null && r.Require.MfaWithinMinutes > 0); }

        /// The device to evaluate access with: the one that approved this session, else the person's newest device, else a bare
        /// stand-in (device conditions then show as not met).
        Node AccessNode(string tenant, string user, Node via)
        {
            if (via != null) return via;
            Node n;
            lock (St.Sync) n = St.D.Nodes.Where(x => x.TenantId == tenant && x.User == user && x.Kind == "user" && !x.Revoked).OrderByDescending(x => x.LastSeen).FirstOrDefault();
            if (n != null) return n;
            Node tmp = new Node(); tmp.TenantId = tenant; tmp.User = user; tmp.Kind = "user"; tmp.Name = "(no device)";
            return tmp;
        }

        public JsonNode MeRpc(string tenant, string user, Node via, string actor, string method, JsonObject p)
        {
            if (string.IsNullOrEmpty(user)) throw new ForbiddenException("This sign-in has no account of its own.", "");
            Policy pol = PolicyFor(tenant);
            switch (method)
            {
                case "me.summary":
                    {
                        int devices, keys;
                        lock (St.Sync)
                        {
                            devices = St.D.Nodes.Count(x => x.TenantId == tenant && x.User == user && x.Kind == "user" && !x.Revoked);
                            keys = St.D.SshKeys.Count(x => x.TenantId == tenant && x.User == user);
                        }
                        return O("user", user, "devices", devices, "sshKeys", keys, "mfa", HasMfa(tenant, user), "policyUsesMfa", PolicyUsesMfa(pol),
                                 "requireRegisteredKeys", pol.Ssh != null && pol.Ssh.RequireRegisteredKeys, "maxSshKeys", MaxSshKeysPerUser);
                    }
                case "me.devices":
                    {
                        JsonArray a = new JsonArray();
                        lock (St.Sync)
                            foreach (Node x in St.D.Nodes.Where(x => x.TenantId == tenant && x.User == user && x.Kind == "user" && !x.Revoked).OrderBy(x => x.Name))
                                a.Add(O("id", x.Id, "name", x.Name, "fingerprint", x.Fingerprint, "lastSeen", x.LastSeen, "enrolled", x.CreatedAt, "via", x.Via ?? "token",
                                        "version", x.Version, "signed", x.Signed, "online", Online(x.Id), "current", via != null && via.Id == x.Id,
                                        "keyExpiresAt", x.KeyExpiresAt, "guest", x.Guest));
                        return a;
                    }
                case "me.devices.revoke":
                    {
                        Node x = St.NodeById(S(p, "id"));
                        if (x == null || x.TenantId != tenant || x.User != user || x.Kind != "user" || x.Revoked) throw new UserFacingException("That is not one of your devices.", "");
                        return AdminRpc(tenant, actor, false, "nodes.revoke", O("id", x.Id));
                    }
                case "me.devices.token":
                    {
                        bool guest; lock (St.Sync) guest = St.D.Nodes.Any(x => x.TenantId == tenant && x.User == user && x.Guest && !x.Revoked);
                        if (guest || (via != null && via.Guest)) throw new ForbiddenException("Guest access can't add devices.", "Ask the person who invited you.");
                        StepUp(tenant, user, p, actor);
                        JsonObject r = (JsonObject)AdminRpc(tenant, actor, false, "token.create", O("kind", "user", "user", user, "hours", 1, "uses", 1));
                        bool signing = pol.Rules != null && pol.Rules.Any(z => z.Require != null && z.Require.SignedDevice);
                        r["note"] = signing ? "Some of your access needs a signed device: the new device works for the rest straight away, and an admin signs it for those." : null;
                        r["command"] = "keyway enroll --server <this server's address> --token " + r["token"];
                        return r;
                    }
                case "me.mfa.begin":
                    {
                        if (HasMfa(tenant, user)) StepUp(tenant, user, p, actor);   // replacing a phone needs a code from the old one
                        byte[] secret = Totp.NewSecret();
                        MfaPending mp = new MfaPending(); mp.TenantId = tenant; mp.User = user; mp.Created = Clock.Unix();
                        mp.Sealed = Bin.B64Url(SealKey.Seal(mfaSeal.PublicBlob, secret, "mfa/" + tenant + "/" + user));
                        lock (St.Sync)
                        {
                            PendingMfa(tenant, user);   // drops expired ones
                            MfaSecret prior = St.D.Mfa.FirstOrDefault(x => x.TenantId == tenant && x.User == user);
                            mp.Replaces = prior == null ? null : prior.Sealed;   // vote 10b: confirm checks this is still the one in use
                            St.D.MfaPending.RemoveAll(x => x.TenantId == tenant && x.User == user);
                            St.D.MfaPending.Add(mp);
                        }
                        St.Save();
                        Tenant t = St.Tenant(tenant);
                        string uri = Totp.Uri("Keyway " + (t == null ? tenant : t.Name), user, secret);
                        JsonObject o = O("secret", Totp.Base32(secret), "uri", uri, "qr", QrRows(uri), "expiresIn", MfaPendingSeconds,
                                         "note", "Add it to your authenticator app, then enter the code it shows. Nothing changes until you do.");
                        CryptographicOperations.ZeroMemory(secret);
                        return o;
                    }
                case "me.mfa.confirm":
                    {
                        MfaPending mp;
                        lock (St.Sync) mp = PendingMfa(tenant, user);
                        if (mp == null) throw new MfaSetupEndedException("This setup has ended: it wasn't confirmed within 10 minutes, or it was cancelled.", "Delete the Keyway entry you just added to your authenticator app, then set up two-factor again.");
                        byte[] secret = mfaSeal.Open(Bin.FromB64Url(mp.Sealed), "mfa/" + tenant + "/" + user);
                        long c = Totp.Verify(secret, S(p, "code"), Clock.Unix());
                        CryptographicOperations.ZeroMemory(secret);
                        if (c < 0)
                        {
                            bool dropped;
                            lock (St.Sync)
                            {
                                MfaPending cur = PendingMfa(tenant, user);
                                dropped = cur != null && ++cur.BadCodes >= 5;   // vote 10: 5 wrong codes end the setup
                                if (dropped) St.D.MfaPending.Remove(cur);
                            }
                            St.Save();
                            Audit.Append(tenant, actor, "me.mfa.confirm", user, "denied", O("setupEnded", dropped));
                            if (dropped) throw new MfaSetupEndedException("Too many wrong codes, so this setup has ended.", "Delete the Keyway entry you just added to your authenticator app, then set up two-factor again.");
                            throw new UserFacingException("That code doesn't match the new authenticator.", "Check the phone's clock, and use the code for this account.");
                        }
                        bool replaced, changed;
                        lock (St.Sync)
                        {
                            // Vote 10b (P1): only the setup that was checked, and only if nobody (an admin enroll, a reset, a removal)
                            // changed two-factor since it began; otherwise an old setup could replace a newer secret.
                            MfaPending cur = PendingMfa(tenant, user);
                            MfaSecret now = St.D.Mfa.FirstOrDefault(x => x.TenantId == tenant && x.User == user);
                            changed = cur == null || cur.Sealed != mp.Sealed || (now == null ? null : now.Sealed) != mp.Replaces;
                            if (changed) St.D.MfaPending.RemoveAll(x => x.TenantId == tenant && x.User == user);
                            replaced = changed ? false : St.D.Mfa.RemoveAll(x => x.TenantId == tenant && x.User == user) > 0;
                            if (!changed)
                            {
                                MfaSecret ms = new MfaSecret(); ms.TenantId = tenant; ms.User = user; ms.EnrolledAt = Clock.Unix(); ms.Sealed = mp.Sealed; ms.LastCounter = c;
                                St.D.Mfa.Add(ms);
                                St.D.MfaPending.RemoveAll(x => x.TenantId == tenant && x.User == user);
                            }
                        }
                        St.Save();
                        if (changed)
                        {
                            Audit.Append(tenant, actor, "me.mfa.confirm", user, "denied", O("reason", "two-factor changed since the setup began"));
                            throw new MfaSetupEndedException("Two-factor was changed for your account while this setup was open, so it has ended.", "Delete the Keyway entry you just added to your authenticator app, then set up two-factor again.");
                        }
                        Audit.Append(tenant, actor, "me.mfa.enroll", user, "ok", O("replaced", replaced));
                        return O("ok", true, "replaced", replaced);
                    }
                case "me.mfa.remove":
                    {
                        if (!HasMfa(tenant, user)) throw new UserFacingException("Two-factor isn't set up.", "");
                        if (PolicyUsesMfa(pol))
                            throw new UserFacingException("Your organization's access rules use two-factor, so it can't be removed.",
                                "To move to a new phone, choose Replace. If you lost the phone, ask an admin to reset it.");
                        CheckUserTotp(tenant, user, S(p, "code"), actor);
                        lock (St.Sync) { St.D.Mfa.RemoveAll(x => x.TenantId == tenant && x.User == user); St.D.MfaPending.RemoveAll(x => x.TenantId == tenant && x.User == user); }
                        St.Save();
                        Audit.Append(tenant, actor, "me.mfa.remove", user, "ok", null);
                        return O("ok", true);
                    }
                case "me.ssh.list":
                    {
                        JsonArray a = new JsonArray();
                        lock (St.Sync)
                            foreach (SshUserKey k in St.D.SshKeys.Where(x => x.TenantId == tenant && x.User == user).OrderBy(x => x.AddedAt))
                                a.Add(O("name", k.Name, "type", k.Type, "bits", k.Bits, "fingerprint", k.Fingerprint, "addedAt", k.AddedAt));
                        return a;
                    }
                case "me.ssh.add":
                    {
                        SshUserKey k = ParseSshKey(S(p, "key"));
                        string name = (S(p, "name") ?? "").Trim();
                        if (name.Length == 0) name = k.Name ?? "key";
                        if (name.Length > 64 || name.Any(ch => char.IsControl(ch))) throw new UserFacingException("Give the key a short name (up to 64 characters).", "");
                        StepUp(tenant, user, p, actor);
                        k.TenantId = tenant; k.User = user; k.Name = name; k.AddedAt = Clock.Unix();
                        lock (St.Sync)
                        {
                            List<SshUserKey> mine = St.D.SshKeys.Where(x => x.TenantId == tenant && x.User == user).ToList();
                            if (mine.Any(x => x.Fingerprint == k.Fingerprint)) throw new UserFacingException("That key is already registered.", "");
                            if (mine.Count >= MaxSshKeysPerUser) throw new UserFacingException("You already have " + MaxSshKeysPerUser + " SSH keys.", "Remove one you no longer use first.");
                            St.D.SshKeys.Add(k);
                        }
                        St.Save();
                        Audit.Append(tenant, actor, "me.ssh.add", user, "ok", O("fingerprint", k.Fingerprint, "type", k.Type, "name", k.Name));
                        return O("ok", true, "fingerprint", k.Fingerprint, "type", k.Type, "bits", k.Bits);
                    }
                case "me.ssh.remove":
                    {
                        string fp = S(p, "fingerprint");
                        int n; lock (St.Sync) n = St.D.SshKeys.RemoveAll(x => x.TenantId == tenant && x.User == user && x.Fingerprint == fp);
                        if (n == 0) throw new UserFacingException("That key isn't registered to you.", "");
                        St.Save();
                        Audit.Append(tenant, actor, "me.ssh.remove", user, "ok", O("fingerprint", fp));
                        return O("ok", true);
                    }
                case "me.access":
                    {
                        Node n = AccessNode(tenant, user, via);
                        JsonArray a = new JsonArray();
                        // Vote 9 (P3): what I can reach and the NAME of the rule that decides it, never the policy text or who else can.
                        foreach (Decision d in pol.Discover(SubjectFor(n, pol)))
                            a.Add(O("resource", d.Resource, "protocol", d.Protocol, "site", d.Site, "description", pol.Resources[d.Resource].Description,
                                    "allowed", d.Allowed, "needsApproval", d.NeedsApproval, "needsMfa", d.NeedsMfa, "rule", d.Rule, "reason", d.Allowed ? null : d.Reason, "hint", d.Allowed ? null : d.Hint));
                        return O("device", n.Name, "resources", a);
                    }
                case "me.requests":
                    {
                        JsonArray a = new JsonArray();
                        lock (St.Sync)
                            foreach (Approval x in St.D.Approvals.Where(x => x.TenantId == tenant && x.User == user).Reverse().Take(50))
                                a.Add(O("id", x.Id, "resource", x.Resource, "reason", x.Reason, "status", x.Status, "minutes", x.Minutes, "requestedAt", x.RequestedAt,
                                        "decidedAt", x.DecidedAt, "until", x.Until));
                        return a;
                    }
                case "me.request":
                    {
                        Node n = via;
                        if (n == null) throw new UserFacingException("Ask for access from one of your devices.", "keyway request RESOURCE --reason \"...\"");
                        return RequestAccess(n, pol, p);
                    }
                case "me.sessions":
                    {
                        JsonArray a = new JsonArray();
                        foreach (LiveSession x in Sessions.List(tenant, Clock.Unix()).Where(x => x.User == user))
                        {
                            Node dev = St.NodeById(x.ClientNode ?? "");
                            a.Add(O("sid", x.Sid, "resource", x.Resource, "started", x.Started, "until", x.MaxUntil, "device", dev == null ? null : dev.Name, "route", x.Route));
                        }
                        return a;
                    }
                case "me.sessions.end":
                    {
                        string sid = S(p, "sid");
                        if (!Sessions.List(tenant, Clock.Unix()).Any(x => x.Sid == sid && x.User == user)) throw new UserFacingException("That is not one of your live sessions.", "");
                        KillSession(sid, actor, "ended by " + user);
                        return O("ok", true);
                    }
                case "me.activity":
                    {
                        // Vote 9 (P1): entries about me; another person's name is replaced by their role.
                        HashSet<string> mine;
                        lock (St.Sync) mine = new HashSet<string>(St.D.Nodes.Where(x => x.TenantId == tenant && x.User == user).Select(x => x.Id));
                        JsonArray a = new JsonArray();
                        List<JsonObject> tail = Audit.Tail(tenant, 5000);
                        for (int i = tail.Count - 1; i >= 0 && a.Count < 100; i--)
                        {
                            JsonObject o = tail[i];
                            string act = Str(o["actor"]), target = Str(o["target"]);
                            JsonObject det = o["details"] as JsonObject;
                            bool byMe = act != null && act.StartsWith(user + "@");
                            bool aboutMe = target == user || (target != null && mine.Contains(target)) || (det != null && Str(det["user"]) == user);
                            if (!byMe && !aboutMe) continue;
                            string by = byMe ? "you" : act == null || act == "keyway" ? "the system" : "an admin";
                            a.Add(O("ts", Str(o["ts"]), "action", Str(o["action"]), "result", Str(o["result"]), "by", by));
                        }
                        return a;
                    }
            }
            throw new ForbiddenException("Unknown self-service request '" + method + "'.", "");
        }

        static string Str(JsonNode n) { return n == null ? null : n.ToString(); }

        /// Parses one OpenSSH public key line. Accepts ed25519, ECDSA (P-256/384/521) and RSA of 3072 bits or more.
        public static SshUserKey ParseSshKey(string line)
        {
            if (string.IsNullOrWhiteSpace(line) || line.Length > 16384 || line.IndexOf('\n') >= 0 || line.IndexOf('\r') >= 0)
                throw new UserFacingException("Paste one public key line, for example from ~/.ssh/id_ed25519.pub.", "Never paste the private key.");
            if (line.Contains("PRIVATE KEY")) throw new UserFacingException("That is a PRIVATE key. Keep it secret; paste the .pub file instead.", "");
            string[] parts = line.Trim().Split(new char[] { ' ', '\t' }, 3, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) throw new UserFacingException("That doesn't look like an OpenSSH public key.", "It starts with ssh-ed25519, ecdsa-sha2-nistp256 or ssh-rsa.");
            byte[] blob;
            try { blob = Convert.FromBase64String(parts[1]); } catch (FormatException) { throw new UserFacingException("The key data isn't valid base64.", ""); }
            int pos = 0;
            Func<byte[]> next = delegate
            {
                if (pos + 4 > blob.Length) throw new UserFacingException("The key data is cut short.", "");
                uint len = (uint)(blob[pos] << 24 | blob[pos + 1] << 16 | blob[pos + 2] << 8 | blob[pos + 3]);
                pos += 4;
                if (len > blob.Length - pos) throw new UserFacingException("The key data is cut short.", "");
                byte[] r = new byte[len]; Buffer.BlockCopy(blob, pos, r, 0, (int)len); pos += (int)len; return r;
            };
            string type = Bin.Str(next());
            if (type != parts[0]) throw new UserFacingException("The key type and the key data don't match.", "");
            int bits;
            if (type == "ssh-ed25519") { if (next().Length != 32) throw new UserFacingException("Not a valid ed25519 key.", ""); bits = 256; }
            else if (type.StartsWith("ecdsa-sha2-nistp"))
            {
                string curve = Bin.Str(next());
                if (type != "ecdsa-sha2-" + curve || (curve != "nistp256" && curve != "nistp384" && curve != "nistp521")) throw new UserFacingException("Unsupported ECDSA curve.", "");
                byte[] q = next();
                if (q.Length < 65 || q[0] != 4) throw new UserFacingException("Not a valid ECDSA key.", "");
                bits = int.Parse(curve.Substring(5));
            }
            else if (type == "ssh-rsa")
            {
                next();   // e
                byte[] nmod = next();
                int i = 0; while (i < nmod.Length && nmod[i] == 0) i++;
                bits = (nmod.Length - i) * 8;
                if (i < nmod.Length) { byte top = nmod[i]; int lead = 0; while (lead < 8 && (top & (0x80 >> lead)) == 0) lead++; bits -= lead; }
                if (bits < 3072) throw new UserFacingException("RSA keys must be at least 3072 bits (this one is " + bits + ").", "Make an ed25519 key: ssh-keygen -t ed25519");
            }
            else throw new UserFacingException("Unsupported key type '" + type + "'.", "Use ed25519 (ssh-keygen -t ed25519), ECDSA, or RSA of 3072 bits or more.");
            if (pos != blob.Length) throw new UserFacingException("The key data has extra bytes.", "");
            SshUserKey k = new SshUserKey();
            k.Type = type; k.Bits = bits; k.Blob = parts[1];
            k.Fingerprint = "SHA256:" + Convert.ToBase64String(SHA256.HashData(blob)).TrimEnd('=');
            k.Name = parts.Length > 2 ? parts[2].Trim() : null;
            if (k.Name != null && k.Name.Length > 64) k.Name = k.Name.Substring(0, 64);
            return k;
        }
    }
}
