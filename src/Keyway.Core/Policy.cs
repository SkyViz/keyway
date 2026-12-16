// SPDX-License-Identifier: Apache-2.0
// Policy as code (F19, F20): one strict JSON document. Unknown fields are errors, size and depth are capped,
// every reference is checked. Deny by default. Evaluation explains every refusal in plain words (F38).
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Keyway.Core
{
    public sealed class Policy
    {
        public int Version { get; set; }
        public Dictionary<string, PolicyGroup> Groups { get; set; }
        public Dictionary<string, PolicySite> Sites { get; set; }
        public Dictionary<string, PolicyResource> Resources { get; set; }
        public List<PolicyRule> Rules { get; set; }
        public PolicyCrypto Crypto { get; set; }
        public PolicyRouting Routing { get; set; }
        public PolicyMaintenance Maintenance { get; set; }
        /// F46: runbooks (exact names, or a prefix ending in *, e.g. "vm:*") that need a SECOND admin to approve each run.
        public PolicyCommands Commands { get; set; }
        public PolicySiem Siem { get; set; }
        public PolicyAlerts Alerts { get; set; }
        public PolicyDevices Devices { get; set; }
        public PolicyIdentity Identity { get; set; }
        /// F60: scoped admin roles, e.g. "paris-ops": { "who": ["group:ops-paris"], "sites": ["paris"], "can": ["sessions","nodes","runbooks"] }
        public Dictionary<string, PolicyRole> Roles { get; set; }
        /// Vote 9: { "requireRegisteredKeys": true } makes `keyway ssh` sign only keys the user registered in the user panel.
        public PolicySshSettings Ssh { get; set; }

        public static readonly JsonSerializerOptions Json = MakeOptions();

        static JsonSerializerOptions MakeOptions()
        {
            JsonSerializerOptions o = new JsonSerializerOptions();
            o.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
            o.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow;
            o.MaxDepth = 16;
            o.WriteIndented = true;
            o.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
            o.ReadCommentHandling = JsonCommentHandling.Skip;
            o.AllowTrailingCommas = true;
            return o;
        }

        public const int MaxBytes = 1024 * 1024;
        static readonly Regex NameRe = new Regex("^[a-z0-9][a-z0-9._-]{0,62}$");

        /// Parses and validates. Throws UserFacingException listing the problems.
        public static Policy Parse(string json)
        {
            if (json == null || json.Length > MaxBytes) throw new UserFacingException("Policy is missing or larger than 1 MB.", "Split it or remove unused entries.");
            Policy p;
            try { p = JsonSerializer.Deserialize<Policy>(json, Json); }
            catch (JsonException e)
            {
                throw new UserFacingException("Policy is not valid: " + e.Message, "Fix the field named in the message (line " + (e.LineNumber.HasValue ? (e.LineNumber.Value + 1).ToString() : "?") + "). Unknown fields are not allowed.");
            }
            if (p == null) throw new UserFacingException("Policy is empty.", "Start from policy/examples/org.json.");
            List<string> errors = p.Validate();
            if (errors.Count > 0) throw new UserFacingException("Policy has " + errors.Count + " problem(s):\n  - " + string.Join("\n  - ", errors), "Run `keyway-server policy check <file>` after fixing.");
            return p;
        }

        public string ToJson() { return JsonSerializer.Serialize(this, Json); }

        public List<string> Validate()
        {
            List<string> e = new List<string>();
            if (Version != 1) e.Add("version must be 1");
            if (Groups == null) Groups = new Dictionary<string, PolicyGroup>();
            if (Sites == null) Sites = new Dictionary<string, PolicySite>();
            if (Resources == null) Resources = new Dictionary<string, PolicyResource>();
            if (Rules == null) Rules = new List<PolicyRule>();
            if (Crypto == null) Crypto = new PolicyCrypto();
            if (Routing == null) Routing = new PolicyRouting();
            if (!Crypto.RequirePq) e.Add("crypto.requirePq must be true: Keyway never allows classical-only connections (decision 0005)");
            if (Crypto.Profile != null && Crypto.Profile != Suite.Id) e.Add("crypto.profile must be '" + Suite.Id + "'");
            string[] modes = { "any", "own-preferred", "own-only" };
            if (!modes.Contains(Routing.Relays ?? "any")) e.Add("routing.relays must be any, own-preferred or own-only");
            if ((Routing.Relays == "own-only" || Routing.Relays == "own-preferred") && (Routing.OwnRelays == null || Routing.OwnRelays.Count == 0))
                e.Add("routing.ownRelays must list at least one relay when relays is " + Routing.Relays);
            if (Devices == null) Devices = new PolicyDevices();
            if (Roles == null) Roles = new Dictionary<string, PolicyRole>();
            if (Devices.KeyExpiryDays < 0 || Devices.KeyExpiryDays > 3650) e.Add("devices.keyExpiryDays must be 0 (never) to 3650");
            if (Devices.OfflineHours < 0 || Devices.OfflineHours > 168) e.Add("devices.offlineHours must be 0 (off) to 168");
            if (Maintenance != null && !string.IsNullOrWhiteSpace(Maintenance.Window) && !Regex.IsMatch(Maintenance.Window.Trim(), "^((\\*|(mon|tue|wed|thu|fri|sat|sun)(,(mon|tue|wed|thu|fri|sat|sun))*) )?([01][0-9]|2[0-3]):[0-5][0-9]-([01][0-9]|2[0-3]):[0-5][0-9]$", RegexOptions.IgnoreCase))
                e.Add("maintenance.window looks like \"sat,sun 02:00-05:00\" (UTC) or \"02:00-05:00\"");
            if (Siem != null)
            {
                if (Siem.Syslog != null && !Regex.IsMatch(Siem.Syslog, "^(udp|tcp|tls|relp|relps)://[A-Za-z0-9.:\\[\\]-]+:[0-9]{1,5}$")) e.Add("siem.syslog is udp://, tcp://, tls://, relp:// or relps://HOST:PORT");
                if (Siem.MaxLagMinutes < 0 || Siem.MaxLagMinutes > 1440) e.Add("siem.maxLagMinutes must be 0 (default 15) to 1440");
                if (Siem.MaxMessageBytes != 0 && (Siem.MaxMessageBytes < 1024 || Siem.MaxMessageBytes > 131072)) e.Add("siem.maxMessageBytes must be 0 (default 8192) or 1024 to 131072");
                if (Siem.Https != null && !(Siem.Https.StartsWith("https://") || Siem.Https.StartsWith("http://127.0.0.1:") || Siem.Https.StartsWith("http://localhost:"))) e.Add("siem.https must be an https:// URL (plain http only to localhost)");
                if (Siem.TokenEnv != null && !Regex.IsMatch(Siem.TokenEnv, "^[A-Z_][A-Z0-9_]{0,63}$")) e.Add("siem.tokenEnv is the NAME of an environment variable, e.g. KEYWAY_SIEM_TOKEN");
                if (Siem.ClientCert != null && Siem.ClientCert != "generated") e.Add("siem.clientCert is \"generated\" (the organization's own client certificate) or absent");
                if (Siem.ClientCert != null && !(Siem.Syslog != null && (Siem.Syslog.StartsWith("tls://") || Siem.Syslog.StartsWith("relps://")))) e.Add("siem.clientCert needs siem.syslog to be tls:// or relps://");
            }
            if (Commands != null && Commands.NeedApproval != null) foreach (string c in Commands.NeedApproval) if (string.IsNullOrWhiteSpace(c) || c.Length > 100) e.Add("commands.needApproval entries are runbook names or prefixes ending in *");
            if (Devices.EphemeralOfflineMinutes < 0 || Devices.EphemeralOfflineMinutes > 10080) e.Add("devices.ephemeralOfflineMinutes must be 0 (default 30) to 10080");
            if (Alerts != null && (Alerts.RunSilentMinutes < 0 || Alerts.RunSilentMinutes > 1440)) e.Add("alerts.runSilentMinutes must be 0 (default 10) to 1440");
            if (Alerts != null && (Alerts.RunDeadlineHours < 0 || Alerts.RunDeadlineHours > 72)) e.Add("alerts.runDeadlineHours must be 0 (default 24) to 72");
            if (Identity != null && Identity.Oidc != null) foreach (string x in Identity.Oidc.Validate()) e.Add("identity.oidc: " + x);
            string[] roleCan = { "sessions", "nodes", "runbooks", "approvals", "audit" };
            foreach (KeyValuePair<string, PolicyRole> ro in Roles)
            {
                if (!NameRe.IsMatch(ro.Key)) e.Add("role name '" + ro.Key + "' is not valid");
                if (ro.Value == null || ro.Value.Who == null || ro.Value.Who.Count == 0) { e.Add("role '" + ro.Key + "': who is required"); continue; }
                foreach (string w in ro.Value.Who) if (!(w.StartsWith("user:") || (w.StartsWith("group:") && Groups.ContainsKey(w.Substring(6))))) e.Add("role '" + ro.Key + "': who entries are user:<name> or group:<defined group>");
                if (ro.Value.Sites == null || ro.Value.Sites.Count == 0) e.Add("role '" + ro.Key + "': sites is required (a role is scoped to sites)");
                else foreach (string s in ro.Value.Sites) if (!Sites.ContainsKey(s)) e.Add("role '" + ro.Key + "': unknown site '" + s + "'");
                if (ro.Value.Can == null || ro.Value.Can.Count == 0) e.Add("role '" + ro.Key + "': can is required (" + string.Join(", ", roleCan) + ")");
                else foreach (string c in ro.Value.Can) if (!roleCan.Contains(c)) e.Add("role '" + ro.Key + "': can entries are " + string.Join(", ", roleCan));
            }
            if (Routing.MaxSessionMinutes < 0 || Routing.MaxSessionMinutes > 43200) e.Add("routing.maxSessionMinutes must be between 1 and 43200 (30 days), or 0 for the default 720");
            foreach (KeyValuePair<string, PolicyGroup> g in Groups)
            {
                if (!NameRe.IsMatch(g.Key)) e.Add("group name '" + g.Key + "' must be lowercase letters, digits, . _ -");
                if (g.Value == null) e.Add("group '" + g.Key + "' is empty");
            }
            foreach (KeyValuePair<string, PolicySite> s in Sites) if (!NameRe.IsMatch(s.Key)) e.Add("site name '" + s.Key + "' is not valid");
            string[] protocols = { "rdp", "ssh", "vnc", "http", "https", "tcp", "db", "k8s" };
            foreach (KeyValuePair<string, PolicyResource> r in Resources)
            {
                if (!NameRe.IsMatch(r.Key)) e.Add("resource name '" + r.Key + "' is not valid");
                PolicyResource v = r.Value;
                if (v == null) { e.Add("resource '" + r.Key + "' is empty"); continue; }
                if (v.Site == null || !Sites.ContainsKey(v.Site)) e.Add("resource '" + r.Key + "': site '" + v.Site + "' is not defined in sites");
                if (v.Public && v.Cidr != null) e.Add("resource '" + r.Key + "': a subnet resource cannot be public");
                if (v.Browser && (v.Cidr != null || (v.Protocol != "http" && v.Protocol != "https"))) e.Add("resource '" + r.Key + "': browser access needs protocol http or https (and no cidr)");
                if (v.InjectHeaders != null)
                {
                    if (!v.Browser) e.Add("resource '" + r.Key + "': injectHeaders needs browser: true (headers are added by the server's browser proxy)");
                    if (v.InjectHeaders.Count > 16) e.Add("resource '" + r.Key + "': at most 16 injectHeaders");
                    foreach (KeyValuePair<string, string> ih in v.InjectHeaders)
                    {
                        if (!Regex.IsMatch(ih.Key, "^[A-Za-z0-9-]{1,64}$") || ih.Key.StartsWith("X-Keyway-", StringComparison.OrdinalIgnoreCase) || ih.Key.Equals("Host", StringComparison.OrdinalIgnoreCase) || ih.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) || ih.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) || ih.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase))
                            e.Add("resource '" + r.Key + "': injectHeaders name '" + ih.Key + "' is not allowed");
                        if (ih.Value == null || !Regex.IsMatch(ih.Value, "^secret:[a-z0-9][a-z0-9._-]{0,62}$")) e.Add("resource '" + r.Key + "': injectHeaders values are secret:NAME (store it with keyway-server secrets set NAME)");
                    }
                }
                if (v.Cidr != null)
                {
                    System.Net.IPNetwork net;
                    if (v.Address != null) e.Add("resource '" + r.Key + "': give either address or cidr, not both");
                    if (!Cidr.TryNetwork(v.Cidr, out net)) e.Add("resource '" + r.Key + "': cidr must look like 10.0.4.0/24 or fd00:1::/64");
                    if (!Cidr.ValidPorts(v.Ports)) e.Add("resource '" + r.Key + "': a cidr resource needs ports, e.g. \"22,443,8000-8100\"");
                    if (v.Mac != null) e.Add("resource '" + r.Key + "': mac (Wake-on-LAN) needs a single address, not a cidr");
                }
                else if (v.Ports != null) e.Add("resource '" + r.Key + "': ports are only for cidr resources");
                else if (string.IsNullOrEmpty(v.Address)) e.Add("resource '" + r.Key + "': address (host:port inside the site) or cidr + ports is required");
                else { try { string h; int port; Wire.SplitHostPort(v.Address, out h, out port); } catch (UserFacingException) { e.Add("resource '" + r.Key + "': address must be host:port"); } }
                if (v.Protocol == null || !protocols.Contains(v.Protocol)) e.Add("resource '" + r.Key + "': protocol must be one of " + string.Join(", ", protocols));
                if (v.Mac != null && !Regex.IsMatch(v.Mac, "^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")) e.Add("resource '" + r.Key + "': mac must look like 00:11:22:33:44:55");
            }
            HashSet<string> ruleNames = new HashSet<string>();
            for (int i = 0; i < Rules.Count; i++)
            {
                PolicyRule r = Rules[i];
                string where = "rule #" + (i + 1) + (r != null && r.Name != null ? " '" + r.Name + "'" : "");
                if (r == null) { e.Add(where + " is empty"); continue; }
                if (string.IsNullOrEmpty(r.Name) || !NameRe.IsMatch(r.Name)) e.Add(where + ": name is required (lowercase)");
                else if (!ruleNames.Add(r.Name)) e.Add(where + ": duplicate rule name");
                if (r.Who == null || r.Who.Count == 0) e.Add(where + ": who is required");
                else foreach (string w in r.Who)
                    {
                        if (w == "*") continue;
                        if (w.StartsWith("tag:")) { if (!NameRe.IsMatch(w.Substring(4))) e.Add(where + ": tag '" + w.Substring(4) + "' is not valid"); continue; }
                        if (w.StartsWith("site:")) { if (!Sites.ContainsKey(w.Substring(5))) e.Add(where + ": unknown site '" + w.Substring(5) + "' (site: in who means that site's connectors, for site-to-site)"); continue; }
                        if (w.StartsWith("group:")) { if (!Groups.ContainsKey(w.Substring(6))) e.Add(where + ": unknown group '" + w.Substring(6) + "'"); }
                        else if (!w.StartsWith("user:")) e.Add(where + ": who entries are user:<name>, group:<name>, tag:<device tag>, site:<name> (connectors) or *");
                    }
                if (r.To == null || r.To.Count == 0) e.Add(where + ": to is required");
                else foreach (string t in r.To)
                    {
                        if (t == "*" || t.StartsWith("tag:")) continue;
                        if (t.StartsWith("share:")) { if (!Regex.IsMatch(t, "^share:(\\*|\\*/[a-z0-9][a-z0-9._-]{0,62}|[a-z0-9][a-z0-9._-]{0,62}/(\\*|[a-z0-9][a-z0-9._-]{0,62}))$")) e.Add(where + ": share entries are share:*, share:*/NAME (e.g. share:*/inbox for file sending), share:USER/* or share:USER/NAME"); continue; }
                        if (t.StartsWith("exit:")) { if (!Regex.IsMatch(t, "^exit:(\\*|[a-z0-9][a-z0-9._-]{0,62})$")) e.Add(where + ": exit entries are exit:* or exit:CONNECTOR-NAME"); continue; }
                        if (t.StartsWith("resource:")) { if (!Resources.ContainsKey(t.Substring(9))) e.Add(where + ": unknown resource '" + t.Substring(9) + "'"); }
                        else if (t.StartsWith("site:")) { if (!Sites.ContainsKey(t.Substring(5))) e.Add(where + ": unknown site '" + t.Substring(5) + "'"); }
                        else e.Add(where + ": to entries are resource:<name>, tag:<tag>, site:<name>, share:..., exit:... or *");
                    }
                if (r.Credential != null && r.Credential != "none" && r.Credential != "broker") e.Add(where + ": credential must be none or broker");
                if (r.Jit != null && (r.Jit.MaxMinutes < 1 || r.Jit.MaxMinutes > 7 * 24 * 60)) e.Add(where + ": jit.maxMinutes must be 1..10080");
                if (r.Hours != null)
                {
                    try { ParseDays(r.Hours.Days); ParseTime(r.Hours.From); ParseTime(r.Hours.To); }
                    catch (FormatException ex) { e.Add(where + ": hours: " + ex.Message); }
                }
                if (r.Require != null && r.Require.MfaWithinMinutes < 0) e.Add(where + ": require.mfaWithinMinutes can't be negative");
                if (r.Require != null && r.Require.Posture != null) foreach (string x in r.Require.Posture.Validate()) e.Add(where + ": require.posture: " + x);
                if (r.As != null && r.As != "{user}" && !Regex.IsMatch(r.As, "^[a-z_][a-z0-9_.-]{0,31}$")) e.Add(where + ": as must be an account name or {user}");
                if (r.Ssh != null)
                {
                    if (r.Ssh.ForceCommand != null && (r.Ssh.ForceCommand.Length == 0 || r.Ssh.ForceCommand.Length > 1000 || r.Ssh.ForceCommand.IndexOfAny(new char[] { '\n', '\r', '\0' }) >= 0)) e.Add(where + ": ssh.forceCommand must be one line, 1-1000 characters");
                    if (r.Ssh.ExtraPrincipals != null) foreach (string x in r.Ssh.ExtraPrincipals) if (!Regex.IsMatch(x.Replace("{user}", "u"), "^[a-z_][a-z0-9_.-]{0,31}$")) e.Add(where + ": ssh.extraPrincipals entry '" + x + "' is not an account name");
                    if (r.Ssh.SourceAddress != null) foreach (string x in r.Ssh.SourceAddress.Split(',')) { System.Net.IPNetwork sn; if (!Cidr.TryNetwork(x.Trim(), out sn)) e.Add(where + ": ssh.sourceAddress must be CIDRs separated by commas"); }
                }
            }
            return e;
        }

        internal static HashSet<DayOfWeek> ParseDays(string s)
        {
            HashSet<DayOfWeek> d = new HashSet<DayOfWeek>();
            string[] names = { "sun", "mon", "tue", "wed", "thu", "fri", "sat" };
            if (string.IsNullOrEmpty(s) || s == "*") { for (int i = 0; i < 7; i++) d.Add((DayOfWeek)i); return d; }
            foreach (string part in s.ToLowerInvariant().Split(','))
            {
                string[] ab = part.Trim().Split('-');
                int a = Array.IndexOf(names, ab[0].Trim()), b = ab.Length > 1 ? Array.IndexOf(names, ab[1].Trim()) : a;
                if (a < 0 || b < 0) throw new FormatException("days like Mon-Fri or Mon,Wed,Sat");
                for (int i = a; ; i = (i + 1) % 7) { d.Add((DayOfWeek)i); if (i == b) break; }
            }
            return d;
        }

        internal static TimeSpan ParseTime(string s)
        {
            if (string.IsNullOrEmpty(s)) return TimeSpan.Zero;
            TimeSpan t;
            if (!TimeSpan.TryParseExact(s, "hh\\:mm", CultureInfo.InvariantCulture, out t)) throw new FormatException("times like 08:00 (UTC)");
            return t;
        }

        // ---------------- evaluation ----------------

        public IEnumerable<string> GroupsOf(string user, IEnumerable<string> extraGroups)
        {
            HashSet<string> g = new HashSet<string>(extraGroups ?? new string[0]);
            foreach (KeyValuePair<string, PolicyGroup> kv in Groups)
                if (kv.Value.Users != null && kv.Value.Users.Contains(user)) g.Add(kv.Key);
            return g;
        }

        bool WhoMatches(PolicyRule r, Subject s)
        {
            if (s.Site != null) return r.Who.Contains("site:" + s.Site);   // A5: connectors match only site:X, never * or groups
            foreach (string w in r.Who)
            {
                if (w == "*") return true;
                if (w == "user:" + s.User) return true;
                if (w.StartsWith("tag:") && s.Tags != null && s.Tags.Contains(w.Substring(4))) return true;   // A12 device tags
                if (w.StartsWith("group:") && s.Groups.Contains(w.Substring(6))) return true;
            }
            return false;
        }

        bool ToMatches(PolicyRule r, string name, PolicyResource res)
        {
            foreach (string t in r.To)
            {
                if (t == "*") return true;
                if (t == "resource:" + name) return true;
                if (t == "site:" + res.Site) return true;
                if (t.StartsWith("tag:") && res.Tags != null && res.Tags.Contains(t.Substring(4))) return true;
            }
            return false;
        }

        public Decision Evaluate(Subject s, string resourceName)
        {
            PolicyResource res;
            if (resourceName == null || !Resources.TryGetValue(resourceName, out res))
                return Decision.Deny(null, "There is no resource named '" + resourceName + "'.", "List what you can reach with `keyway ls`.", false);
            Decision best = null;
            foreach (PolicyRule r in Rules)
            {
                if (!WhoMatches(r, s) || !ToMatches(r, resourceName, res)) continue;
                Decision d = Check(r, s, resourceName);
                if (d.Allowed) return d;
                if (best == null || d.Rank > best.Rank) best = d;
            }
            return best ?? Decision.Deny(null, "No rule gives you access to '" + resourceName + "'.", "Ask your Keyway admin to add you to a group with access.", false);
        }

        Decision Check(PolicyRule r, Subject s, string resourceName)
        {
            DateTime now = Clock.Now();
            if (r.Require != null && r.Require.SignedDevice && !s.DeviceSigned)
                return Decision.Deny(r, "Rule '" + r.Name + "' needs a device approved (signed) by an admin.", "Ask an admin to run `keyway-server nodes sign <device>`.", true, 1);
            if (r.Require != null && r.Require.Posture != null)
            {
                string why = r.Require.Posture.Check(s.Posture, Clock.Unix());
                if (why != null)
                    return Decision.Deny(r, "Rule '" + r.Name + "' needs a compliant device: " + why + ".", "Fix it, then run `keyway posture` to report again (facts are self-reported by the device), or ask an admin.", true, 1);
            }
            if (r.Hours != null)
            {
                HashSet<DayOfWeek> days = ParseDays(r.Hours.Days);
                TimeSpan from = ParseTime(r.Hours.From), to = ParseTime(r.Hours.To);
                bool inTime = to == TimeSpan.Zero && from == TimeSpan.Zero ? true :
                    (from <= to ? now.TimeOfDay >= from && now.TimeOfDay < to : now.TimeOfDay >= from || now.TimeOfDay < to);
                if (!days.Contains(now.DayOfWeek) || !inTime)
                    return Decision.Deny(r, "Rule '" + r.Name + "' allows access only " + (r.Hours.Days ?? "every day") + " " + (r.Hours.From ?? "00:00") + "-" + (r.Hours.To ?? "24:00") + " UTC.", "Try again within those hours or request an exception.", true, 2);
            }
            if (r.ExpireUnusedDays > 0)
            {
                // A22: count from the last use, or from when the server first saw the user eligible (whichever is later,
                // so a user removed and re-added starts fresh). Neither known yet = the server has not recorded it; no expiry.
                long last = 0, since = 0, from;
                if (s.LastUsed != null) s.LastUsed.TryGetValue(r.Name, out last);
                if (s.EligibleSince != null) s.EligibleSince.TryGetValue(r.Name, out since);
                from = Math.Max(last, since);
                if (from > 0 && Clock.Unix() - from > r.ExpireUnusedDays * 86400L)
                    return Decision.Deny(r, "Your access through rule '" + r.Name + "' expired after " + r.ExpireUnusedDays + " days without use (F24/A22).", "Ask an admin to renew it: keyway-server access renew --user " + s.User + " --rule " + r.Name, true, 1);
            }
            if (r.Jit != null)
            {
                bool approved = s.ApprovedUntil != null && s.ApprovedUntil.ContainsKey(resourceName) && s.ApprovedUntil[resourceName] > Clock.Unix();
                if (!approved)
                {
                    Decision d = Decision.Deny(r, "Rule '" + r.Name + "' gives just-in-time access: request it first" + (r.Jit.Approval ? " (an admin approves it)" : "") + ".",
                        "Run `keyway request " + resourceName + " --minutes " + r.Jit.MaxMinutes + " --reason \"...\"`.", true, 3);
                    d.NeedsApproval = true;
                    return d;
                }
            }
            if (r.Require != null && r.Require.MfaWithinMinutes > 0)
            {
                if (s.MfaAt == 0 || Clock.Unix() - s.MfaAt > r.Require.MfaWithinMinutes * 60L)
                {
                    Decision d = Decision.Deny(r, "Rule '" + r.Name + "' needs a fresh MFA check (within " + r.Require.MfaWithinMinutes + " minutes).", "Run `keyway mfa verify` with the code from your authenticator app.", true, 4);
                    d.NeedsMfa = true;
                    return d;
                }
            }
            Decision ok = new Decision();
            ok.Allowed = true; ok.Rule = r.Name; ok.Account = r.As == "{user}" ? s.User : r.As;   // F14 per-person account
            ok.Ssh = r.Ssh; ok.Credential = r.Credential ?? "none"; ok.Record = r.Record;
            ok.Reason = "allowed by rule '" + r.Name + "'";
            return ok;
        }

        /// A4 shares and A6 exit nodes are not resources in this file: `to` names them as share:USER/NAME (share:*,
        /// share:USER/*) or exit:CONNECTOR (exit:*). A bare "*" does NOT include them; they must be named. The owner of a
        /// share may always reach it.
        public Decision EvaluateSpecial(Subject s, string kind, string owner, string name)
        {
            string label = kind == "share" ? owner + "/" + name : name;
            if (kind == "share" && owner == s.User) { Decision own = new Decision(); own.Allowed = true; own.Rule = "(owner)"; own.Reason = "your own share"; own.Credential = "none"; return own; }
            Decision best = null;
            foreach (PolicyRule r in Rules)
            {
                if (!WhoMatches(r, s)) continue;
                bool hit = false;
                foreach (string t in r.To)
                {
                    if (kind == "share" && (t == "share:*" || t == "share:*/" + name || t == "share:" + owner + "/*" || t == "share:" + owner + "/" + name)) hit = true;
                    if (kind == "exit" && (t == "exit:*" || t == "exit:" + name)) hit = true;
                }
                if (!hit) continue;
                Decision d = Check(r, s, kind + ":" + label);
                if (d.Allowed) return d;
                if (best == null || d.Rank > best.Rank) best = d;
            }
            return best ?? Decision.Deny(null, kind == "share" ? "No rule lets you reach " + owner + "'s share '" + name + "'." : "No rule lets you use exit node '" + name + "'.",
                "Ask your Keyway admin for a rule with to: [\"" + kind + ":" + label + "\"].", false);
        }

        /// F64: true when the rule that allowed this has no condition that needs the control plane at connect time.
        public bool Unconditional(string ruleName)
        {
            PolicyRule r = Rules.FirstOrDefault(x => x.Name == ruleName);
            return r != null && r.Jit == null && r.Hours == null && r.ExpireUnusedDays == 0 && !r.Record &&
                   (r.Require == null || (r.Require.MfaWithinMinutes == 0 && r.Require.Posture == null && !r.Require.SignedDevice));
        }

        /// Capability discovery (F25): what this subject can reach now, and what it could reach after MFA/approval.
        /// Resources no rule mentions for this subject are not listed at all.
        public List<Decision> Discover(Subject s)
        {
            List<Decision> r = new List<Decision>();
            foreach (string name in Resources.Keys.OrderBy(k => k, StringComparer.Ordinal))
            {
                Decision d = Evaluate(s, name);
                if (d.Allowed || d.Conditional) { d.Resource = name; d.Protocol = Resources[name].Protocol; d.Site = Resources[name].Site; r.Add(d); }
            }
            return r;
        }

        /// A22: the "tenant|user|rule" keys for every user eligible today under a rule with expireUnusedDays. The server
        /// records when it first sees each key (never at the user's own first use); see ControlServer.RecordEligibility.
        public HashSet<string> EligibleKeys(string tenant, IEnumerable<string> allUsers, Func<string, IEnumerable<string>> extraGroups)
        {
            HashSet<string> keys = new HashSet<string>();
            List<PolicyRule> expiring = Rules.Where(x => x.ExpireUnusedDays > 0).ToList();
            if (expiring.Count == 0) return keys;
            foreach (string u in allUsers)
            {
                Subject s = new Subject(u, GroupsOf(u, extraGroups(u)));
                foreach (PolicyRule r in expiring) if (WhoMatches(r, s)) keys.Add(tenant + "|" + u + "|" + r.Name);
            }
            return keys;
        }

        /// Report (F57): which users (by name) could reach a resource, ignoring MFA/hours/JIT conditions.
        public List<string> WhoCanReach(string resourceName, IEnumerable<string> allUsers, Func<string, IEnumerable<string>> extraGroups)
        {
            List<string> r = new List<string>();
            PolicyResource res;
            if (!Resources.TryGetValue(resourceName, out res)) return r;
            foreach (string u in allUsers)
            {
                Subject s = new Subject(u, GroupsOf(u, extraGroups(u)));
                if (Rules.Any(x => WhoMatches(x, s) && ToMatches(x, resourceName, res))) r.Add(u);
            }
            return r;
        }
    }

    public sealed class PolicyGroup { public List<string> Users { get; set; } public string GithubTeam { get; set; } }
    public sealed class PolicySite { public List<string> Connectors { get; set; } public string Description { get; set; } }
    public sealed class PolicyResource
    {
        public string Site { get; set; }
        public string Address { get; set; }
        public string Protocol { get; set; }
        public List<string> Tags { get; set; }
        public List<string> Accounts { get; set; }
        public string Description { get; set; }
        public string Mac { get; set; }
        /// T1: a subnet resource instead of one address, e.g. "10.0.4.0/24" with ports "22,443,8000-8100".
        public string Cidr { get; set; }
        public string Ports { get; set; }
        /// A13: true lets the site's connector publish it to the internet (keyway-connector run --publish). Anyone on the
        /// internet can then reach it, so this is an explicit, audited opt-in per resource.
        public bool Public { get; set; }
        /// A15: true lets people use this http/https resource from a browser through the server (/b/TENANT/NAME/), after
        /// SSO. Rules that need a device (posture, MFA step-up, signed device) never match browser sessions.
        public bool Browser { get; set; }
        /// F29: headers the server adds when it proxies browser access to this resource, e.g. { "Authorization":
        /// "secret:wiki-token" }. Values are names of secrets stored sealed on the server (`keyway-server secrets set`),
        /// never the secret itself; the browser never sees them. Only for browser resources.
        public Dictionary<string, string> InjectHeaders { get; set; }
    }
    public sealed class PolicyRule
    {
        public string Name { get; set; }
        public List<string> Who { get; set; }
        public List<string> To { get; set; }
        public string As { get; set; }
        public PolicyRequire Require { get; set; }
        public PolicyHours Hours { get; set; }
        public PolicyJit Jit { get; set; }
        public string Credential { get; set; }
        public bool Record { get; set; }
        public int ExpireUnusedDays { get; set; }
        public PolicySsh Ssh { get; set; }
    }
    /// F23: what an SSH certificate issued under this rule may do. extraPrincipals may use {user}, e.g. "{user}-sudo"
    /// for sudo-on-approval (put them on a JIT rule; map the principal to a sudo group on the server).
    public sealed class PolicySsh { public string ForceCommand { get; set; } public bool NoPty { get; set; } public List<string> ExtraPrincipals { get; set; } public string SourceAddress { get; set; } }
    public sealed class PolicySshSettings { public bool RequireRegisteredKeys { get; set; } }
    public sealed class PolicyDevices
    {
        /// A12: device keys expire this many days after enrollment or re-auth (0 = never).
        public int KeyExpiryDays { get; set; }
        /// A12: ephemeral devices are removed after being offline this long (0 = 30 minutes).
        public int EphemeralOfflineMinutes { get; set; }
        public int EffectiveEphemeralMinutes() { return EphemeralOfflineMinutes > 0 ? EphemeralOfflineMinutes : 30; }
        /// F64: hours an offline grant stays valid (0 = off). Only for rules without MFA, JIT, hours, expiry, posture or recording.
        public int OfflineHours { get; set; }
    }
    public sealed class PolicyIdentity { public OidcSettings Oidc { get; set; } }
    public sealed class PolicyRole { public List<string> Who { get; set; } public List<string> Sites { get; set; } public List<string> Can { get; set; } }
    public sealed class PolicyRequire { public int MfaWithinMinutes { get; set; } public bool SignedDevice { get; set; } public PostureRequirement Posture { get; set; } }
    public sealed class PolicyHours { public string Days { get; set; } public string From { get; set; } public string To { get; set; } }
    public sealed class PolicyJit { public int MaxMinutes { get; set; } public bool Approval { get; set; } }
    public sealed class PolicyCrypto
    {
        public PolicyCrypto() { RequirePq = true; }
        public bool RequirePq { get; set; }
        public string Profile { get; set; }
    }
    public sealed class PolicyRouting
    {
        public string Relays { get; set; }
        public List<string> OwnRelays { get; set; }
        public bool PreferDirect { get; set; }
        /// Maximum lifetime of one session in minutes (A10); 0 = the default 720 (12 h). The connector enforces it.
        public int MaxSessionMinutes { get; set; }
        public const int DefaultMaxSessionMinutes = 720;
        public int EffectiveMaxSessionMinutes() { return MaxSessionMinutes > 0 ? MaxSessionMinutes : DefaultMaxSessionMinutes; }
    }
    public sealed class PolicyCommands { public List<string> NeedApproval { get; set; } }
    public sealed class PolicyMaintenance { public string Window { get; set; } public string BackupCommand { get; set; } public int BackupMaxAgeHours { get; set; } }
    public sealed class PolicyAlerts
    {
        public string Webhook { get; set; } public int OfflineAfterMinutes { get; set; } public bool Anomalies { get; set; }
        public int RunSilentMinutes { get; set; }    // R2: a run whose agent stops listing it as running for this long is lost (default 10)
        public int RunDeadlineHours { get; set; }    // R2: no run stays "sent" longer than this, even while reported running (default 24, at most 72)
    }
    /// A18: stream audit entries to a SIEM. syslog: udp://HOST:514, tcp://HOST:601 or tls://HOST:6514 (RFC 5424, octet
    /// counting on streams). https: a URL that takes POSTed JSON arrays (Splunk HEC, Elastic, Loki, a collector); its token
    /// comes from the server's environment variable named by tokenEnv, never from this file.
    public sealed class PolicySiem
    {
        public string Syslog { get; set; } public string Https { get; set; } public string TokenEnv { get; set; }
        public int MaxLagMinutes { get; set; }       // R4: alert and audit (siem.lag) when the export trails the audit log this long (default 15)
        public int MaxMessageBytes { get; set; }     // R4: RELP messages are cut to this size (default 8192, rsyslog imrelp's default limit)
        public string ClientCert { get; set; }       // vote 13: "generated" = show the organization's own client certificate on tls:// and relps://
    }

    public sealed class Subject
    {
        public string User;
        public string Site;   // A5: set only when the caller is a connector (site-to-site)
        public HashSet<string> Groups;
        public bool DeviceSigned;
        public long MfaAt;
        public Dictionary<string, long> ApprovedUntil;
        public Dictionary<string, long> LastUsed;
        public Dictionary<string, long> EligibleSince;   // A22, keyed by rule name
        public HashSet<string> Tags;                       // A12 device tags
        public PostureFacts Posture;                       // A9 self-reported device facts
        public Subject(string user, IEnumerable<string> groups) { User = user; Groups = new HashSet<string>(groups); }
    }

    public sealed class Decision
    {
        public bool Allowed { get; set; }
        public bool Conditional { get; set; }
        public bool NeedsMfa { get; set; }
        public bool NeedsApproval { get; set; }
        public string Resource { get; set; }
        public string Protocol { get; set; }
        public string Site { get; set; }
        public string Rule { get; set; }
        public string Account { get; set; }
        public string Credential { get; set; }
        public bool Record { get; set; }
        [JsonIgnore] public PolicySsh Ssh { get; set; }
        public string Reason { get; set; }
        public string Hint { get; set; }
        [JsonIgnore] public int Rank { get; set; }

        public static Decision Deny(PolicyRule r, string reason, string hint, bool conditional, int rank = 0)
        {
            Decision d = new Decision();
            d.Rule = r == null ? null : r.Name; d.Reason = reason; d.Hint = hint; d.Conditional = conditional; d.Rank = rank;
            return d;
        }
    }
}
