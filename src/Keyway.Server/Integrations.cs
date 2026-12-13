// SPDX-License-Identifier: AGPL-3.0-only
// Alerts by webhook (F: alerting) and GitHub team sync (F: identity from GitHub teams, like the current gh-sync).
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;

namespace Keyway.Server
{
    public static class Webhook
    {
        /// Test hook: when set, receives (url, json) instead of a real POST.
        public static Action<string, string> Override;

        public static bool AllowedUrl(string url)
        {
            Uri u;
            if (!Uri.TryCreate(url, UriKind.Absolute, out u)) return false;
            if (u.Scheme == "https") return true;
            return u.Scheme == "http" && u.IsLoopback;   // plain http only to a local receiver
        }

        public static void Post(string url, string text, JsonObject details)
        {
            if (string.IsNullOrEmpty(url) || !AllowedUrl(url)) return;
            JsonObject o = new JsonObject();
            o["text"] = "[keyway] " + text;              // "text" works for Slack, Mattermost, Teams workflows, Discord (content)
            o["content"] = "[keyway] " + text;
            if (details != null) o["details"] = details.DeepClone();
            string json = o.ToJsonString();
            if (Override != null) { Override(url, json); return; }
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    using (HttpClient h = new HttpClient())
                    {
                        h.Timeout = TimeSpan.FromSeconds(10);
                        h.PostAsync(url, new StringContent(json, Encoding.UTF8, "application/json")).Wait();
                    }
                }
                catch (Exception e) { Log.Warn("webhook failed: " + e.GetBaseException().Message); }
            });
        }
    }

    public static class GitHubSync
    {
        public const int FailClosedDays = 7;

        /// Fetches members of every group that names a githubTeam ("org/team"). `get` returns the response body for a URL.
        /// Returns group -> lowercase logins. Throws if any team can't be read (the previous result stays in force).
        public static Dictionary<string, List<string>> Fetch(Policy p, Func<string, string> get)
        {
            Dictionary<string, List<string>> r = new Dictionary<string, List<string>>();
            foreach (KeyValuePair<string, PolicyGroup> g in p.Groups)
            {
                if (string.IsNullOrEmpty(g.Value.GithubTeam)) continue;
                string[] ot = g.Value.GithubTeam.Split('/');
                if (ot.Length != 2) throw new UserFacingException("githubTeam for group '" + g.Key + "' must be org/team", "");
                List<string> members = new List<string>();
                for (int page = 1; page <= 50; page++)
                {
                    string url = "https://api.github.com/orgs/" + Uri.EscapeDataString(ot[0]) + "/teams/" + Uri.EscapeDataString(ot[1]) + "/members?per_page=100&page=" + page;
                    JsonArray a = JsonNode.Parse(get(url)) as JsonArray;
                    if (a == null) throw new UserFacingException("GitHub returned an unexpected answer for " + g.Value.GithubTeam, "");
                    foreach (JsonNode m in a) members.Add(((string)m["login"]).ToLowerInvariant());
                    if (a.Count < 100) break;
                }
                r[g.Key] = members;
            }
            return r;
        }

        public static Func<string, string> RealGetter(string token)
        {
            return delegate (string url)
            {
                using (HttpClient h = new HttpClient())
                {
                    h.Timeout = TimeSpan.FromSeconds(20);
                    h.DefaultRequestHeaders.Add("User-Agent", "keyway-sync");
                    h.DefaultRequestHeaders.Add("Accept", "application/vnd.github+json");
                    h.DefaultRequestHeaders.Add("Authorization", "Bearer " + token);
                    HttpResponseMessage resp = h.GetAsync(url).Result;
                    string body = resp.Content.ReadAsStringAsync().Result;
                    if (!resp.IsSuccessStatusCode) throw new UserFacingException("GitHub API " + (int)resp.StatusCode + " for " + url, "Check the token's read:org scope.");
                    return body;
                }
            };
        }

        /// Synced memberships apply only while fresh: after 7 days without a successful sync they are ignored (fail closed).
        public static IEnumerable<string> GroupsFor(Tenant t, string user)
        {
            if (t == null || t.SyncedGroups == null || Clock.Unix() - t.SyncedAt > FailClosedDays * 86400L) return new string[0];
            return t.SyncedGroups.Where(kv => kv.Value.Contains(user)).Select(kv => kv.Key).ToList();
        }
    }
}
