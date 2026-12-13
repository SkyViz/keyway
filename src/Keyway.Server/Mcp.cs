// SPDX-License-Identifier: AGPL-3.0-only
// F62: `keyway-server mcp`, administration tools for AI agents over MCP. Read-only by default; `--allow-writes` adds
// ending a session. It talks to the server through the same admin channel as the CLI (with this machine's root
// key), so every write is validated and audited like a CLI command. No tool returns keys, tokens or recordings.
using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Server
{
    public static class AdminMcp
    {
        /// P1: admin calls over the REST API with an API key (read scope is enough unless --allow-writes), so the MCP server
        /// never needs root.key. Audited as "apikey:NAME".
        public static Func<string, JsonObject, JsonNode> Rest(string baseUrl, string apiKey)
        {
            System.Net.Http.HttpClient http = new System.Net.Http.HttpClient();
            http.Timeout = TimeSpan.FromSeconds(30);
            string b = baseUrl.TrimEnd('/');
            return delegate (string method, JsonObject p)
            {
                string verb = "GET", path; string body = null;
                Func<string, string> q = delegate (string n) { return p[n] == null ? "" : n + "=" + Uri.EscapeDataString(p[n].ToString()); };
                switch (method)
                {
                    case "nodes.list": path = "/api/v1/nodes"; break;
                    case "sessions.list": path = "/api/v1/sessions"; break;
                    case "audit.list": path = "/api/v1/audit?" + q("limit"); break;
                    case "audit.verify": path = "/api/v1/audit/verify"; break;
                    case "policy.get": path = "/api/v1/policy"; break;
                    case "access.explain": path = "/api/v1/access/explain?" + q("user") + "&" + q("resource"); break;
                    case "runbook.list": path = "/api/v1/runs?" + q("limit"); break;
                    case "approvals.list": path = "/api/v1/approvals"; break;
                    case "sessions.kill": verb = "DELETE"; path = "/api/v1/sessions/" + Uri.EscapeDataString((string)p["sid"]); JsonObject o = new JsonObject(); o["reason"] = (string)p["reason"]; body = o.ToJsonString(); break;
                    default: throw new UserFacingException("Not available over the REST API: " + method, "");
                }
                System.Net.Http.HttpRequestMessage m = new System.Net.Http.HttpRequestMessage(new System.Net.Http.HttpMethod(verb), b + path);
                m.Headers.TryAddWithoutValidation("Authorization", "Bearer " + apiKey);
                if (body != null) m.Content = new System.Net.Http.StringContent(body, System.Text.Encoding.UTF8, "application/json");
                System.Net.Http.HttpResponseMessage r = http.SendAsync(m).GetAwaiter().GetResult();
                string text = r.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                if ((int)r.StatusCode != 200)
                {
                    string err = text;
                    try { err = (string)JsonNode.Parse(text)["error"] ?? text; } catch (Exception) { }
                    throw new UserFacingException("The Keyway API answered " + (int)r.StatusCode + ": " + err, (int)r.StatusCode == 403 ? "The API key lacks the scope named above (ending sessions needs sessions:write)." : "");
                }
                return JsonNode.Parse(text);
            };
        }

        public static McpServer Create(Func<string, JsonObject, JsonNode> admin, bool allowWrites)
        {
            List<McpTool> t = new List<McpTool>();
            Action<string, string, string, string[], string[]> add = delegate (string name, string desc, string method, string[] props, string[] req)
            { t.Add(new McpTool(name, desc, false, props, req, delegate (JsonObject p) { return admin(method, p); })); };
            add("keyway_nodes", "List enrolled devices, connectors and agents with online state, versions and key expiry.", "nodes.list", null, null);
            add("keyway_sessions", "List live sessions (who, which resource, route, since when).", "sessions.list", null, null);
            add("keyway_audit", "Recent audit log entries, newest first.", "audit.list", new string[] { "limit:integer" }, null);
            add("keyway_audit_verify", "Check the audit log's hash chain and signatures.", "audit.verify", null, null);
            add("keyway_policy", "The current access policy (JSON).", "policy.get", null, null);
            add("keyway_explain_access", "What a user may reach and why (rule, MFA, approval), evaluated without a device.", "access.explain", new string[] { "user:string", "resource:string" }, new string[] { "user" });
            add("keyway_runs", "Recent runbook, backup, patch and VM runs with results.", "runbook.list", new string[] { "limit:integer" }, null);
            add("keyway_approvals", "Just-in-time access requests and their state.", "approvals.list", null, null);
            if (allowWrites)
                t.Add(new McpTool("keyway_end_session", "End a live session now (audited).", true, new string[] { "sid:string", "reason:string" }, new string[] { "sid", "reason" },
                    delegate (JsonObject p) { return admin("sessions.kill", p); }));
            return new McpServer("keyway-server", "Keyway administration (EXPERIMENTAL, UNAUDITED). Tools are read-only" + (allowWrites ? ", except keyway_end_session." : "."), t);
        }
    }
}
