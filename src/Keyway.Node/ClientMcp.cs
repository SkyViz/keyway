// SPDX-License-Identifier: Apache-2.0
// F62: `keyway mcp`, the user's own Keyway access for AI agents over MCP. The agent acts as this device and user:
// every call goes to the control plane, which applies policy (MFA, approvals, hours, posture) and audits it, exactly
// as for the CLI. Read-only unless `--allow-connect`, which adds opening local forwards and asking for JIT access.
// Forwards listen on 127.0.0.1 only and close when the MCP server exits.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Node
{
    public sealed class ClientMcp : IDisposable
    {
        readonly Client c;
        readonly Dictionary<int, TcpListener> forwards = new Dictionary<int, TcpListener>();
        public McpServer Server { get; private set; }

        public ClientMcp(Client c, bool allowConnect)
        {
            this.c = c;
            List<McpTool> t = new List<McpTool>();
            t.Add(new McpTool("keyway_ls", "Resources this user can reach now or on a condition (MFA, approval), with the reason and next step.", false, null, null,
                delegate (JsonObject p) { return c.Call("ls", null); }));
            t.Add(new McpTool("keyway_status", "Who this device is signed in as, its groups and the server it uses.", false, null, null,
                delegate (JsonObject p) { return c.Call("whoami", null); }));
            t.Add(new McpTool("keyway_forwards", "Local forwards this MCP server has open (port -> resource).", false, null, null,
                delegate (JsonObject p) { JsonArray a = new JsonArray(); lock (forwards) foreach (KeyValuePair<int, TcpListener> kv in forwards) { JsonObject o = new JsonObject(); o["port"] = kv.Key; a.Add(o); } return a; }));
            if (allowConnect)
            {
                t.Add(new McpTool("keyway_forward", "Open a local forward (127.0.0.1:PORT) to a resource; each connection through it is a policy-checked, audited session. Returns the port.", true,
                    new string[] { "resource:string", "port:integer" }, new string[] { "resource" }, Forward));
                t.Add(new McpTool("keyway_close_forward", "Close a forward opened by keyway_forward.", true, new string[] { "port:integer" }, new string[] { "port" },
                    delegate (JsonObject p) { TcpListener l; lock (forwards) { if (forwards.TryGetValue((int)p["port"], out l)) forwards.Remove((int)p["port"]); } if (l != null) l.Stop(); JsonObject o = new JsonObject(); o["closed"] = l != null; return o; }));
                t.Add(new McpTool("keyway_request", "Ask for just-in-time access to a resource; an admin may need to approve.", true,
                    new string[] { "resource:string", "reason:string", "minutes:integer" }, new string[] { "resource", "reason" },
                    delegate (JsonObject p) { if (p["minutes"] == null) p["minutes"] = 60; return c.Call("request", p); }));
            }
            Server = new McpServer("keyway", "Keyway zero-trust access as this device's user (EXPERIMENTAL, UNAUDITED). Policy decides every connection." +
                (allowConnect ? "" : " Read-only: start with --allow-connect to open forwards or request access."), t);
        }

        JsonNode Forward(JsonObject p)
        {
            string res = (string)p["resource"];
            JsonArray ls = (JsonArray)c.Call("ls", null);
            JsonNode entry = ls.FirstOrDefault(x => (string)x["resource"] == res);
            if (entry == null) throw new UserFacingException("No resource named " + res + " is visible to you.", "Use keyway_ls.");
            int want = p["port"] == null ? 0 : (int)p["port"];
            if (want != 0 && (want < 1024 || want > 65535)) throw new UserFacingException("Ports 1024-65535 only.", "");
            TcpListener l = c.Forward(res, want, delegate (string m) { Log.Info(m); });
            int port = ((IPEndPoint)l.LocalEndpoint).Port;
            lock (forwards) forwards[port] = l;
            JsonObject o = new JsonObject(); o["resource"] = res; o["address"] = "127.0.0.1:" + port; o["access"] = entry.DeepClone();
            return o;
        }

        public void Dispose() { lock (forwards) { foreach (TcpListener l in forwards.Values) try { l.Stop(); } catch (Exception) { } forwards.Clear(); } }
    }
}
