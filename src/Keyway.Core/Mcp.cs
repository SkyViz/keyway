// SPDX-License-Identifier: Apache-2.0
// F62: a minimal Model Context Protocol server (JSON-RPC 2.0 over stdio, one message per line): initialize, ping,
// tools/list, tools/call. Tools are supplied by the program: `keyway mcp` (the user's own access) and
// `keyway-server mcp` (read-only administration). Write tools are listed only when the program enables them.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;

namespace Keyway.Core
{
    public sealed class McpTool
    {
        public string Name, Description;
        public bool Write;
        public string[] Props = new string[0];      // "name:type" (string, integer, boolean)
        public string[] Required = new string[0];
        public Func<JsonObject, JsonNode> Run;
        public McpTool(string name, string description, bool write, string[] props, string[] required, Func<JsonObject, JsonNode> run)
        { Name = name; Description = description; Write = write; Props = props ?? new string[0]; Required = required ?? new string[0]; Run = run; }
    }

    public sealed class McpServer
    {
        public const string ProtocolVersion = "2025-06-18";
        readonly string name, instructions;
        readonly List<McpTool> tools;

        public McpServer(string name, string instructions, IEnumerable<McpTool> tools) { this.name = name; this.instructions = instructions; this.tools = tools.ToList(); }

        static JsonObject Reply(JsonNode id, JsonObject result, int code, string error)
        {
            JsonObject r = new JsonObject(); r["jsonrpc"] = "2.0"; r["id"] = id == null ? null : id.DeepClone();
            if (error != null) { JsonObject e = new JsonObject(); e["code"] = code; e["message"] = error; r["error"] = e; }
            else r["result"] = result;
            return r;
        }

        /// One request in, one response out (null for notifications).
        public JsonObject Handle(JsonObject req)
        {
            JsonNode id = req["id"];
            string method = (string)req["method"];
            JsonObject prm = req["params"] as JsonObject ?? new JsonObject();
            if (id == null) return null;   // notifications (e.g. notifications/initialized) get no reply
            switch (method)
            {
                case "initialize":
                    {
                        JsonObject r = new JsonObject();
                        r["protocolVersion"] = ProtocolVersion;
                        JsonObject caps = new JsonObject(); caps["tools"] = new JsonObject(); r["capabilities"] = caps;
                        JsonObject info = new JsonObject(); info["name"] = name; info["version"] = "1"; r["serverInfo"] = info;
                        r["instructions"] = instructions;
                        return Reply(id, r, 0, null);
                    }
                case "ping": return Reply(id, new JsonObject(), 0, null);
                case "tools/list":
                    {
                        JsonArray a = new JsonArray();
                        foreach (McpTool t in tools)
                        {
                            JsonObject o = new JsonObject(); o["name"] = t.Name; o["description"] = t.Description;
                            JsonObject schema = new JsonObject(); schema["type"] = "object";
                            JsonObject props = new JsonObject();
                            foreach (string pr in t.Props) { string[] nt = pr.Split(':'); JsonObject x = new JsonObject(); x["type"] = nt[1]; props[nt[0]] = x; }
                            schema["properties"] = props;
                            schema["required"] = new JsonArray(t.Required.Select(x => (JsonNode)JsonValue.Create(x)).ToArray());
                            schema["additionalProperties"] = false;
                            o["inputSchema"] = schema;
                            JsonObject ann = new JsonObject(); ann["readOnlyHint"] = !t.Write; ann["destructiveHint"] = t.Write; o["annotations"] = ann;
                            a.Add(o);
                        }
                        JsonObject r = new JsonObject(); r["tools"] = a;
                        return Reply(id, r, 0, null);
                    }
                case "tools/call":
                    {
                        McpTool t = tools.FirstOrDefault(x => x.Name == (string)prm["name"]);
                        if (t == null) return Reply(id, null, -32602, "unknown tool " + (string)prm["name"]);
                        JsonObject args = prm["arguments"] as JsonObject ?? new JsonObject();
                        JsonObject p = new JsonObject();
                        foreach (string pr in t.Props) { string n = pr.Split(':')[0]; if (args[n] != null) p[n] = args[n].DeepClone(); }
                        foreach (string rq in t.Required) if (p[rq] == null) return Reply(id, null, -32602, "missing argument " + rq);
                        JsonObject r = new JsonObject();
                        JsonArray content = new JsonArray();
                        JsonObject c = new JsonObject(); c["type"] = "text";
                        try { JsonNode res = t.Run(p); c["text"] = res == null ? "null" : res.ToJsonString(); r["isError"] = false; }
                        catch (UserFacingException e) { c["text"] = e.Message + (string.IsNullOrEmpty(e.Hint) ? "" : " (" + e.Hint + ")"); r["isError"] = true; }
                        content.Add(c); r["content"] = content;
                        return Reply(id, r, 0, null);
                    }
            }
            return Reply(id, null, -32601, "method not found: " + method);
        }

        public void Run(TextReader input, TextWriter output)
        {
            string line;
            while ((line = input.ReadLine()) != null)
            {
                if (line.Trim().Length == 0) continue;
                JsonObject resp;
                try
                {
                    JsonObject req = JsonNode.Parse(line) as JsonObject;
                    resp = req == null ? Reply(null, null, -32600, "invalid request") : Handle(req);
                }
                catch (Exception e) { resp = Reply(null, null, -32700, "parse error: " + e.Message); }
                if (resp != null) { output.WriteLine(resp.ToJsonString()); output.Flush(); }
            }
        }
    }
}
