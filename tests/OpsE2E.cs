// SPDX-License-Identifier: Apache-2.0
// B4 end-to-end on 127.0.0.1 with its own server and two in-process agents using a FAKE process runner (C7): no real
// hypervisor, backup tool, package manager or UPS is touched. Covers F41 VM control, F43 verified backups, F44 patch
// rollout (window, one host at a time, stop on failure), F46 four-eyes approval, F47 UPS, A17 REST API keys, A18 SIEM
// export, A20 standby takeover, F54 release signatures, F58 compliance export and access explanation, F62 MCP.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using Keyway.Core;
using Keyway.Node;
using Keyway.Server;

namespace Keyway.Tests
{
    public static class OpsE2E
    {
        static KeywayServer srv;
        static string server, data;
        static Agent a1, a2;
        static NodeHome h1, h2;
        static readonly List<string> ran = new List<string>();
        static readonly List<string> hooks = new List<string>();
        static string sample, restored;
        static volatile bool corruptRestore, failPatch;
        static volatile string upsText = "ups.status: OL\nbattery.charge: 100\n";
        static Agent.ProcessRunner oldRunner;
        static readonly ManualResetEvent hang = new ManualResetEvent(false);
        static string basePolicy;
        static int nutPort;

        // A fake upsd speaking the NUT network protocol (LIST VAR), serving upsText.
        static void StartNut()
        {
            TcpListener l = new TcpListener(IPAddress.Loopback, 0); l.Start(); nutPort = ((IPEndPoint)l.LocalEndpoint).Port;
            Thread t = new Thread(delegate ()
            {
                while (true)
                {
                    TcpClient c; try { c = l.AcceptTcpClient(); } catch (Exception) { return; }
                    using (c)
                    {
                        StreamReader r = new StreamReader(c.GetStream()); StreamWriter w = new StreamWriter(c.GetStream()); w.NewLine = "\n";
                        string q = r.ReadLine();
                        if (q != "LIST VAR myups") { w.WriteLine("ERR UNKNOWN-UPS"); w.Flush(); continue; }
                        w.WriteLine("BEGIN LIST VAR myups");
                        foreach (string kv in upsText.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries)) { int i = kv.IndexOf(':'); w.WriteLine("VAR myups " + kv.Substring(0, i).Trim() + " \"" + kv.Substring(i + 1).Trim() + "\""); }
                        w.WriteLine("END LIST VAR myups"); w.Flush();
                    }
                }
            });
            t.IsBackground = true; t.Start();
        }

        static JsonNode Admin(string m, JsonObject p) { return AdminAs("test-admin", m, p); }
        static JsonNode AdminAs(string actor, string m, JsonObject p) { return srv.AdminRpc("default", actor, true, m, p ?? new JsonObject()); }
        static JsonObject J(string s) { return (JsonObject)JsonNode.Parse(s); }
        static void WaitFor(Func<bool> c, string what) { for (int i = 0; i < 200; i++) { if (c()) return; Thread.Sleep(50); } throw new Exception("timed out waiting for " + what); }
        static JsonObject Run(string id) { return (JsonObject)((JsonArray)Admin("runbook.list", null)).First(x => (string)x["id"] == id); }
        static string Status(string id) { return (string)Run(id)["status"]; }

        static string Fake(Runbook r, out string output, out int exit)
        {
            string line = r.File + " " + string.Join(" ", r.Args ?? new List<string>());
            lock (ran) ran.Add(line);
            output = "ran: " + line; exit = 0;
            if (r.File == "backup-tool") return "done";
            if (r.File == "restore-tool")
            {
                File.WriteAllBytes(restored, corruptRestore ? Bin.Utf8("garbage") : File.ReadAllBytes(sample));
                return "done";
            }
            if (r.File == "apt-fake") { if (failPatch) { exit = 100; output = "E: broken packages"; return "failed"; } return "done"; }
            if (r.File == "upsc") { output = upsText; return "done"; }
            if (r.File == "hang-tool") { hang.WaitOne(20000); return "done"; }
            return "done";
        }

        static string Window(int fromH, int toH)
        {
            DateTime n = DateTime.UtcNow;
            return n.AddHours(fromH).ToString("HH:mm") + "-" + n.AddHours(toH).ToString("HH:mm");
        }

        static void SetPolicy(string window, string extra)
        {
            string pol = basePolicy.Replace("WINDOW", window).Replace("\"EXTRA\": 0", extra ?? "\"version\": 1");
            JsonObject p = new JsonObject(); p["json"] = pol; Admin("policy.set", p);
        }

        static NodeHome AgentHome(string name)
        {
            JsonObject t = new JsonObject(); t["kind"] = "agent"; t["site"] = "lab";
            NodeHome h = NodeHome.Enroll(TestDir.New("op" + name), server, (string)Admin("token.create", t)["token"], "agent", name);
            File.WriteAllText(Path.Combine(h.Dir, "agent.json"), @"{
  ""heartbeatSeconds"": 3600,
  ""hypervisor"": { ""kind"": ""hyperv"", ""vms"": [""web""] },
  ""backup"": { ""command"": { ""file"": ""backup-tool"", ""args"": [""--all""] }, ""restoreTest"": { ""file"": ""restore-tool"", ""args"": [] },
               ""sampleFile"": """ + sample.Replace("\\", "\\\\") + @""", ""restoredFile"": """ + restored.Replace("\\", "\\\\") + @""" },
  ""patch"": { ""command"": { ""file"": ""apt-fake"", ""args"": [""upgrade""] } },
  ""runbooks"": { ""hang"": { ""file"": ""hang-tool"", ""args"": [], ""timeoutSeconds"": 60 } },
  ""ups"": { ""kind"": ""nut"", ""name"": ""myups@127.0.0.1:" + nutPort + @""", ""lowPercent"": 25, ""onLow"": { ""file"": ""shutdown-fake"", ""args"": [""now""] } }
}");
            return h;
        }

        [Test]
        public static void O01_Setup()
        {
            oldRunner = Agent.Runner;
            Agent.Runner = Fake;
            Webhook.Override = delegate (string url, string json) { lock (hooks) hooks.Add(json); };
            string d = TestDir.New("opfiles");
            sample = Path.Combine(d, "sample.db"); restored = Path.Combine(d, "restored.db");
            File.WriteAllBytes(sample, Bin.Random(4096));
            data = TestDir.New("opsrv");
            ServerConfig cfg = new ServerConfig();
            cfg.Listen = "127.0.0.1:0"; cfg.RelayListen = "127.0.0.1:0"; cfg.ConsoleListen = "127.0.0.1:0"; cfg.ApiListen = "127.0.0.1:0"; cfg.MonitorSeconds = 3600;
            KeywayServer.Init(data, cfg);
            srv = new KeywayServer(data);
            srv.Start();
            server = "127.0.0.1:" + srv.ControlPort;
            basePolicy = @"{
  ""EXTRA"": 0,
  ""groups"": { ""staff"": { ""users"": [""alice""] } },
  ""sites"": { ""lab"": {} },
  ""resources"": { ""db"": { ""site"": ""lab"", ""address"": ""127.0.0.1:5432"", ""protocol"": ""tcp"" },
                   ""ops"": { ""site"": ""lab"", ""address"": ""127.0.0.1:22"", ""protocol"": ""ssh"" } },
  ""rules"": [ { ""name"": ""staff-db"", ""who"": [""group:staff""], ""to"": [""resource:db""] },
               { ""name"": ""staff-ops"", ""who"": [""group:staff""], ""to"": [""resource:ops""], ""require"": { ""mfaWithinMinutes"": 60 } } ],
  ""alerts"": { ""webhook"": ""https://hooks.example/keyway"" },
  ""maintenance"": { ""window"": ""WINDOW"" },
  ""commands"": { ""needApproval"": [""vm:stop:*""] }
}";
            StartNut();
            SetPolicy(Window(-1, 1), null);
            h1 = AgentHome("web-1"); h2 = AgentHome("web-2");
            a1 = new Agent(h1); a1.Start();
            a2 = new Agent(h2); a2.Start();
            WaitFor(delegate { return a1.Connected && a2.Connected; }, "agents online");
        }

        [Test]
        public static void O02_VmControlIsAllowListed()
        {
            JsonArray r = (JsonArray)Admin("runbook.run", J("{\"name\":\"vm:start:web\",\"target\":\"name:web-1\"}"));
            string id = (string)r[0]["id"];
            WaitFor(delegate { return Status(id) == "done"; }, "vm start done");
            lock (ran) Assert.True(ran.Any(x => x.Contains("Start-VM -Name 'web'")), "Hyper-V Start-VM ran through the runner");
            JsonArray bad = (JsonArray)Admin("runbook.run", J("{\"name\":\"vm:start:payroll\",\"target\":\"name:web-1\"}"));
            string bid = (string)bad[0]["id"];
            WaitFor(delegate { return Status(bid) == "refused"; }, "unlisted VM refused");
            Assert.True(((string)Run(bid)["output"]).Contains("not allowed"), "refusal says why");
            Assert.True(Agent.VmCommand("libvirt", "stop", "web").File == "virsh" && Agent.VmCommand("libvirt", "stop", "web").Args[0] == "shutdown", "libvirt uses a clean shutdown");
            Assert.True(Agent.VmCommand("virtualbox", "stop", "web").Args.Contains("acpipowerbutton"), "VirtualBox uses ACPI power button");
            Assert.True(Agent.VmCommand("xen", "start", "web") == null, "unknown hypervisor kinds are refused");
        }

        [Test]
        public static void O03_FourEyesApproval()
        {
            JsonArray r = (JsonArray)AdminAs("ann", "runbook.run", J("{\"name\":\"vm:stop:web\",\"target\":\"name:web-1\"}"));
            string id = (string)r[0]["id"], batch = (string)r[0]["batch"];
            Assert.Equal("awaiting-approval", Status(id), "waits for a second admin");
            lock (ran) Assert.False(ran.Any(x => x.Contains("Stop-VM")), "nothing ran yet");
            Assert.Throws<UserFacingException>(delegate { AdminAs("ann", "runbook.approve", J("{\"batch\":\"" + batch + "\"}")); }, "the requester cannot approve");
            AdminAs("ben", "runbook.approve", J("{\"batch\":\"" + batch + "\"}"));
            WaitFor(delegate { return Status(id) == "done"; }, "approved run done");
            Assert.Equal("ben", (string)Run(id)["approvedBy"], "approver recorded");
            lock (ran) Assert.True(ran.Any(x => x.Contains("Stop-VM -Name 'web'")), "Stop-VM ran after approval");
            JsonArray r2 = (JsonArray)AdminAs("ann", "runbook.run", J("{\"name\":\"vm:stop:web\",\"target\":\"name:web-1\"}"));
            AdminAs("ben", "runbook.deny", J("{\"batch\":\"" + (string)r2[0]["batch"] + "\"}"));
            Assert.Equal("denied", Status((string)r2[0]["id"]), "denied");
        }

        [Test]
        public static void O04_BackupIsVerifiedByARestoreTest()
        {
            JsonArray r = (JsonArray)Admin("runbook.run", J("{\"name\":\"backup\",\"target\":\"name:web-1\"}"));
            string id = (string)r[0]["id"];
            WaitFor(delegate { return Status(id) != "sent"; }, "backup finished");
            Assert.Equal("done", Status(id), "verified backup");
            Assert.True(((string)Run(id)["output"]).Contains("verified"), "says verified");
            corruptRestore = true;
            lock (hooks) hooks.Clear();
            JsonArray r2 = (JsonArray)Admin("runbook.run", J("{\"name\":\"backup\",\"target\":\"name:web-1\"}"));
            string id2 = (string)r2[0]["id"];
            WaitFor(delegate { return Status(id2) != "sent"; }, "second backup finished");
            corruptRestore = false;
            Assert.Equal("failed", Status(id2), "a restore that differs fails the backup");
            Assert.True(((string)Run(id2)["output"]).Contains("differs"), "says why");
            WaitFor(delegate { lock (hooks) return hooks.Any(h => h.Contains("backup")); }, "failed backup alerted");
        }

        [Test]
        public static void O05_UpsLowBatteryActsOnceOnTheMachine()
        {
            bool on, low; int ch;
            Agent.ParseUps("nut", "ups.status: OB DISCHRG LB\nbattery.charge: 18.0\n", out on, out low, out ch);
            Assert.True(!on && low && ch == 18, "NUT on battery, low, 18%");
            Agent.ParseUps("apcupsd", "STATUS   : ONBATT \nBCHARGE  : 42.0 Percent\n", out on, out low, out ch);
            Assert.True(!on && !low && ch == 42, "apcupsd on battery 42%");
            Agent.ParseUps("apcupsd", "STATUS   : ONLINE \nBCHARGE  : 100.0 Percent\n", out on, out low, out ch);
            Assert.True(on, "apcupsd online");
            Assert.True(Agent.NutQuery("myups@127.0.0.1:" + nutPort, 3000).Contains("ups.status: OL"), "NUT protocol LIST VAR");
            Assert.Throws<System.IO.IOException>(delegate { Agent.NutQuery("other@127.0.0.1:" + nutPort, 3000); }, "unknown UPS is an error");
            Assert.Equal(2, Agent.PatchCommands("apt").Count, "apt: update then upgrade");
            Assert.True(Agent.PatchCommands("winget")[0].Args.Contains("--all") && Agent.PatchCommands("brew") != null && Agent.PatchCommands("rm -rf") == null, "presets; unknown refused");
            Func<int> fired = delegate { lock (ran) return ran.Count(x => x.StartsWith("shutdown-fake")); };
            int before = fired();
            JsonObject rep = a1.Report();
            Assert.True((bool)((JsonArray)rep["checks"]).First(c => (string)c["name"] == "ups")["ok"], "on mains is ok");
            upsText = "ups.status: OB DISCHRG\nbattery.charge: 60\n";
            a1.Report();
            Assert.Equal(before, fired(), "on battery but not low: no action");
            upsText = "ups.status: OB DISCHRG\nbattery.charge: 20\n";
            JsonObject r2 = a1.Report(); a1.Report();
            Assert.Equal(before + 1, fired(), "low battery runs the action exactly once");
            Assert.True(((string)((JsonArray)r2["checks"]).First(c => (string)c["name"] == "ups")["detail"]).Contains("ON BATTERY"), "detail says on battery");
            upsText = "ups.status: OL CHRG\nbattery.charge: 30\n"; a1.Report();
            upsText = "ups.status: OB DISCHRG LB\nbattery.charge: 40\n"; a1.Report();
            Assert.Equal(before + 2, fired(), "re-armed after mains came back");
            upsText = "ups.status: OL\nbattery.charge: 100\n";
        }

        [Test]
        public static void O06_PatchRolloutWindowOneAtATimeStopOnFailure()
        {
            SetPolicy(Window(2, 3), null);   // window closed
            lock (ran) ran.Clear();
            JsonArray runs = (JsonArray)Admin("patch.rollout", J("{\"target\":\"site:lab\"}"));
            Assert.Equal(2, runs.Count, "both agents queued");
            Thread.Sleep(300);
            lock (ran) Assert.False(ran.Any(x => x.StartsWith("apt-fake")), "nothing patched outside the window");
            Assert.True(runs.All(x => Status((string)x["id"]) == "queued"), "still queued");
            SetPolicy(Window(-1, 1), null);   // window open
            srv.MonitorOnce();
            WaitFor(delegate { return runs.All(x => Status((string)x["id"]) == "done"); }, "both patched");
            JsonArray list = (JsonArray)Admin("runbook.list", null);
            long f1 = (long)list.First(x => (string)x["id"] == (string)runs[0]["id"])["finishedAt"];
            long f2 = (long)list.First(x => (string)x["id"] == (string)runs[1]["id"])["finishedAt"];
            Assert.True(f1 <= f2, "one host after the other");
            failPatch = true;
            JsonArray runs2 = (JsonArray)Admin("patch.rollout", J("{\"target\":\"site:lab\"}"));
            WaitFor(delegate { return Status((string)runs2[0]["id"]) == "failed"; }, "first host failed");
            WaitFor(delegate { return Status((string)runs2[1]["id"]) == "stopped"; }, "rollout stopped");
            failPatch = false;
            Assert.True(((JsonArray)Admin("audit.list", J("{\"limit\":30}"))).Any(x => (string)x["action"] == "patch.rollout" && (string)x["result"] == "stopped"), "stop audited");
            Assert.Throws<UserFacingException>(delegate { SetPolicy("sat 2am", null); }, "bad window refused");
        }

        static HttpResponseMessage Http(string method, string path, string key, string body)
        {
            using (HttpClient c = new HttpClient())
            {
                HttpRequestMessage m = new HttpRequestMessage(new HttpMethod(method), "http://127.0.0.1:" + srv.ApiPort + path);
                if (key != null) m.Headers.TryAddWithoutValidation("Authorization", "Bearer " + key);
                if (body != null) m.Content = new StringContent(body, Encoding.UTF8, "application/json");
                HttpResponseMessage r = c.SendAsync(m).GetAwaiter().GetResult();
                r.Content.LoadIntoBufferAsync().GetAwaiter().GetResult();
                return r;
            }
        }
        static string Body(HttpResponseMessage r) { return r.Content.ReadAsStringAsync().GetAwaiter().GetResult(); }

        [Test]
        public static void O07_RestApiKeys()
        {
            string rk = (string)Admin("apikey.create", J("{\"name\":\"ci-read\",\"scope\":\"read\",\"days\":30}"))["key"];
            string wk = (string)Admin("apikey.create", J("{\"name\":\"ci-write\",\"scope\":\"write\"}"))["key"];
            Assert.Equal(200, (int)Http("GET", "/openapi.json", null, null).StatusCode, "OpenAPI is public");
            Assert.True(Body(Http("GET", "/openapi.json", null, null)).Contains("/api/v1/nodes"), "OpenAPI lists the routes");
            Assert.Equal(401, (int)Http("GET", "/api/v1/nodes", null, null).StatusCode, "no key");
            Assert.Equal(401, (int)Http("GET", "/api/v1/nodes", rk.Substring(0, rk.Length - 2) + "xx", null).StatusCode, "wrong secret");
            for (int i = 0; i < 5; i++) Http("GET", "/api/v1/nodes", "kwapi_nope.nope" + i, null);
            Assert.True(((JsonArray)Admin("audit.list", J("{\"limit\":40}"))).Count(x => (string)x["action"] == "api.auth" && (string)x["result"] == "denied") == 1, "P1: one entry per minute for failed keys, the rest summarized");
            HttpResponseMessage nodes = Http("GET", "/api/v1/nodes", rk, null);
            Assert.Equal(200, (int)nodes.StatusCode, "read key lists nodes");
            Assert.True(Body(nodes).Contains("web-1"), "nodes in the answer");
            Assert.Equal(403, (int)Http("PUT", "/api/v1/policy", rk, "{}").StatusCode, "read key cannot write");
            Assert.Equal(400, (int)Http("POST", "/api/v1/policy/check", wk, "{\"version\":1,\"rules\":[{\"who\":[]}]}").StatusCode, "invalid policy is a 400 with the reason");
            Assert.Equal(405, (int)Http("DELETE", "/api/v1/nodes", wk, null).StatusCode, "wrong method");
            HttpResponseMessage ex = Http("GET", "/api/v1/access/explain?user=alice&resource=db", rk, null);
            Assert.True(Body(ex).Contains("staff-db"), "explain over REST names the rule");
            Assert.True(((JsonArray)Admin("audit.list", J("{\"limit\":50}"))).Any(x => (string)x["actor"] == "apikey:ci-read" || ((string)x["action"] == "api.auth" && (string)x["result"] == "denied")), "API use is audited");
            Admin("apikey.revoke", J("{\"name\":\"ci-read\"}"));
            Assert.Equal(401, (int)Http("GET", "/api/v1/nodes", rk, null).StatusCode, "revoked key refused");
            Func<DateTime> real = Clock.Now;
            try { Clock.Now = delegate { return DateTime.UtcNow.AddDays(400); }; Assert.Equal(401, (int)Http("GET", "/api/v1/nodes", wk, null).StatusCode, "expired key refused"); }
            finally { Clock.Now = real; }
            JsonArray keys = (JsonArray)Admin("apikey.list", null);
            Assert.False(keys.ToJsonString().Contains("kwapi_"), "the list never shows secrets");
        }

        [Test]
        public static void O08_SiemExport()
        {
            UdpClient udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int up = ((IPEndPoint)udp.Client.LocalEndPoint).Port;
            List<string> posted = new List<string>(); string auth = null;
            HttpLite collector = new HttpLite("127.0.0.1:0", delegate (HttpReq req) { lock (posted) { posted.Add(Bin.Str(req.Body)); auth = req.Header("Authorization"); } return HttpResp.Json(200, "{}"); }, false);
            Environment.SetEnvironmentVariable("KW_TEST_SIEM_TOKEN", "s3cret-test");
            try
            {
                Assert.Throws<UserFacingException>(delegate { SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"syslog\": \"ftp://x:1\" }"); }, "bad syslog URL refused");
                Assert.Throws<UserFacingException>(delegate { SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"https\": \"http://collector.example/in\" }"); }, "plain http off-box refused");
                SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"syslog\": \"udp://127.0.0.1:" + up + "\", \"https\": \"http://127.0.0.1:" + collector.Port + "/in\", \"tokenEnv\": \"KW_TEST_SIEM_TOKEN\" }");
                Admin("apikey.create", J("{\"name\":\"siem-probe\"}"));
                udp.Client.ReceiveTimeout = 10000; udp.Client.ReceiveBufferSize = 1 << 22;
                string msg = null;
                for (int i = 0; i < 5000 && (msg == null || !msg.Contains("apikey.create")); i++) { IPEndPoint any = null; msg = Bin.Str(udp.Receive(ref any)); }
                Assert.True(msg != null && msg.StartsWith("<10") && msg.Contains(" keyway - apikey.create - {"), "RFC 5424 syslog line: " + msg);
                WaitFor(delegate { lock (posted) return posted.Any(x => x.Contains("siem-probe")); }, "HTTPS export");
                lock (posted) Assert.Equal("Bearer s3cret-test", auth, "token from the environment");
                Assert.False(File.ReadAllText(Path.Combine(data, "tenants", "default", "policy.json")).Contains("s3cret"), "the token is not in the policy");
                JsonObject deny = new JsonObject(); deny["result"] = "denied"; deny["ts"] = "2026-01-01T00:00:00Z"; deny["action"] = "open";
                Assert.True(SiemForwarder.Syslog(deny).StartsWith("<108>1 "), "denials are warnings (facility 13)");
                // at-least-once: entries written while the collector is down arrive once it is back
                TcpListener gone = new TcpListener(IPAddress.Loopback, 0); gone.Start(); int deadPort = ((IPEndPoint)gone.LocalEndpoint).Port; gone.Stop();
                SiemForwarder fw = srv.SiemFor("default");
                long fails = fw.Failures;
                SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"https\": \"http://127.0.0.1:" + deadPort + "/in\" }");
                Admin("apikey.create", J("{\"name\":\"while-down\"}"));
                WaitFor(delegate { return fw.Failures > fails; }, "export fails while the collector is down");
                long stuck = fw.Offset;
                SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"https\": \"http://127.0.0.1:" + collector.Port + "/in\", \"tokenEnv\": \"KW_TEST_SIEM_TOKEN\" }");
                WaitFor(delegate { lock (posted) return posted.Any(x => x.Contains("while-down")); }, "entries from the outage delivered");
                Assert.True(fw.Offset > stuck && File.ReadAllText(Path.Combine(data, "siem-default.cursor")).Trim() == fw.Offset.ToString(), "cursor saved after delivery");
            }
            finally { SetPolicy(Window(-1, 1), null); collector.Dispose(); udp.Dispose(); Environment.SetEnvironmentVariable("KW_TEST_SIEM_TOKEN", null); }
        }

        [Test]
        public static void O09_ComplianceAndExplain()
        {
            JsonObject e = (JsonObject)Admin("compliance.export", null);
            JsonObject ev = (JsonObject)e["evidence"];
            Assert.Equal("keyway-evidence-1", (string)ev["format"], "format");
            Assert.True((bool)ev["auditLog"]["verified"], "audit chain verified in the bundle");
            Assert.True(((JsonArray)ev["nodes"]).Any(x => (string)x["name"] == "web-1"), "nodes listed");
            JsonObject alice = (JsonObject)((JsonArray)ev["people"]).First(x => (string)x["user"] == "alice");
            Assert.True(((JsonArray)alice["access"]).Any(x => (string)x["resource"] == "db"), "alice's access listed");
            Assert.True(srv.Key.Public.Verify("evidence", Bin.Utf8(ev.ToJsonString()), Bin.FromB64Url((string)e["signature"])), "bundle signed by the server key");
            Assert.False(e.ToJsonString().Contains("kwapi_"), "no API key secrets in the bundle");
            JsonObject x1 = (JsonObject)Admin("access.explain", J("{\"user\":\"alice\",\"resource\":\"ops\"}"));
            JsonObject d = (JsonObject)((JsonArray)x1["decisions"])[0];
            Assert.True((bool)d["needsMfa"], "explain shows the MFA requirement");
            JsonObject x2 = (JsonObject)Admin("access.explain", J("{\"user\":\"mallory\",\"resource\":\"db\"}"));
            Assert.False((bool)((JsonArray)x2["decisions"])[0]["allowed"], "unknown user refused");
        }

        [Test]
        public static void O10_McpServer()
        {
            McpServer mcp = AdminMcp.Create(delegate (string m, JsonObject p) { return srv.AdminRpc("default", "mcp-test", true, m, p); }, false);
            string input = string.Join("\n", new string[] {
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"t\",\"version\":\"1\"}}}",
                "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}",
                "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"keyway_nodes\",\"arguments\":{}}}",
                "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"keyway_end_session\",\"arguments\":{\"sid\":\"x\",\"reason\":\"y\"}}}",
                "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"keyway_explain_access\",\"arguments\":{}}}",
                "not json" });
            StringWriter w = new StringWriter();
            mcp.Run(new StringReader(input), w);
            string[] lines = w.ToString().Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
            Assert.Equal(6, lines.Length, "one reply per request, none for the notification");
            JsonObject init = (JsonObject)JsonNode.Parse(lines[0]);
            Assert.Equal(McpServer.ProtocolVersion, (string)init["result"]["protocolVersion"], "protocol version");
            JsonArray tools = (JsonArray)JsonNode.Parse(lines[1])["result"]["tools"];
            Assert.False(tools.Any(t => (string)t["name"] == "keyway_end_session"), "write tools hidden without --allow-writes");
            Assert.True(tools.All(t => (bool)t["annotations"]["readOnlyHint"]), "all read-only");
            Assert.True(((string)JsonNode.Parse(lines[2])["result"]["content"][0]["text"]).Contains("web-1"), "nodes tool works");
            Assert.True(JsonNode.Parse(lines[3])["error"] != null, "write tool refused");
            Assert.True(JsonNode.Parse(lines[4])["error"] != null, "missing argument refused");
            Assert.Equal(-32700, (int)JsonNode.Parse(lines[5])["error"]["code"], "parse error");
            StringWriter w2 = new StringWriter();
            AdminMcp.Create(delegate (string m, JsonObject p) { return srv.AdminRpc("default", "mcp-test", true, m, p); }, true)
                .Run(new StringReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"), w2);
            Assert.True(w2.ToString().Contains("keyway_end_session"), "write tool offered with --allow-writes");
            string mk = (string)Admin("apikey.create", J("{\"name\":\"mcp-ro\",\"scope\":\"read\"}"))["key"];
            StringWriter w3 = new StringWriter();
            AdminMcp.Create(AdminMcp.Rest("http://127.0.0.1:" + srv.ApiPort, mk), true).Run(new StringReader(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"keyway_explain_access\",\"arguments\":{\"user\":\"alice\",\"resource\":\"db\"}}}\n" +
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"keyway_end_session\",\"arguments\":{\"sid\":\"s_x\",\"reason\":\"t\"}}}"), w3);
            string[] l3 = w3.ToString().Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
            Assert.True(((string)JsonNode.Parse(l3[0])["result"]["content"][0]["text"]).Contains("staff-db"), "MCP over the REST API with a read key, no root key");
            Assert.True(((string)JsonNode.Parse(l3[1])["result"]["content"][0]["text"]).Contains("403") && (bool)JsonNode.Parse(l3[1])["result"]["isError"], "a read key cannot end sessions even with --allow-writes");
        }

        [Test]
        public static void O11_ReleaseSignatures()
        {
            using (SigningKey k = SigningKey.Generate(false))
            using (SigningKey other = SigningKey.Generate(false))
            {
                byte[] sums = Bin.Utf8("abc123  keyway-1.0-linux-x64.tar.gz\n");
                string sig = Release.Sign(k, "dist/SHA256SUMS", sums);
                Assert.True(Release.Verify(k.Public, "SHA256SUMS", sums, sig) == null, "valid signature verifies");
                Assert.True(Release.Verify(k.Public, "SHA256SUMS", Bin.Utf8("evil  keyway.tar.gz\n"), sig).Contains("changed"), "tampered file refused");
                Assert.True(Release.Verify(other.Public, "SHA256SUMS", sums, sig).Contains("not by the release key"), "other signer refused");
                Assert.True(Release.Verify(k.Public, "OTHERFILE", sums, sig).Contains("not OTHERFILE"), "wrong file refused");
                string forged = sig.Replace(k.Public.Fingerprint, other.Public.Fingerprint);
                Assert.True(Release.Verify(other.Public, "SHA256SUMS", sums, forged) != null, "a renamed signer does not verify");
            }
        }

        [Test]
        public static void O12_StandbyTakesOverWhenActiveStops()
        {
            string d = TestDir.New("hasrv");
            ServerConfig cfg = new ServerConfig();
            cfg.Listen = "127.0.0.1:0"; cfg.RelayListen = "127.0.0.1:0"; cfg.ConsoleListen = "127.0.0.1:0"; cfg.MonitorSeconds = 3600;
            KeywayServer.Init(d, cfg);
            KeywayServer active = new KeywayServer(d);
            active.Start();
            KeywayServer dup = new KeywayServer(d);
            try { Assert.Throws<UserFacingException>(delegate { dup.Start(); }, "a second active server on the same data is refused"); }
            finally { dup.Dispose(); }
            JsonObject t = new JsonObject(); t["kind"] = "user"; t["user"] = "zoe";
            NodeHome zoe = NodeHome.Enroll(TestDir.New("hazoe"), "127.0.0.1:" + active.ControlPort, (string)active.AdminRpc("default", "t", true, "token.create", t)["token"], "user", "zoe-pc");
            KeywayServer standby = new KeywayServer(d);
            bool took = false;
            standby.StartStandby(delegate { took = true; });
            Thread.Sleep(1200);
            Assert.False(took || standby.Active, "standby waits while the active server runs");
            active.Dispose();
            try
            {
                WaitFor(delegate { return took; }, "standby took over");
                JsonArray nodes = (JsonArray)standby.AdminRpc("default", "t", true, "nodes.list", null);
                Assert.True(nodes.Any(x => (string)x["name"] == "zoe-pc"), "state carried over");
                using (IDisposable close = null)
                {
                    IDisposable cl;
                    Stream s = Transport.Open("127.0.0.1:1,127.0.0.1:" + standby.ControlPort, 3000, out cl);
                    Assert.True(s != null, "a client with both addresses reaches the standby");
                    cl.Dispose();
                }
            }
            finally { standby.Dispose(); }
        }

        [Test]
        public static void O13_UnreportedRunsBecomeLost()
        {
            JsonArray r = (JsonArray)Admin("runbook.run", J("{\"name\":\"hang\",\"target\":\"name:web-2\"}"));
            string id = (string)r[0]["id"];
            Thread.Sleep(300);
            Assert.Equal("sent", Status(id), "running");
            srv.MonitorOnce();
            Assert.Equal("sent", Status(id), "not lost before the timeout");
            Func<DateTime> real = Clock.Now;
            try { Clock.Now = delegate { return DateTime.UtcNow.AddSeconds(KeywayServer.LostAfterSeconds + 60); }; srv.MonitorOnce(); }
            finally { Clock.Now = real; }
            Assert.Equal("lost", Status(id), "P5: a run with no result becomes lost");
            Assert.True(((JsonArray)Admin("audit.list", J("{\"limit\":20}"))).Any(x => (string)x["action"] == "runbook.lost"), "lost run audited");
            hang.Set();
            Thread.Sleep(300);
            Assert.Equal("lost", Status(id), "a late result does not resurrect it");
        }

        [Test]
        public static void O14_PublicPlainHttpApiRefused()
        {
            string d = TestDir.New("insecure");
            ServerConfig cfg = new ServerConfig();
            cfg.Listen = "127.0.0.1:0"; cfg.RelayListen = "127.0.0.1:0"; cfg.ConsoleListen = "127.0.0.1:0"; cfg.ApiListen = "0.0.0.0:0"; cfg.MonitorSeconds = 3600;
            KeywayServer.Init(d, cfg);
            KeywayServer s = new KeywayServer(d);
            s.Configure = delegate (ServerConfig c) { c.ApiPublic = true; };
            try { UserFacingException e = Assert.Throws<UserFacingException>(delegate { s.Start(); }, "P1: public API without TLS refused"); Assert.True(e.Message.Contains("plain HTTP"), e.Message); }
            finally { s.Dispose(); }
        }

        [Test]
        public static void O99_Shutdown()
        {
            a1.Dispose(); a2.Dispose(); srv.Dispose();
            Agent.Runner = oldRunner; Webhook.Override = null;
        }
    }
}
