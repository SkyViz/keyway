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
        static void WaitFor(Func<bool> c, string what, int seconds) { for (int i = 0; i < seconds * 20; i++) { if (c()) return; Thread.Sleep(50); } throw new Exception("timed out waiting for " + what); }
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
        public static void O01_Setup() { EnsureServer(); }

        /// The shared server and two agents, started once for the whole class (vote 16): every O-test calls this first, so
        /// each can also run alone (`keyway-tests O21_`). Tests put back any policy or clock change in a finally block.
        static readonly object fixture = new object();
        static void EnsureServer()
        {
            lock (fixture)
            {
                if (srv != null) return;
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
        }

        [Test]
        public static void O02_VmControlIsAllowListed()
        {
            EnsureServer();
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
            EnsureServer();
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
            EnsureServer();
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
            EnsureServer();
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
            EnsureServer();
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
            EnsureServer();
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
            EnsureServer();
            UdpClient udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int up = ((IPEndPoint)udp.Client.LocalEndPoint).Port;
            List<string> posted = new List<string>(); string auth = null;
            HttpLite collector = new HttpLite("127.0.0.1:0", delegate (HttpReq req) { lock (posted) { posted.Add(Bin.Str(req.Body)); auth = req.Header("Authorization"); } return HttpResp.Json(200, "{}"); }, false);
            Environment.SetEnvironmentVariable("KEYWAY_SIEM_DEFAULT_TOKEN", "s3cret-test");
            try
            {
                Assert.Throws<UserFacingException>(delegate { SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"syslog\": \"ftp://x:1\" }"); }, "bad syslog URL refused");
                Assert.Throws<UserFacingException>(delegate { SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"https\": \"http://collector.example/in\" }"); }, "plain http off-box refused");
                Assert.Throws<UserFacingException>(delegate { SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"https\": \"http://127.0.0.1:1/in\", \"tokenEnv\": \"PATH\" }"); }, "a server variable outside this tenant's prefix is refused (vote 12)");
                Assert.Throws<UserFacingException>(delegate { SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"https\": \"http://127.0.0.1:1/in\", \"tokenEnv\": \"KEYWAY_SIEM_ACME_TOKEN\" }"); }, "another tenant's token variable is refused");
                Assert.True(SiemForwarder.TokenEnvAllowed("default", "KEYWAY_SIEM_TOKEN") && SiemForwarder.TokenEnvAllowed("acme-eu", "KEYWAY_SIEM_ACME_EU_TOKEN") && SiemForwarder.TokenEnvAllowed("acme", "KEYWAY_SIEM_ACME_TOKEN"), "each organization's own name");
                Assert.True(!SiemForwarder.TokenEnvAllowed("acme", "KEYWAY_SIEM_ACME_EU_TOKEN") && !SiemForwarder.TokenEnvAllowed("acme", "KEYWAY_SIEM_ACME_X") && !SiemForwarder.TokenEnvAllowed("acme", "KEYWAY_SIEM_TOKEN"), "not acme-eu's, not a prefix, not the default's (vote 14)");
                SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"syslog\": \"udp://127.0.0.1:" + up + "\", \"https\": \"http://127.0.0.1:" + collector.Port + "/in\", \"tokenEnv\": \"KEYWAY_SIEM_DEFAULT_TOKEN\" }");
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
                SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"https\": \"http://127.0.0.1:" + collector.Port + "/in\", \"tokenEnv\": \"KEYWAY_SIEM_DEFAULT_TOKEN\" }");
                WaitFor(delegate { lock (posted) return posted.Any(x => x.Contains("while-down")); }, "entries from the outage delivered");
                // The collector sees the batch before the forwarder moves and saves its cursor (only after the POST
                // returns), so wait for that too instead of checking at once (flaked on the Windows no-SDK run, PR #2).
                string cursorFile = Path.Combine(data, "siem-default.cursor");
                WaitFor(delegate { return fw.Offset > stuck && File.ReadAllText(cursorFile).Trim() == fw.Offset.ToString(); }, "cursor saved after delivery");
            }
            finally { SetPolicy(Window(-1, 1), null); collector.Dispose(); udp.Dispose(); Environment.SetEnvironmentVariable("KEYWAY_SIEM_DEFAULT_TOKEN", null); }
        }

        [Test]
        public static void O09_ComplianceAndExplain()
        {
            EnsureServer();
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
            EnsureServer();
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
            EnsureServer();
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
            EnsureServer();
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
                IDisposable cl;
                Stream s = Transport.Open("127.0.0.1:1,127.0.0.1:" + standby.ControlPort, 3000, out cl);
                using (cl) Assert.True(s != null, "a client with both addresses reaches the standby");
            }
            finally { standby.Dispose(); }
        }

        static void At(double minutes, Action a)
        {
            Func<DateTime> real = Clock.Now;
            DateTime t = DateTime.UtcNow.AddMinutes(minutes);
            try { Clock.Now = delegate { return t; }; a(); }
            finally { Clock.Now = real; }
        }

        static bool Audited(string action, string result) { return ((JsonArray)Admin("audit.list", J("{\"limit\":50}"))).Any(x => (string)x["action"] == action && (result == null || (string)x["result"] == result)); }

        [Test]
        public static void O13_RunsReportedRunningStayAliveSilentOnesAreLost()
        {
            EnsureServer();
            hang.Reset();
            JsonArray r = (JsonArray)Admin("runbook.run", J("{\"name\":\"hang\",\"target\":\"name:web-2\"}"));
            string id = (string)r[0]["id"];
            Thread.Sleep(300);
            Assert.Equal("sent", Status(id), "running");
            // R2: the agent lists the run in each heartbeat (agent heartbeat here is 1 h, so the test sends them by hand).
            At(9, delegate { a2.HeartbeatNow(); srv.MonitorOnce(); });
            At(18, delegate { srv.MonitorOnce(); });
            Assert.Equal("sent", Status(id), "9 minutes since the last report: not lost (alerts.runSilentMinutes default 10)");
            At(200, delegate { a2.HeartbeatNow(); srv.MonitorOnce(); });
            Assert.Equal("sent", Status(id), "a long run that keeps reporting is not lost after the old 3 h limit");
            At(215, delegate { srv.MonitorOnce(); });
            Assert.Equal("lost", Status(id), "P5/R2: 15 minutes without a report: lost");
            Assert.True(((string)Run(id)["output"]).Contains("stopped reporting"), "the reason says why");
            Assert.True(Audited("runbook.lost", "lost"), "lost run audited");
            a2.HeartbeatNow();
            Assert.True(Audited("runbook.late", "running"), "R2 (P2): the agent still lists a lost run: recorded and audited");
            hang.Set();
            WaitFor(delegate { return Status(id) == "done"; }, "late result recorded");
            Assert.True(((string)Run(id)["output"]).Contains("late result"), "late result kept, marked late");
            Assert.True(Audited("runbook.late", "done"), "late result audited");
        }

        [Test]
        public static void O15_DeadlineAndAgentStepCap()
        {
            EnsureServer();
            hang.Reset();
            JsonArray r = (JsonArray)Admin("runbook.run", J("{\"name\":\"hang\",\"target\":\"name:web-2\"}"));
            string id = (string)r[0]["id"];
            Thread.Sleep(300);
            At(23 * 60, delegate { a2.HeartbeatNow(); srv.MonitorOnce(); });
            Assert.Equal("sent", Status(id), "still reported running at 23 h");
            At(24 * 60 + 5, delegate { a2.HeartbeatNow(); srv.MonitorOnce(); });
            Assert.Equal("lost", Status(id), "R2 (P1): the absolute deadline (alerts.runDeadlineHours, 24) holds even while reported running");
            Assert.True(((string)Run(id)["output"]).Contains("runDeadlineHours"), "deadline named");
            hang.Set();
            WaitFor(delegate { return (string)Run(id)["status"] != "lost"; }, "late result");

            // R2 (P3): a hung step that the agent keeps reporting is killed at its cap (agent.json stepTimeoutSeconds,
            // default 4 h; 6 s here) and reported as timed out, with a real process.
            Agent.ProcessRunner fake = Agent.Runner; int oldCap = Agent.DefaultStepSeconds;
            Runbook sleepy = new Runbook(); sleepy.Args = new List<string>();
            if (Os.Family == "windows") { sleepy.File = "ping"; sleepy.Args.Add("-n"); sleepy.Args.Add("60"); sleepy.Args.Add("127.0.0.1"); }
            else { sleepy.File = "sleep"; sleepy.Args.Add("60"); }
            a2.Config.Runbooks["sleepy"] = sleepy;
            Agent.Runner = oldRunner; Agent.DefaultStepSeconds = 6;   // room for a slow runner to see it running first
            try
            {
                JsonArray r2 = (JsonArray)Admin("runbook.run", J("{\"name\":\"sleepy\",\"target\":\"name:web-2\"}"));
                string id2 = (string)r2[0]["id"];
                Thread.Sleep(300);
                a2.HeartbeatNow();
                Assert.Equal("sent", Status(id2), "reported running");
                WaitFor(delegate { return Status(id2) != "sent"; }, "the step cap ends the hung step", 30);
                Assert.Equal("timeout", Status(id2), "killed at the cap and reported, not left running");
                Assert.True(Audited("runbook.result", "timeout"), "audited");
            }
            finally { Agent.Runner = fake; Agent.DefaultStepSeconds = oldCap; a2.Config.Runbooks.Remove("sleepy"); }
        }

        [Test]
        public static void O16_OldAgentKeepsTheThreeHourRule()
        {
            EnsureServer();
            // R2 compatibility: an agent from before R2 sends no "running"; the server keeps the old rules for it.
            hang.Reset();
            NodeHome h3 = AgentHome("web-3");
            Mux m = h3.Connect("agent");
            List<string> got = new List<string>();
            m.OnEvent = delegate (string name, JsonObject p) { lock (got) got.Add((string)p["id"]); };
            JsonObject hello = new JsonObject(); hello["version"] = "0.1.0-old";
            m.Call("hello", hello);
            try
            {
                JsonArray r = (JsonArray)Admin("runbook.run", J("{\"name\":\"hang\",\"target\":\"name:web-3\"}"));
                string id = (string)r[0]["id"];
                WaitFor(delegate { lock (got) return got.Contains(id); }, "old agent got the run");
                At(60, delegate { m.Call("heartbeat", hello); srv.MonitorOnce(); });
                Assert.Equal("sent", Status(id), "old agent: not lost after an hour of silence");
                At(3 * 60 + 2, delegate { srv.MonitorOnce(); });
                Assert.Equal("lost", Status(id), "old agent: lost after 3 h, as before");
                JsonArray r2 = (JsonArray)Admin("runbook.run", J("{\"name\":\"hang\",\"target\":\"name:web-3\"}"));
                string id2 = (string)r2[0]["id"];
                WaitFor(delegate { lock (got) return got.Contains(id2); }, "second run sent");
                m.Call("hello", hello);
                Assert.Equal("lost", Status(id2), "old agent: a new hello without the result means lost, as before");
            }
            finally { m.Dispose(); hang.Set(); }
        }

        [Test]
        public static void O14_PublicPlainHttpApiRefused()
        {
            EnsureServer();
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
        public static void O17_ApiKeyScopesPerRoute()
        {
            EnsureServer();
            // R3: every route names its scope (OpenAPI shows it); every write route has a scope that is not "read".
            JsonObject doc = (JsonObject)JsonNode.Parse(Body(Http("GET", "/openapi.json", null, null)));
            int writes = 0;
            foreach (KeyValuePair<string, JsonNode> path in (JsonObject)doc["paths"])
                foreach (KeyValuePair<string, JsonNode> op in (JsonObject)path.Value)
                {
                    string scope = (string)op.Value["x-keyway-scope"], what = op.Key.ToUpperInvariant() + " " + path.Key;
                    Assert.True(KeywayServer.ApiScopes.Contains(scope), what + " has a known scope: " + scope);
                    if (op.Key != "get" && path.Key != "/api/v1/policy/check") { writes++; Assert.True(scope != "read" && scope != "write", what + " has its own write scope, not read: " + scope); }
                    if (op.Key == "get") Assert.Equal("read", scope, what + " reads");
                }
            Assert.True(writes >= 5, "found the write routes");

            JsonObject made = (JsonObject)Admin("apikey.create", J("{\"name\":\"sess-ops\",\"scope\":\"sessions:write\"}"));
            string sk = (string)made["key"];
            Assert.True(made["warning"] == null, "no warning for a narrow scope");
            Assert.Equal(200, (int)Http("GET", "/api/v1/nodes", sk, null).StatusCode, "every key can read");
            HttpResponseMessage no = Http("PUT", "/api/v1/policy", sk, "{}");
            Assert.Equal(403, (int)no.StatusCode, "sessions:write can't change the policy");
            Assert.True(Body(no).Contains("policy:write"), "the 403 names the missing scope");
            Assert.True(((JsonArray)Admin("audit.list", J("{\"limit\":20}"))).Any(x => (string)x["action"] == "api.call" && (string)x["result"] == "denied" && (string)x["details"]["needs"] == "policy:write"), "the refusal is audited with the scope");
            Assert.Equal(403, (int)Http("POST", "/api/v1/runs", sk, "{\"name\":\"hang\",\"target\":\"name:web-1\"}").StatusCode, "nor run runbooks");
            Assert.Equal(400, (int)Http("DELETE", "/api/v1/sessions/nope", sk, null).StatusCode, "but may end sessions (400: no such session)");

            JsonObject pw = (JsonObject)Admin("apikey.create", J("{\"name\":\"pol\",\"scope\":\"policy:write\"}"));
            Assert.True(((string)pw["warning"]).Contains("admin"), "policy:write warns that it is admin-equivalent");
            Assert.True(Assert.Throws<UserFacingException>(delegate { Admin("apikey.create", J("{\"name\":\"typo\",\"scope\":\"session:write\"}")); }, "typo").Hint.Contains("sessions:write"), "an unknown scope is refused with the list");
            Assert.True(Assert.Throws<UserFacingException>(delegate { Admin("apikey.create", J("{\"name\":\"both\",\"scope\":\"runs:write,approvals:write\"}")); }, "four-eyes").Message.Contains("approvals:write"), "no key requests and approves");
            Assert.Equal("sessions:write", (string)((JsonArray)Admin("apikey.list", null)).First(x => (string)x["name"] == "sess-ops")["scope"], "apikey list shows the scopes");
            Admin("apikey.revoke", J("{\"name\":\"sess-ops\"}")); Admin("apikey.revoke", J("{\"name\":\"pol\"}"));
        }

        [Test]
        public static void O18_WatchdogFencesAStalledServerNotAPausedOne()
        {
            EnsureServer();
            string d = TestDir.New("fencesrv");
            ServerConfig cfg = new ServerConfig();
            cfg.Listen = "127.0.0.1:0"; cfg.RelayListen = "127.0.0.1:0"; cfg.ConsoleListen = "127.0.0.1:0"; cfg.MonitorSeconds = 3600;
            KeywayServer.Init(d, cfg);
            KeywayServer a = new KeywayServer(d);
            a.Start();
            string fenced = null;
            a.Fence = delegate (string why) { fenced = why; a.Dispose(); };   // tests inject the fence (the real one kills the process)
            long offset = 0;
            a.Ticks = delegate { return Environment.TickCount64 + Interlocked.Read(ref offset); };
            a.StartWatchdog(3000, 300);
            KeywayServer b = new KeywayServer(d);
            bool took = false;
            b.StartStandby(delegate { took = true; });
            try
            {
                Thread.Sleep(2000);
                Assert.True(fenced == null, "a healthy server passes its probes: " + fenced);
                JsonObject wd = (JsonObject)a.AdminRpc("default", "t", true, "status", null)["margins"]["watchdog"];
                Assert.True((bool)wd["on"] && (int)wd["failedProbes"] == 0, "status shows the watchdog margin: " + wd.ToJsonString());
                Assert.True(File.Exists(Path.Combine(d, "active.lease")), "the display-only lease is written");

                a.StallProbeForTests = true;
                WaitFor(delegate { return (int)a.AdminRpc("default", "t", true, "status", null)["margins"]["watchdog"]["failedProbes"] >= 4; }, "probes fail");
                Interlocked.Add(ref offset, 60000);   // the process "was paused" for a minute
                Thread.Sleep(500);
                Assert.True(fenced == null, "P1: a paused process starts over instead of fencing");

                for (int i = 0; i < 200 && fenced == null; i++) Thread.Sleep(50);
                Assert.True(fenced != null && fenced.Contains("stalled"), "a stalled serving path fences: " + fenced);
                WaitFor(delegate { return took; }, "the standby takes over when the fenced server lets go of the lock");
                JsonArray audit = (JsonArray)b.AdminRpc("default", "t", true, "audit.list", J("{\"limit\":20}"));
                Assert.True(audit.Any(x => (string)x["action"] == "ha.takeover" && ((string)x["details"]["previous"]).Contains("pid " + Environment.ProcessId)), "takeover audited with the old lease's pid and host");
            }
            finally { a.Dispose(); b.Dispose(); }

            // P1: a process killed mid-append leaves a cut audit line; the next start keeps the evidence and repairs the tail.
            File.AppendAllText(Path.Combine(d, "audit.jsonl"), "{\"b\":\"{\\\"seq\\\":99");
            KeywayServer c = new KeywayServer(d);
            c.Start();
            try
            {
                Assert.True(((JsonArray)c.AdminRpc("default", "t", true, "audit.list", J("{\"limit\":5}"))).Any(x => (string)x["action"] == "audit.repair"), "the repair is audited");
                Assert.True((bool)c.AdminRpc("default", "t", true, "audit.verify", null)["ok"], "the chain is intact after the repair");
                Assert.True(Directory.GetFiles(d, "audit.jsonl.partial-*").Length == 1, "the cut bytes are kept");
            }
            finally { c.Dispose(); }
        }

        [Test]
        public static void O19_SiemLagAlert()
        {
            EnsureServer();
            // R4 (P5): an unreachable collector is not silent: past siem.maxLagMinutes the server alerts and audits siem.lag.
            SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"syslog\": \"relp://127.0.0.1:1\", \"maxLagMinutes\": 1 }");
            try
            {
                // Something to export, so the test does not depend on entries left by earlier tests (vote 16).
                JsonObject t = new JsonObject(); t["kind"] = "agent"; t["site"] = "lab"; Admin("token.create", t);
                WaitFor(delegate { SiemForwarder f = srv.SiemFor("default"); return f != null && f.BehindSince > 0; }, "the export falls behind");
                srv.MonitorOnce();
                Assert.False(Audited("siem.lag", null), "not before maxLagMinutes");
                At(3, delegate { srv.MonitorOnce(); });
                Assert.True(Audited("siem.lag", "failed"), "siem.lag audited");
                lock (hooks) Assert.True(hooks.Any(h => h.Contains("SIEM export is") && h.Contains("behind")), "and alerted");
                JsonNode m = null;
                At(3, delegate { m = Admin("status", null)["margins"]["siem"]; });
                Assert.True(m != null && (long)m["behindSeconds"] >= 120, "status shows the SIEM lag: " + (m == null ? "null" : m.ToJsonString()));
            }
            finally { SetPolicy(Window(-1, 1), null); }
        }

        [Test]
        public static void O20_BadFenceSettingFailsAtStart()
        {
            EnsureServer();
            // P5: `serve` and `serve --standby` check fenceAfterSeconds at process start, not at the takeover.
            string d = TestDir.New("fencecfg");
            ServerConfig cfg = new ServerConfig();
            cfg.Listen = "127.0.0.1:0"; cfg.RelayListen = "127.0.0.1:0"; cfg.ConsoleListen = "127.0.0.1:0"; cfg.FenceAfterSeconds = 5;
            KeywayServer.Init(d, cfg);
            using (KeywayServer s = new KeywayServer(d))
                Assert.True(Assert.Throws<UserFacingException>(delegate { s.CheckServeConfig(); }, "5 s is refused").Message.Contains("15 to 600"), "the message names the range");
        }

        static int AuditCount(string action) { return ((JsonArray)Admin("audit.list", J("{\"limit\":200}"))).Count(x => (string)x["action"] == action); }

        [Test]
        public static void O21_SiemClientCertificate()
        {
            EnsureServer();
            // Vote 13: made at policy set (so it can be pinned before the first export), staged rotation, audited, shown
            // in status, and warned about at 30, 7 and 1 days, once each.
            Assert.Throws<UserFacingException>(delegate { SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"syslog\": \"relp://127.0.0.1:1\", \"clientCert\": \"generated\" }"); }, "clientCert needs tls:// or relps://");
            SetPolicy(Window(-1, 1), "\"version\": 1, \"siem\": { \"syslog\": \"relps://127.0.0.1:1\", \"clientCert\": \"generated\" }");
            try
            {
                Assert.True(Audited("siem.clientcert.create", "ok"), "made at policy set");
                JsonNode r = Admin("siem.clientcert", null);
                string first = (string)r["active"]["sha1"];
                Assert.True((long)r["active"]["daysLeft"] >= 728 && (long)r["active"]["daysLeft"] <= 730, "two years: " + r["active"]["daysLeft"]);
                string name1 = (string)r["active"]["subject"];
                Assert.True(System.Text.RegularExpressions.Regex.IsMatch(name1, "^CN=keyway-siem-[0-9a-f]{8}$") && !name1.Contains("default"), "vote 15: a random name, not the org: " + name1);
                JsonNode made = ((JsonArray)Admin("audit.list", J("{\"limit\":200}"))).Last(x => (string)x["action"] == "siem.clientcert.create");
                Assert.True((string)made["details"]["subject"] == name1 && (string)made["details"]["sha1"] == first, "the audit entry maps the name and SHA-1 to the organization");
                Assert.True((string)Admin("status", null)["margins"]["siem"]["clientCert"]["subject"] == name1, "status shows the name");
                Assert.True(r["pending"] == null && (string)r["permittedPeer"] == "tls.permittedPeer=[\"SHA1:" + first + "\"]", "the rsyslog line: " + r["permittedPeer"]);
                Assert.Equal(first, (string)Admin("siem.clientcert", J("{\"action\":\"show\"}"))["active"]["sha1"], "show does not make another");
                Assert.Equal(1, AuditCount("siem.clientcert.create"), "created once");

                r = Admin("siem.clientcert", J("{\"action\":\"rotate\"}"));
                string next = (string)r["pending"]["sha1"];
                Assert.True(next != first && (string)r["active"]["sha1"] == first, "rotate stages; the active one keeps working");
                Assert.True((string)r["pending"]["subject"] != name1 && System.Text.RegularExpressions.Regex.IsMatch((string)r["pending"]["subject"], "^CN=keyway-siem-[0-9a-f]{8}$"), "rotate gives the new certificate a new name");
                Assert.Equal("tls.permittedPeer=[\"SHA1:" + first + "\",\"SHA1:" + next + "\"]", (string)r["permittedPeer"], "both, for the overlap");
                Assert.True(Audited("siem.clientcert.rotate", "ok"), "rotate audited");
                r = Admin("siem.clientcert", J("{\"action\":\"activate\"}"));
                Assert.True((string)r["active"]["sha1"] == next && r["pending"] == null, "activate switches");
                Assert.True(Audited("siem.clientcert.activate", "ok"), "activate audited");
                Assert.Throws<UserFacingException>(delegate { Admin("siem.clientcert", J("{\"action\":\"activate\"}")); }, "nothing staged");
                string keyFile = Path.Combine(data, "tenants", "default", "siem-client.key");
                Assert.False(File.ReadAllText(keyFile).Contains("pkcs8"), "the key file is not plain JSON");
                Assert.False(Directory.GetFiles(Path.Combine(data, "tenants", "default")).Any(x => x.Contains("siem-client-next")), "no staged files left");

                Admin("status", null);
                WaitFor(delegate { return srv.SiemFor("default") != null; }, "the forwarder");
                Assert.True(srv.SiemFor("default").CollectorCheck == null, "the server never sets the test-only collector check");
                JsonNode cc = Admin("status", null)["margins"]["siem"]["clientCert"];
                Assert.True(cc != null && (string)cc["sha1"] == next && (long)cc["daysLeft"] >= 728, "status shows it: " + (cc == null ? "null" : cc.ToJsonString()));

                srv.MonitorOnce();
                Assert.Equal(0, AuditCount("siem.clientcert.expiring"), "no warning two years out");
                At(700 * 1440.0, delegate { srv.MonitorOnce(); srv.MonitorOnce(); });
                Assert.Equal(1, AuditCount("siem.clientcert.expiring"), "30 days: one warning, not one per check");
                lock (hooks) Assert.True(hooks.Any(h => h.Contains("SIEM client certificate CN=keyway-siem-") && h.Contains("expires in") && h.Contains(next)), "and alerted, naming the certificate and its SHA-1");
                At(725 * 1440.0, delegate { srv.MonitorOnce(); });
                Assert.Equal(2, AuditCount("siem.clientcert.expiring"), "7 days: a second one");
                At(729.5 * 1440.0, delegate { srv.MonitorOnce(); srv.MonitorOnce(); });
                Assert.Equal(3, AuditCount("siem.clientcert.expiring"), "1 day: a third, and no more");
            }
            finally { SetPolicy(Window(-1, 1), null); }
        }

        [Test]
        public static void O99_Shutdown()
        {
            if (srv == null) return;
            a1.Dispose(); a2.Dispose(); srv.Dispose(); srv = null;
            Agent.Runner = oldRunner; Webhook.Override = null;
        }
    }
}
