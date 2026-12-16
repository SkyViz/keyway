// SPDX-License-Identifier: AGPL-3.0-only
// B4 operations on the control side.
//   F46 four-eyes runbooks: policy commands.needApproval lists runbooks (or prefixes ending in *) whose runs wait
//       for a SECOND admin (runbook approve BATCH); the requester can never approve their own request.
//   F44 patch rollout: `patch rollout` patches agents one batch at a time, only inside maintenance.window
//       ("sat,sun 02:00-05:00", UTC), and stops at the first failure with an alert.
//   F43/F41/F47 results come back as ordinary runs; failures alert.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json.Nodes;
using Keyway.Core;

namespace Keyway.Server
{
    public sealed partial class KeywayServer
    {
        static bool NeedsApproval(Policy pol, string name)
        {
            if (pol.Commands == null || pol.Commands.NeedApproval == null || name == null) return false;
            foreach (string x in pol.Commands.NeedApproval)
                if (x == name || (x.EndsWith("*") && name.StartsWith(x.Substring(0, x.Length - 1)))) return true;
            return false;
        }

        /// "sat,sun 02:00-05:00" (UTC; days optional, "*" = every day). Null or empty = always.
        public static bool InWindow(string window, DateTime utc)
        {
            if (string.IsNullOrWhiteSpace(window)) return true;
            string[] parts = window.Trim().Split(' ');
            string days = parts.Length == 2 ? parts[0] : "*", span = parts[parts.Length - 1];
            if (days != "*" && !days.ToLowerInvariant().Split(',').Contains(utc.DayOfWeek.ToString().Substring(0, 3).ToLowerInvariant())) return false;
            string[] se = span.Split('-');
            TimeSpan a = TimeSpan.ParseExact(se[0], "hh\\:mm", CultureInfo.InvariantCulture), b = TimeSpan.ParseExact(se[1], "hh\\:mm", CultureInfo.InvariantCulture);
            TimeSpan t = utc.TimeOfDay;
            return a <= b ? t >= a && t < b : t >= a || t < b;   // windows may cross midnight
        }

        List<Node> AgentsFor(string tenant, string target)
        {
            lock (St.Sync) return St.D.Nodes.Where(x => x.TenantId == tenant && x.Kind == "agent" && !x.Revoked &&
                (target == "*" || target == "node:" + x.Id || target == "site:" + x.Site || target == "name:" + x.Name)).OrderBy(x => x.Name).ToList();
        }

        void Send(RunbookRun r)
        {
            Mux am = LiveMux(r.NodeId);
            r.Status = am == null ? "offline" : "sent";
            if (am != null) r.SentAt = Clock.Unix();
            if (am != null) am.Notify("runbook", O("id", r.Id, "name", r.Name));
        }

        bool OpsAdmin(string tenant, string actor, string method, JsonObject p, out JsonNode result)
        {
            result = null;
            Policy pol = PolicyFor(tenant);
            switch (method)
            {
                case "runbook.run":
                    {
                        string name = S(p, "name");
                        if (!NeedsApproval(pol, name)) return false;
                        result = CreateRuns(tenant, actor, name, S(p, "target") ?? "*", "awaiting-approval", "b");
                        Audit.Append(tenant, actor, "runbook.request", name, "awaiting-approval", O("target", S(p, "target") ?? "*", "batch", (string)((JsonArray)result)[0]["batch"]));
                        Alert(tenant, actor + " asks to run '" + name + "' (needs a second admin: keyway-server runbook approve " + (string)((JsonArray)result)[0]["batch"] + ")", null);
                        return true;
                    }
                case "patch.rollout":
                    {
                        string target = S(p, "target") ?? "*";
                        bool approval = NeedsApproval(pol, "patch");
                        JsonArray runs = CreateRuns(tenant, actor, "patch", target, approval ? "awaiting-approval" : "queued", "p");
                        Audit.Append(tenant, actor, "patch.rollout", target, approval ? "awaiting-approval" : "queued", O("agents", runs.Count, "window", pol.Maintenance == null ? null : pol.Maintenance.Window));
                        if (!approval && runs.Count > 0) RolloutStep(tenant, (string)runs[0]["batch"]);
                        result = runs;
                        return true;
                    }
                case "runbook.approve":
                case "runbook.deny":
                    {
                        string batch = S(p, "batch");
                        List<RunbookRun> rs;
                        lock (St.Sync) rs = St.D.Runs.Where(x => x.TenantId == tenant && x.Batch == batch && x.Status == "awaiting-approval").ToList();
                        if (rs.Count == 0) throw new UserFacingException("Nothing waits for approval under " + batch + ".", "List runs: keyway-server runbook list");
                        if (rs.Any(x => x.RequestedBy == actor)) throw new UserFacingException("You asked for this run; another admin must approve it.", "Four-eyes rule (policy commands.needApproval).");
                        bool ok = method == "runbook.approve";
                        foreach (RunbookRun r in rs)
                        {
                            r.ApprovedBy = actor;
                            if (!ok) r.Status = "denied";
                            else if (batch.StartsWith("p")) r.Status = "queued";
                            else Send(r);
                        }
                        St.Save();
                        Audit.Append(tenant, actor, ok ? "runbook.approve" : "runbook.deny", rs[0].Name, "ok", O("batch", batch, "requestedBy", rs[0].RequestedBy, "runs", rs.Count));
                        if (ok && batch.StartsWith("p")) RolloutStep(tenant, batch);
                        JsonArray a = new JsonArray();
                        foreach (RunbookRun r in rs) a.Add(O("id", r.Id, "status", r.Status));
                        result = a;
                        return true;
                    }
            }
            return false;
        }

        JsonArray CreateRuns(string tenant, string actor, string name, string target, string status, string batchPrefix)
        {
            if (string.IsNullOrEmpty(name)) throw new UserFacingException("Which runbook?", "");
            List<Node> agents = AgentsFor(tenant, target);
            if (agents.Count == 0) throw new UserFacingException("No agent matches '" + target + "'.", "Targets: *, site:NAME, name:HOST, node:ID");
            string batch = Store.NewId(batchPrefix);
            JsonArray a = new JsonArray();
            foreach (Node ag in agents)
            {
                RunbookRun r = new RunbookRun();
                r.Id = Store.NewId("r"); r.TenantId = tenant; r.NodeId = ag.Id; r.Name = name; r.RequestedBy = actor; r.RequestedAt = Clock.Unix();
                r.Status = status; r.Batch = batch;
                lock (St.Sync) { St.D.Runs.Add(r); if (St.D.Runs.Count > 2000) St.D.Runs.RemoveAt(0); }
                a.Add(O("id", r.Id, "agent", ag.Name, "status", r.Status, "batch", batch));
            }
            St.Save();
            return a;
        }

        /// Starts the next host of a rollout when none is running and the maintenance window is open.
        void RolloutStep(string tenant, string batch)
        {
            Policy pol = PolicyFor(tenant);
            lock (St.Sync)
            {
                List<RunbookRun> rs = St.D.Runs.Where(x => x.TenantId == tenant && x.Batch == batch).ToList();
                if (rs.Any(x => x.Status == "sent")) return;
                if (!InWindow(pol.Maintenance == null ? null : pol.Maintenance.Window, Clock.Now())) return;
                RunbookRun next = rs.FirstOrDefault(x => x.Status == "queued");
                if (next == null) return;
                Send(next);
                if (next.Status == "offline") { Alert(tenant, "Patch rollout " + batch + ": agent " + next.NodeId + " is offline; the rollout stopped.", null); foreach (RunbookRun x in rs.Where(y => y.Status == "queued")) x.Status = "stopped"; }
            }
            St.Save();
        }

        void RunFinished(Node n, RunbookRun r)
        {
            if (r.Status != "done") Alert(n.TenantId, r.Name + " on " + n.Name + " " + r.Status + (r.Name == "backup" ? " (backup or its restore test)" : ""), null);
            if (r.Batch == null || !r.Batch.StartsWith("p")) return;
            if (r.Status == "done") { RolloutStep(n.TenantId, r.Batch); return; }
            int stopped = 0;
            lock (St.Sync) foreach (RunbookRun x in St.D.Runs.Where(y => y.Batch == r.Batch && y.Status == "queued")) { x.Status = "stopped"; stopped++; }
            St.Save();
            Audit.Append(n.TenantId, "control", "patch.rollout", r.Batch, "stopped", O("failedOn", n.Name, "notPatched", stopped));
        }

        public const long LostAfterSeconds = 3 * 3600;   // agents that don't report "running" (before R2): longer than their 2.5 h step cap

        static long RunSilentSeconds(Policy pol) { return (pol.Alerts != null && pol.Alerts.RunSilentMinutes > 0 ? pol.Alerts.RunSilentMinutes : 10) * 60L; }
        static long RunDeadlineSeconds(Policy pol) { return (pol.Alerts != null && pol.Alerts.RunDeadlineHours > 0 ? pol.Alerts.RunDeadlineHours : 24) * 3600L; }

        /// P5: a run that will never report (agent restarted, reconnected, or silent for too long) becomes "lost":
        /// alerted, audited, and a rollout stops instead of hanging.
        void RunsLost(Node n, string why) { RunsLost(n, why, delegate (RunbookRun r) { return true; }); }

        void RunsLost(Node n, string why, Func<RunbookRun, bool> which)
        {
            List<RunbookRun> rs;
            lock (St.Sync) rs = St.D.Runs.Where(x => x.NodeId == n.Id && x.Status == "sent" && which(x)).ToList();
            foreach (RunbookRun r in rs)
            {
                r.Status = "lost"; r.Output = why; r.FinishedAt = Clock.Unix();
                Audit.Append(n.TenantId, "control", "runbook.lost", r.Name, "lost", O("id", r.Id, "agent", n.Name, "why", why));
                RunFinished(n, r);
            }
            if (rs.Count > 0) St.Save();
        }

        /// R2: hello and heartbeat from a current agent list the runs it is still working on (or has finished but not yet
        /// reported). Only this node's runs count, at most 64. Time is the server's clock when the message arrives.
        void RunsProgress(Node n, JsonArray running, bool hello)
        {
            n.ReportsRunning = true;
            HashSet<string> ids = new HashSet<string>();
            foreach (JsonNode x in running)
            {
                if (ids.Count >= 64) break;
                if (x != null && x.GetValueKind() == System.Text.Json.JsonValueKind.String) ids.Add(x.ToString());
            }
            long now = Clock.Unix();
            List<RunbookRun> mine;
            lock (St.Sync) mine = St.D.Runs.Where(x => x.NodeId == n.Id && ids.Contains(x.Id)).ToList();
            foreach (RunbookRun r in mine)
            {
                if (r.Status == "sent") r.LastProgress = now;
                else if (r.Status == "lost" && !r.Late)
                {
                    r.Late = true;
                    Audit.Append(n.TenantId, n.Name, "runbook.late", r.Name, "running", O("id", r.Id, "hint", "the agent still runs it after it was marked lost"));
                }
            }
            if (hello) RunsLost(n, "the agent reconnected and is not running it (restarted, or the request never arrived)", delegate (RunbookRun r) { return !ids.Contains(r.Id); });
        }

        /// R2: after a server start or a standby takeover, nobody heard the agents for a while; give every run a fresh clock.
        void ResetRunClocks()
        {
            long now = Clock.Unix();
            lock (St.Sync) foreach (RunbookRun r in St.D.Runs.Where(x => x.Status == "sent")) r.LastProgress = now;
        }

        /// P5 (round 6): how close each new limit is, so operators see near-misses before a fence or a lost rollout.
        JsonObject Margins(string tenant, Policy pol)
        {
            long now = Clock.Unix();
            List<RunbookRun> sent;
            lock (St.Sync) sent = St.D.Runs.Where(x => x.TenantId == tenant && x.Status == "sent" && x.SentAt > 0).ToList();
            JsonObject runs = O("running", sent.Count,
                "longestSilentSeconds", sent.Count == 0 ? 0 : sent.Max(x => now - Math.Max(x.LastProgress, x.SentAt)), "silentLimitSeconds", RunSilentSeconds(pol),
                "oldestSentSeconds", sent.Count == 0 ? 0 : sent.Max(x => now - x.SentAt), "deadlineSeconds", RunDeadlineSeconds(pol));
            return O("watchdog", WatchdogStatus(), "runs", runs, "siem", SiemMargin(tenant, pol));
        }

        void OpsMonitor(Tenant t, Policy pol, long now)
        {
            SiemMonitor(t.Id, pol);   // R4
            try { SiemCertMonitor(t.Id, pol); } catch (Exception ex) { Log.Warn("SIEM client certificate check: " + ex.Message); }   // vote 13
            long silent = RunSilentSeconds(pol), deadline = RunDeadlineSeconds(pol);
            List<RunbookRun> sent;
            lock (St.Sync) sent = St.D.Runs.Where(x => x.TenantId == t.Id && x.Status == "sent" && x.SentAt > 0).ToList();
            foreach (IGrouping<string, RunbookRun> g in sent.GroupBy(x => x.NodeId))
            {
                Node n; lock (St.Sync) n = St.D.Nodes.FirstOrDefault(x => x.Id == g.Key);
                if (n == null) continue;
                RunsLost(n, "still not finished after " + deadline / 3600 + " h (alerts.runDeadlineHours)", delegate (RunbookRun r) { return now - r.SentAt > deadline; });
                if (n.ReportsRunning)
                    RunsLost(n, "the agent stopped reporting it as running for " + silent / 60 + " min (alerts.runSilentMinutes)", delegate (RunbookRun r) { return now - Math.Max(r.LastProgress, r.SentAt) > silent; });
                else
                    RunsLost(n, "no result within " + (LostAfterSeconds / 3600) + " h", delegate (RunbookRun r) { return now - r.SentAt > LostAfterSeconds; });
            }
            List<string> batches;
            lock (St.Sync) batches = St.D.Runs.Where(x => x.TenantId == t.Id && x.Batch != null && x.Batch.StartsWith("p") && x.Status == "queued").Select(x => x.Batch).Distinct().ToList();
            foreach (string b in batches) RolloutStep(t.Id, b);
        }
    }
}
