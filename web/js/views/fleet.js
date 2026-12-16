// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check  (checked by tsc in CI: console/tsconfig.json)
// Devices (every enrolled node) and Servers (agents, their checks and runbook runs).
"use strict";
import { el, icon } from "../dom.js";
import { rpc } from "../api.js";
import { when, dur, table, section, fingerprint, state, button, guard, notice, confirmDialog, field } from "../ui.js";

const KIND = { user: "Device", connector: "Connector", agent: "Agent" };

export const devices = {
  id: "devices", title: "Devices", icon: "devices", live: true,
  lede: "Devices, connectors and agents",
  sources: { nodes: () => rpc("nodes.list") },

  /** @param {any} d @param {any} ctx */
  render(d, ctx) {
    const revoke = (/** @type {any} */ n) => guard(async () => {
      const yes = await confirmDialog({ title: "Revoke " + n.name, danger: true, confirm: "Revoke " + n.name,
        body: [el("p", {}, (KIND[n.kind] || n.kind) + " " + n.name + (n.user ? " of " + n.user : n.site ? " at " + n.site : "") +
          " is disconnected at once and every session it has ends. It can't reconnect with its current key."), fingerprint(n.fingerprint)] });
      if (!yes) return;
      await rpc("nodes.revoke", { id: n.id }); notice(n.name + " revoked"); ctx.reload();
    });
    const approve = (/** @type {any} */ n) => guard(async () => { await rpc("nodes.sign", { id: n.id }); notice(n.name + " approved"); ctx.reload(); });
    return section("All nodes", "A device belongs to a person; connectors and agents belong to a site",
      table([
        ["Name", (n) => el("span", { class: "strong" }, n.name)],
        ["Kind", (n) => KIND[n.kind] || n.kind],
        ["Person or site", (n) => n.user || n.site || "—"],
        ["State", (n) => (n.revoked ? state("revoked", "bad") : n.online ? state("online", "ok") : state("offline", "idle"))],
        ["Last seen", (n) => when(n.lastSeen), "nowrap"],
        ["Device approved", (n) => (n.kind !== "user" ? "—" : n.signed ? "yes" : "no")],
        ["Fingerprint", (n) => fingerprint(n.fingerprint), "fp-col"],
        ["", (n) => el("span", { class: "row-actions" },
          !n.revoked && n.kind === "user" && !n.signed ? button("Approve device", () => approve(n)) : null,
          n.revoked ? null : button("Revoke", () => revoke(n), { kind: "ghost danger-text" })), "act"],
      ], d.nodes, "Nothing is enrolled yet. Create a token on the Enroll page"));
  },
};

export const servers = {
  id: "servers", title: "Servers", icon: "servers", live: true,
  lede: "Agents, their checks and runbook runs",
  sources: { nodes: () => rpc("nodes.list"), runs: () => rpc("runbook.list", { limit: 20 }) },

  /** Built once per visit, so a refresh never clears what someone is typing. @param {any} ctx */
  keep(ctx) {
    const name = el("input", { placeholder: "disk-report", spellcheck: "false", autocomplete: "off" });
    const target = el("input", { value: "*", spellcheck: "false", autocomplete: "off" });
    const run = () => guard(async () => {
      const n = /** @type {HTMLInputElement} */ (name).value.trim(), t = /** @type {HTMLInputElement} */ (target).value.trim();
      if (!n) throw new Error("Enter the runbook name from the agent's agent.json");
      const r = await rpc("runbook.run", { name: n, target: t });
      notice("Sent " + n + " to " + r.length + (r.length === 1 ? " agent" : " agents")); ctx.reload();
    });
    return { form: el("div", { class: "form-row" }, field("Runbook", name, "Its name in the agent's agent.json"),
      field("Target", target, "* for all, site:NAME or name:HOST"), el("div", { class: "field end" }, button("Run", run, { kind: "primary" }))) };
  },

  /** @param {any} d @param {any} ctx @param {any} keep */
  render(d, ctx, keep) {
    const agents = d.nodes.filter((/** @type {any} */ n) => n.kind === "agent");
    const checks = (/** @type {any} */ n) => (n.checks && n.checks.length ? el("ul", { class: "checks" }, n.checks.map((/** @type {any} */ c) =>
      el("li", { "data-state": c.ok ? "ok" : "bad" }, icon(c.ok ? "check" : "cross", c.ok ? "passed" : "failed"), c.name + ": " + c.detail))) : el("span", { class: "muted" }, "none reported"));
    const drift = (/** @type {any} */ n) => (n.drift ? el("span", { class: "row-actions" }, state("changed", "warn"),
      button("Accept", () => guard(async () => { await rpc("drift.accept", { id: n.id }); notice("Drift accepted on " + n.name); ctx.reload(); }), { kind: "ghost" })) : "none");
    const runState = (/** @type {any} */ r) => {
      const st = r.status === "done" ? state("done", "ok") : r.status === "failed" ? state("failed", "bad") : r.status === "lost" ? state("lost", "bad")
        : r.status === "sent" ? state("running", "warn") : state(r.status, "idle");
      return el("span", {}, st, r.status === "done" || r.status === "failed" ? el("span", { class: "muted" }, " exit " + r.exitCode) : null, r.late ? el("span", { class: "muted" }, " late result") : null);
    };
    const byId = new Map(d.nodes.map((/** @type {any} */ n) => [n.id, n.name]));
    return [
      section("Agents", null, table([
        ["Name", (n) => el("span", { class: "strong" }, n.name)],
        ["State", (n) => (n.online ? state("online", "ok") : state("offline", "bad"))],
        ["System", (n) => (n.inventory ? n.inventory.os + " · " + n.inventory.cpus + " CPU · up " + dur(n.inventory.uptimeSeconds) : "—")],
        ["Checks", checks],
        ["Drift", drift],
      ], agents, "No agents yet. Enroll one with keyway-agent and an agent token")),
      section("Run a runbook on a group", "Each agent runs only the runbooks its own agent.json defines", keep.form),
      section("Recent runs", null, table([
        ["When", (r) => when(r.requestedAt), "nowrap"],
        ["Runbook", (r) => el("code", {}, r.name)],
        ["Agent", (r) => byId.get(r.nodeId) || "—"],
        ["Status", runState],
        ["Output", (r) => (r.output ? el("details", { class: "output" }, el("summary", {}, firstLine(r.output)), el("pre", {}, r.output.slice(0, 4000))) : el("span", { class: "muted" }, "—"))],
      ], d.runs, "No runs yet")),
    ];
  },
};

/** @param {string} s */
function firstLine(s) { const l = s.trim().split("\n")[0]; return l.length > 72 ? l.slice(0, 72) + "…" : l; }
