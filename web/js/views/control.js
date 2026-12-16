// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check  (checked by tsc in CI: console/tsconfig.json)
// Sessions, Access (the policy), Approvals and Enroll.
"use strict";
import { el, icon } from "../dom.js";
import { rpc } from "../api.js";
import { when, num, table, section, state, button, guard, notice, confirmDialog, field } from "../ui.js";

export const sessions = {
  id: "sessions", title: "Sessions", icon: "sessions", live: true,
  lede: "Live sessions",
  sources: { list: () => rpc("sessions.list") },
  /** @param {any} d @param {any} ctx */
  render(d, ctx) {
    const end = (/** @type {any} */ s) => guard(async () => {
      const who = (s.user || "unknown user") + " to " + s.resource;
      const yes = await confirmDialog({ title: "End the session of " + who, danger: true, confirm: "End session",
        body: el("p", {}, "Session " + s.sid + " closes at the connector at once. " + (s.user || "The user") + " can open a new one if the policy still allows it.") });
      if (!yes) return;
      await rpc("sessions.kill", { sid: s.sid }); notice("Session of " + who + " ended"); ctx.reload();
    });
    return section("Open now",
      "Ending a session closes it at the connector at once. Revoking a device ends all of its sessions. Every session also has a maximum lifetime (policy routing.maxSessionMinutes, default 12 h)",
      table([
        ["Started", (s) => when(s.started), "nowrap"],
        ["Person", (s) => s.user || "—"],
        ["Resource", (s) => el("code", {}, s.resource)],
        ["Route", (s) => s.route],
        ["Ends by", (s) => (s.maxUntil ? when(s.maxUntil) : state("no limit (break-glass)", "warn")), "nowrap"],
        ["State", (s) => s.state],
        ["", (s) => button("End now", () => end(s), { kind: "ghost danger-text" }), "act"],
      ], d.list, "No sessions are open"));
  },
};

export const access = {
  id: "access", title: "Access", icon: "access", live: false,
  lede: "Access policy",
  sources: { policy: () => rpc("policy.get") },
  /** @param {any} d @param {any} ctx */
  render(d, ctx) {
    const ta = /** @type {HTMLTextAreaElement} */ (el("textarea", { class: "code", spellcheck: "false", "aria-label": "Policy JSON", rows: 24 }));
    ta.value = d.policy.json;
    const result = el("p", { class: "result", "aria-live": "polite" });
    const say = (/** @type {string} */ t, /** @type {"ok"|"bad"|"warn"|"idle"} */ k) => { result.replaceChildren(state(t, k)); };
    const lines = el("span", { class: "muted mono" }, lineCount(ta.value));
    ta.addEventListener("input", () => { lines.textContent = lineCount(ta.value); result.replaceChildren(); });
    const check = () => guard(async () => { const r = await rpc("policy.check", { json: ta.value }); say("Valid: " + num(r.resources) + " resources, " + num(r.rules) + " rules", "ok"); });
    const save = () => guard(async () => {
      const r = await rpc("policy.check", { json: ta.value });
      const yes = await confirmDialog({ title: "Save the access policy", confirm: "Save policy",
        body: el("p", {}, "It applies at once to every session and is audited. The new policy has " + num(r.resources) + " resources and " + num(r.rules) + " rules.") });
      if (!yes) return;
      const s = await rpc("policy.set", { json: ta.value }); say("Saved: " + num(s.rules) + " rules", "ok"); notice("Policy saved");
    });
    const res = /** @type {HTMLInputElement} */ (el("input", { placeholder: "billing-db", spellcheck: "false", autocomplete: "off" }));
    const who = el("div", { class: "who", "aria-live": "polite" });
    const report = () => guard(async () => {
      const name = res.value.trim();
      if (!name) throw new Error("Enter a resource name from the policy");
      const r = await rpc("report.access", { resource: name });
      who.replaceChildren(r.users.length ? el("p", {}, el("span", { class: "muted" }, num(r.users.length) + (r.users.length === 1 ? " person can reach " : " people can reach "), el("code", {}, name)),
        el("ul", { class: "names" }, r.users.map((/** @type {string} */ u) => el("li", {}, u)))) : el("p", { class: "muted" }, "Nobody can reach " + name));
    });
    res.addEventListener("keydown", (ev) => { if (ev.key === "Enter") report(); });
    return [
      section("Policy", "Strict JSON: unknown fields are rejected. Changes apply at once and are audited",
        el("div", { class: "editor" }, el("div", { class: "editor-bar" }, el("span", { class: "muted" }, "policy.json"), lines), ta),
        el("div", { class: "actions" }, button("Check", check), button("Save", save, { kind: "primary" }), result)),
      section("Who can reach a resource", null,
        el("div", { class: "form-row" }, field("Resource", res), el("div", { class: "field end" }, button("Report", report))), who),
    ];
  },
};

/** @param {string} s */
const lineCount = (s) => num(s.split("\n").length) + " lines";

export const approvals = {
  id: "approvals", title: "Approvals", icon: "approvals", live: true,
  lede: "Just-in-time access requests",
  sources: { list: () => rpc("approvals.list") },
  /** @param {any} d @param {any} ctx */
  render(d, ctx) {
    const decide = (/** @type {any} */ a, /** @type {boolean} */ ok) => guard(async () => {
      if (!ok) {
        const yes = await confirmDialog({ title: "Deny " + a.user + " access to " + a.resource, danger: true, confirm: "Deny request", body: el("p", {}, "The request for " + a.minutes + " minutes is closed and audited.") });
        if (!yes) return;
      }
      await rpc("approvals.decide", { id: a.id, approve: ok }); notice((ok ? "Approved " : "Denied ") + a.user + " for " + a.resource); ctx.reload();
    });
    const status = (/** @type {any} */ a) => (a.status === "pending" ? state("pending", "warn") : a.status === "approved" ? state("approved" + (a.until ? " until " + when(a.until) : ""), "ok")
      : a.status === "denied" ? state("denied", "bad") : state(a.status, "idle"));
    return section("Requests", "People ask for a resource for a limited time; each decision is audited", table([
      ["Requested", (a) => when(a.requestedAt), "nowrap"],
      ["Person", (a) => el("span", { class: "strong" }, a.user)],
      ["Resource", (a) => el("code", {}, a.resource)],
      ["Minutes", (a) => num(a.minutes), "num"],
      ["Reason", (a) => a.reason || el("span", { class: "muted" }, "—")],
      ["Status", status],
      ["", (a) => (a.status === "pending" ? el("span", { class: "row-actions" }, button("Approve", () => decide(a, true), { kind: "primary" }), button("Deny", () => decide(a, false), { kind: "ghost danger-text" }))
        : el("span", { class: "muted" }, a.decidedBy || "")), "act"],
    ], d.list, "No requests"));
  },
};

export const enroll = {
  id: "enroll", title: "Enroll", icon: "enroll", live: false,
  lede: "Enrollment tokens",
  sources: {},
  /** @param {any} d @param {any} ctx */
  render(d, ctx) {
    const kind = /** @type {HTMLSelectElement} */ (el("select", {}, el("option", { value: "user" }, "Person's device"), el("option", { value: "connector" }, "Connector"), el("option", { value: "agent" }, "Agent")));
    const user = /** @type {HTMLInputElement} */ (el("input", { placeholder: "maya.okafor", spellcheck: "false", autocomplete: "off" }));
    const site = /** @type {HTMLInputElement} */ (el("input", { placeholder: "toronto-dc", spellcheck: "false", autocomplete: "off" }));
    const userField = field("Person", user, "Required for a device");
    const siteField = field("Site", site, "Required for a connector, optional group for an agent");
    const sync = () => { userField.hidden = kind.value !== "user"; siteField.hidden = kind.value === "user"; };
    kind.addEventListener("change", sync); sync();
    const out = el("div", { class: "token-out", "aria-live": "polite" });
    const create = () => guard(async () => {
      const r = await rpc("token.create", { kind: kind.value, user: kind.value === "user" ? user.value.trim() || null : null, site: kind.value !== "user" ? site.value.trim() || null : null });
      const prog = kind.value === "user" ? "keyway" : "keyway-" + kind.value;
      const cmd = prog + " enroll --server <this server's address> --token " + r.token;
      out.replaceChildren(
        el("div", { class: "token-head" }, el("span", {}, "Token, shown once"), copyButton(r.token, "Copy token")),
        el("code", { class: "token" }, r.token),
        el("div", { class: "token-head" }, el("span", {}, "On the new machine"), copyButton(cmd, "Copy command")),
        el("pre", { class: "cmd" }, cmd));
    });
    return section("New token", "A token is single use and expires in 24 hours. It pins this server's key, so the device trusts the right server from its first connection",
      el("div", { class: "form-row" }, field("For", kind), userField, siteField, el("div", { class: "field end" }, button("Create token", create, { kind: "primary" }))), out);
  },
};

/** @param {string} text @param {string} label */
function copyButton(text, label) {
  const b = el("button", { type: "button", class: "btn ghost" }, icon("copy"), label);
  b.addEventListener("click", () => guard(async () => { await navigator.clipboard.writeText(text); notice("Copied"); }));
  return b;
}
