// SPDX-License-Identifier: AGPL-3.0-only
// Keyway console: plain JavaScript, no build step, no third-party code. All data is rendered with textContent.
"use strict";

const $ = (s) => document.querySelector(s);
const view = $("#view");

async function api(path, body) {
  const r = await fetch(path, {
    method: "POST", credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Keyway": "1" },
    body: JSON.stringify(body || {}),
  });
  if (r.status === 401 && path !== "/api/login") { showLogin(); throw new Error("sign in again"); }
  const j = await r.json();
  if (path === "/api/login") { if (!r.ok) throw new Error(j.error || "sign-in failed"); return j; }
  if (!j.ok) throw new Error(j.err + (j.hint ? " — " + j.hint : ""));
  return j.r;
}
const rpc = (m, p) => api("/api/rpc", { m, p: p || {} });

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "onclick" || k === "onsubmit") e[k] = v; else if (v !== null && v !== undefined) e.setAttribute(k, v);
  }
  for (const c of kids.flat()) if (c !== null && c !== undefined) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}
const when = (t) => (t ? new Date(t * 1000).toLocaleString() : "—");
function table(cols, rows) {
  return el("table", {}, el("thead", {}, el("tr", {}, cols.map((c) => el("th", {}, c[0])))),
    el("tbody", {}, rows.map((r) => el("tr", {}, cols.map((c) => el("td", {}, c[1](r)))))));
}
function flash(text, cls) { const p = el("p", { class: cls || "ok" }, text); view.prepend(p); setTimeout(() => p.remove(), 6000); }
async function guard(fn) { try { await fn(); } catch (e) { flash(e.message, "error"); } }

function showLogin() { $("#login").hidden = false; view.hidden = true; $("#nav").hidden = true; }
function showApp() { $("#login").hidden = true; view.hidden = false; $("#nav").hidden = false; go("overview"); }

$("#loginForm").onsubmit = async (ev) => {
  ev.preventDefault();
  $("#loginError").textContent = "";
  try {
    await api("/api/login", { tenant: $("#loginTenant").value.trim(), token: $("#loginToken").value.trim() });
    $("#loginToken").value = "";
    $("#tenant").textContent = $("#loginTenant").value.trim();
    showApp();
  } catch (e) { $("#loginError").textContent = e.message; }
};
$("#logout").onclick = async () => { try { await api("/api/logout"); } catch (e) { } showLogin(); };
document.querySelectorAll("nav button[data-tab]").forEach((b) => (b.onclick = () => go(b.dataset.tab)));

const tabs = {
  async overview() {
    const s = await rpc("status");
    const card = (label, n, cls) => el("div", { class: "card" }, el("div", { class: "muted" }, label), el("div", { class: "n " + (cls || "") }, n));
    view.append(el("h1", {}, s.tenantName),
      el("div", { class: "cards" }, card("Users", s.users), card("Devices", s.devices), card("Connectors", s.connectors),
        card("Agents", s.agents), card("Online now", s.online, "ok"), card("Pending approvals", s.pendingApprovals, s.pendingApprovals ? "warn" : ""),
        card("Resources", s.resources), card("Rules", s.rules), card("Relay sessions", s.relaySessions)),
      el("h2", {}, "Server"),
      table([["Item", (r) => r[0]], ["Value", (r) => el("span", { class: "mono" }, r[1])]], [
        ["Version", s.version + " (" + s.mode + ")"], ["Crypto", s.crypto + " — ML-KEM-1024 + ECDH P-384, ML-DSA + ECDSA P-384 (experimental, unaudited)"],
        ["Server key", s.serverKey], ["Root key", s.rootKey], ["Uptime", Math.round(s.uptimeSeconds / 60) + " min"]]));
  },
  async devices() {
    const nodes = await rpc("nodes.list");
    const act = (n) => el("span", {},
      n.revoked ? el("span", { class: "bad" }, "revoked") : el("button", { onclick: () => guard(async () => { if (confirm("Revoke " + n.name + "? It is disconnected at once.")) { await rpc("nodes.revoke", { id: n.id }); go("devices"); } }) }, "Revoke"),
      " ", n.signed || n.revoked || n.kind !== "user" ? "" : el("button", { onclick: () => guard(async () => { await rpc("nodes.sign", { id: n.id }); go("devices"); }) }, "Approve device"));
    view.append(el("h1", {}, "Devices, connectors and agents"),
      table([["Name", (n) => n.name], ["Kind", (n) => n.kind], ["User / site", (n) => n.user || n.site || "—"],
        ["State", (n) => el("span", { class: n.online ? "ok" : "muted" }, n.online ? "online" : "offline")], ["Last seen", (n) => when(n.lastSeen)],
        ["Device approved", (n) => (n.signed ? "yes" : "no")], ["Fingerprint", (n) => el("span", { class: "mono" }, n.fingerprint)], ["", act]], nodes));
  },
  async sessions() {
    const list = await rpc("sessions.list");
    const kill = (s) => guard(async () => { if (confirm("End session " + s.sid + " (" + s.user + " -> " + s.resource + ") now?")) { await rpc("sessions.kill", { sid: s.sid }); go("sessions"); } });
    view.append(el("h1", {}, "Live sessions"),
      el("p", { class: "muted" }, "Ending a session closes it at the connector at once. Revoking a device ends all of its sessions. Every session also has a maximum lifetime (policy routing.maxSessionMinutes, default 12 h)."),
      table([["Started", (s) => when(s.started)], ["User", (s) => s.user || "—"], ["Resource", (s) => s.resource], ["Route", (s) => s.route],
        ["Ends by", (s) => (s.maxUntil ? when(s.maxUntil) : el("span", { class: "warn" }, "no limit (break-glass)"))], ["State", (s) => s.state],
        ["", (s) => el("button", { onclick: () => kill(s) }, "End now")]], list));
  },
  async access() {
    const pol = await rpc("policy.get");
    const ta = el("textarea", { spellcheck: "false" }); ta.value = pol.json;
    const out = el("p", { class: "muted" }, "Policy is strict JSON: unknown fields are rejected. Changes apply immediately and are audited.");
    const res = el("input", { placeholder: "resource name" });
    const who = el("div", { class: "out" }, "");
    view.append(el("h1", {}, "Access policy"), out, ta,
      el("div", { class: "row" },
        el("button", { onclick: () => guard(async () => { const r = await rpc("policy.check", { json: ta.value }); out.textContent = "Valid: " + r.resources + " resources, " + r.rules + " rules."; out.className = "ok"; }) }, "Check"),
        el("button", { class: "primary", onclick: () => guard(async () => { const r = await rpc("policy.set", { json: ta.value }); flash("Saved: " + r.rules + " rules."); }) }, "Save")),
      el("h2", {}, "Who can reach…"),
      el("div", { class: "row" }, res, el("button", { onclick: () => guard(async () => { const r = await rpc("report.access", { resource: res.value.trim() }); who.textContent = r.users.length ? r.users.join(", ") : "nobody"; }) }, "Report")), who);
  },
  async approvals() {
    const list = await rpc("approvals.list");
    const decide = (a, ok) => guard(async () => { await rpc("approvals.decide", { id: a.id, approve: ok }); go("approvals"); });
    view.append(el("h1", {}, "Just-in-time access requests"),
      table([["Requested", (a) => when(a.requestedAt)], ["User", (a) => a.user], ["Resource", (a) => a.resource], ["Minutes", (a) => a.minutes],
        ["Reason", (a) => a.reason], ["Status", (a) => a.status + (a.until ? " until " + when(a.until) : "")],
        ["", (a) => (a.status === "pending" ? el("span", {}, el("button", { class: "primary", onclick: () => decide(a, true) }, "Approve"), " ", el("button", { onclick: () => decide(a, false) }, "Deny")) : a.decidedBy || "")]], list));
  },
  async servers() {
    const nodes = (await rpc("nodes.list")).filter((n) => n.kind === "agent");
    const runs = await rpc("runbook.list", { limit: 20 });
    const name = el("input", { placeholder: "runbook name (from the agent's agent.json)" });
    const target = el("input", { placeholder: "* or site:NAME or name:HOST", value: "*" });
    const checks = (n) => (n.checks || []).map((c) => el("div", { class: c.ok ? "ok" : "bad" }, (c.ok ? "✓ " : "✗ ") + c.name + ": " + c.detail));
    view.append(el("h1", {}, "Servers (agents)"),
      table([["Name", (n) => n.name], ["State", (n) => el("span", { class: n.online ? "ok" : "bad" }, n.online ? "online" : "offline")],
        ["System", (n) => (n.inventory ? n.inventory.os + ", " + n.inventory.cpus + " CPU, up " + Math.round(n.inventory.uptimeSeconds / 3600) + " h" : "—")],
        ["Checks", checks], ["Drift", (n) => (n.drift ? el("span", {}, el("span", { class: "warn" }, "changed "), el("button", { onclick: () => guard(async () => { await rpc("drift.accept", { id: n.id }); go("servers"); }) }, "Accept")) : "none")]], nodes),
      el("h2", {}, "Run a runbook on a group"),
      el("div", { class: "row" }, name, target, el("button", { class: "primary", onclick: () => guard(async () => { const r = await rpc("runbook.run", { name: name.value.trim(), target: target.value.trim() }); flash("Sent to " + r.length + " agent(s)."); setTimeout(() => go("servers"), 1500); }) }, "Run")),
      el("h2", {}, "Recent runs"),
      table([["When", (r) => when(r.requestedAt)], ["Runbook", (r) => r.name], ["Status", (r) => r.status + (r.status === "done" || r.status === "failed" ? " (exit " + r.exitCode + ")" : "")],
        ["Output", (r) => el("div", { class: "mono" }, (r.output || "").slice(0, 400))]], runs));
  },
  async audit() {
    const list = await rpc("audit.list", { limit: 200 });
    const out = el("span", {});
    view.append(el("h1", {}, "Audit log"),
      el("div", { class: "row" }, el("button", { onclick: () => guard(async () => { const v = await rpc("audit.verify"); out.textContent = v.ok ? " Intact: " + v.entries + " entries, chain and post-quantum signatures verified." : " TAMPERED: " + v.problem; out.className = v.ok ? "ok" : "bad"; }) }, "Verify integrity"), out),
      table([["Time", (a) => a.ts], ["Actor", (a) => a.actor], ["Action", (a) => a.action], ["Target", (a) => a.target || ""],
        ["Result", (a) => el("span", { class: a.result === "denied" || a.result === "failed" ? "bad" : "" }, a.result)],
        ["Details", (a) => el("span", { class: "mono" }, a.details ? JSON.stringify(a.details) : "")]], list));
  },
  async enroll() {
    const kind = el("select", {}, el("option", {}, "user"), el("option", {}, "connector"), el("option", {}, "agent"));
    const user = el("input", { placeholder: "user name (for user tokens)" });
    const site = el("input", { placeholder: "site (connectors; optional group for agents)" });
    const out = el("div", { class: "out mono" }, "");
    view.append(el("h1", {}, "Enrollment tokens"),
      el("p", { class: "muted" }, "A token is single use and expires in 24 hours. It pins this server's key, so the device trusts the right server from its first connection."),
      el("div", { class: "row" }, kind, user, site, el("button", { class: "primary", onclick: () => guard(async () => {
        const r = await rpc("token.create", { kind: kind.value, user: user.value.trim() || null, site: site.value.trim() || null });
        const prog = kind.value === "user" ? "keyway" : "keyway-" + kind.value;
        out.textContent = r.token + "\n\n" + prog + " enroll --server <this server's address> --token " + r.token;
      }) }, "Create token")), out);
  },
};

async function go(tab) {
  document.querySelectorAll("nav button[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  view.replaceChildren();
  await guard(() => tabs[tab]());
}

(async () => { try { await rpc("status"); showApp(); } catch (e) { showLogin(); } })();
