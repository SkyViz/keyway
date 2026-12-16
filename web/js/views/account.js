// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check  (checked by tsc in CI: console/tsconfig.json)
// Vote 9: the user panel. "My account" (two-factor, SSH keys, my devices) and "My access" (what I can reach, my requests,
// my live sessions, my activity). Every call is a me.* method, which the server answers about the signed-in person only.
"use strict";
import { el, icon } from "../dom.js";
import { rpc } from "../api.js";
import { when, whenIso, table, section, state, button, guard, notice, confirmDialog, field, fingerprint, emptyState } from "../ui.js";

/** One-time secrets (an authenticator secret, a device token) live only here and are cleared on sign-out (vote 9, P1). */
let shown = /** @type {any} */ (null);

/**
 * Vote 10: draws the server's QR rows ('1' = dark) as an SVG built with DOM calls only (no markup strings, so it fits the
 * Trusted Types policy), with the 4-module quiet zone. Dark on white whatever the theme, so phone cameras read it.
 * @param {string[]} rows
 */
function qrSvg(rows) {
  const NS = "http://www.w3.org/2000/svg", n = rows.length, outer = String(n + 8);
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "-4 -4 " + outer + " " + outer);
  svg.setAttribute("class", "qr");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "QR code for your authenticator app");
  svg.setAttribute("shape-rendering", "crispEdges");
  const bg = document.createElementNS(NS, "rect");
  bg.setAttribute("x", "-4"); bg.setAttribute("y", "-4"); bg.setAttribute("width", outer); bg.setAttribute("height", outer);
  bg.setAttribute("fill", "#fff");
  let d = "";
  rows.forEach((row, y) => { for (let x = 0; x < row.length; x++) if (row[x] === "1") d += "M" + x + " " + y + "h1v1h-1z"; });
  const path = document.createElementNS(NS, "path");
  path.setAttribute("d", d);
  path.setAttribute("fill", "#000");
  svg.append(bg, path);
  return svg;
}

/** A 6-digit code field. @param {string} [placeholder] */
const codeInput = (placeholder) => /** @type {HTMLInputElement} */ (el("input", { inputmode: "numeric", autocomplete: "one-time-code", maxlength: 8, placeholder: placeholder || "123456", spellcheck: "false" }));

/** Asks for a current code when two-factor is on (the server checks it). @param {boolean} mfa @param {string} title @param {string} what @param {boolean} [danger] */
async function stepUp(mfa, title, what, danger) {
  const code = codeInput();
  const ok = await confirmDialog({ title, danger: !!danger, confirm: title,
    body: [el("p", {}, what), mfa ? field("Code from your authenticator app", code) : null] });
  return ok ? { code: mfa ? code.value.trim() : "" } : null;
}

/** @param {string} text @param {string} label */
function copyButton(text, label) {
  const b = el("button", { type: "button", class: "btn ghost" }, icon("copy"), label);
  b.addEventListener("click", () => guard(async () => { await navigator.clipboard.writeText(text); notice("Copied"); }));
  return b;
}

export const account = {
  id: "account", title: "My account", icon: "account", live: false,
  lede: "My account",
  reset() { shown = null; },
  sources: { me: () => rpc("me.summary"), devices: () => rpc("me.devices"), keys: () => rpc("me.ssh.list") },

  /** @param {any} d @param {any} ctx */
  render(d, ctx) {
    const me = d.me;
    return [twoFactor(me, ctx), sshKeys(me, d.keys, ctx), myDevices(me, d.devices, ctx)];
  },
};

/** @param {any} me @param {any} ctx */
function twoFactor(me, ctx) {
  const begin = () => guard(async () => {
    let p = {};
    if (me.mfa) {
      const s = await stepUp(true, "Replace authenticator", "Enter a code from the authenticator you use now. The new one replaces it only after you confirm a code from it.");
      if (!s) return;
      p = s;
    }
    const r = await rpc("me.mfa.begin", p);
    shown = { kind: "mfa", secret: r.secret, uri: r.uri, qr: r.qr };
    ctx.rerender();
  });
  const confirmNew = (/** @type {HTMLInputElement} */ code) => guard(async () => {
    let r;
    try { r = await rpc("me.mfa.confirm", { code: code.value.trim() }); }
    catch (e) {
      // Vote 10b (P3): the server ended this setup (too many wrong codes, expired, or changed); drop the dead QR code.
      if (e && /** @type {any} */ (e).setupEnded) { shown = null; ctx.rerender(); }
      throw e;
    }
    shown = null; notice(r.replaced ? "New authenticator in use; the old one no longer works" : "Two-factor is on"); ctx.reload();
  });
  const remove = () => guard(async () => {
    const s = await stepUp(true, "Turn off two-factor", "Signing in and some access will no longer ask for a code.", true);
    if (!s) return;
    await rpc("me.mfa.remove", s); notice("Two-factor is off"); ctx.reload();
  });

  const lost = el("p", { class: "muted small" }, "Lost your phone? Ask an admin to reset two-factor for you; then set it up again here.");
  if (shown && shown.kind === "mfa") {
    const code = codeInput();
    return section("Two-factor", "Add this account to your authenticator app, then enter the code it shows. Nothing changes until you do",
      Array.isArray(shown.qr) && shown.qr.length ? el("div", { class: "qr-box" }, qrSvg(shown.qr),
        el("p", { class: "muted small" }, "Scan it with your authenticator app. If you can't scan, use the secret below.")) : null,
      el("div", { class: "token-out" },
        el("div", { class: "token-head" }, el("span", {}, "Secret, shown once"), copyButton(shown.secret, "Copy secret")),
        el("code", { class: "token" }, shown.secret),
        el("div", { class: "token-head" }, el("span", {}, "Or the otpauth link, for apps that take one"), copyButton(shown.uri, "Copy link"))),
      el("div", { class: "form-row" }, field("Code from the new authenticator", code),
        el("div", { class: "field end" }, button("Confirm", () => confirmNew(code), { kind: "primary" })),
        el("div", { class: "field end" }, button("Cancel", () => { shown = null; ctx.rerender(); }, { kind: "ghost" }))));
  }
  return section("Two-factor", "A code from an authenticator app, asked when you sign in to the web app and when a rule needs a fresh check",
    el("div", { class: "kv-row" }, me.mfa ? state("On", "ok") : state("Off", me.policyUsesMfa ? "bad" : "idle"),
      el("span", { class: "row-actions" },
        button(me.mfa ? "Replace authenticator" : "Set up two-factor", begin, { kind: me.mfa ? "" : "primary" }),
        me.mfa && !me.policyUsesMfa ? button("Turn off", remove, { kind: "ghost danger-text" }) : null)),
    me.mfa && me.policyUsesMfa ? el("p", { class: "muted small" }, "Your organization's access rules use two-factor, so it stays on. You can move it to a new phone with Replace.") : null,
    !me.mfa && me.policyUsesMfa ? el("p", { class: "small" }, "Some of your access asks for a code. Set up two-factor to use it.") : null,
    lost);
}

/** @param {any} me @param {any[]} keys @param {any} ctx */
function sshKeys(me, keys, ctx) {
  const ta = /** @type {HTMLTextAreaElement} */ (el("textarea", { rows: 3, spellcheck: "false", autocomplete: "off", placeholder: "ssh-ed25519 AAAAC3Nza… you@laptop" }));
  const name = /** @type {HTMLInputElement} */ (el("input", { placeholder: "laptop", spellcheck: "false", autocomplete: "off", maxlength: 64 }));
  const add = () => guard(async () => {
    const key = ta.value.trim();
    if (!key) { notice("Paste the contents of your .pub file", "bad"); return; }
    const s = await stepUp(me.mfa, "Add SSH key", "This key can then get short-lived SSH certificates for the servers you're allowed to reach.");
    if (!s) return;
    const r = await rpc("me.ssh.add", { key, name: name.value.trim(), code: s.code });
    notice("Added " + r.fingerprint); ctx.reload();
  });
  const remove = (/** @type {any} */ k) => guard(async () => {
    const ok = await confirmDialog({ title: "Remove " + k.name, danger: true, confirm: "Remove " + k.name,
      body: [el("p", {}, "This key can no longer get SSH certificates. Certificates it already has stop working when they expire."), el("code", {}, k.fingerprint)] });
    if (!ok) return;
    await rpc("me.ssh.remove", { fingerprint: k.fingerprint }); notice("Removed " + k.name); ctx.reload();
  });
  return section("SSH keys", (me.requireRegisteredKeys ? "Required: Keyway signs only these keys. " : "") + "Public keys only (the .pub file). ed25519 is best; RSA must be 3072 bits or more. Up to " + me.maxSshKeys,
    table([
      ["Name", (k) => el("span", { class: "strong" }, k.name)],
      ["Type", (k) => k.type.replace(/^ssh-|^ecdsa-sha2-/, "") + " · " + k.bits],
      ["Fingerprint", (k) => el("code", { class: "wrap" }, k.fingerprint), "fp-col"],
      ["Added", (k) => when(k.addedAt), "nowrap"],
      ["", (k) => button("Remove", () => remove(k), { kind: "ghost danger-text" }), "act"],
    ], keys, "No SSH keys yet"),
    keys.length < me.maxSshKeys ? el("div", { class: "stack" }, field("Public key", ta), el("div", { class: "form-row" }, field("Name", name, "Optional"),
      el("div", { class: "field end" }, button("Add key", add, { kind: "primary" })))) : null);
}

/** @param {any} me @param {any[]} devices @param {any} ctx */
function myDevices(me, devices, ctx) {
  const revoke = (/** @type {any} */ n) => guard(async () => {
    const ok = await confirmDialog({ title: "Revoke " + n.name, danger: true, confirm: "Revoke " + n.name,
      body: [el("p", {}, n.name + " is disconnected at once, its sessions end and it can't reconnect with its key." + (n.current ? " You signed in to this page with it, so you'll be signed out." : "")),
        fingerprint(n.fingerprint)] });
    if (!ok) return;
    await rpc("me.devices.revoke", { id: n.id }); notice(n.name + " revoked"); ctx.reload();
  });
  const addDevice = () => guard(async () => {
    const s = await stepUp(me.mfa, "Add a device", "You get a one-time token, valid for 1 hour, that enrolls one more device as you.");
    if (!s) return;
    const r = await rpc("me.devices.token", { code: s.code });
    shown = { kind: "token", token: r.token, command: r.command, note: r.note };
    ctx.rerender();
  });
  const out = shown && shown.kind === "token" ? el("div", { class: "token-out" },
    el("div", { class: "token-head" }, el("span", {}, "Token, shown once, valid 1 hour"), copyButton(shown.token, "Copy token")),
    el("code", { class: "token" }, shown.token),
    el("div", { class: "token-head" }, el("span", {}, "On the new device"), copyButton(shown.command, "Copy command")),
    el("pre", { class: "cmd" }, shown.command),
    shown.note ? el("p", { class: "muted small" }, shown.note) : null) : null;
  return section("My devices", "Each device has its own key. Revoke one you lost or no longer use",
    table([
      ["Name", (n) => el("span", { class: "strong" }, n.name, n.current ? el("span", { class: "muted" }, " (this sign-in)") : null)],
      ["State", (n) => (n.online ? state("online", "ok") : state("offline", "idle"))],
      ["Last seen", (n) => when(n.lastSeen), "nowrap"],
      ["Enrolled", (n) => (n.via === "oidc" ? "single sign-on" : "token") + " · " + when(n.enrolled), "nowrap"],
      ["Fingerprint", (n) => fingerprint(n.fingerprint), "fp-col"],
      ["", (n) => button("Revoke", () => revoke(n), { kind: "ghost danger-text" }), "act"],
    ], devices, "No devices"),
    el("div", { class: "row-actions" }, button("Add a device", addDevice)), out);
}

export const myaccess = {
  id: "myaccess", title: "My access", icon: "key", live: true,
  lede: "My access",
  sources: { access: () => rpc("me.access"), sessions: () => rpc("me.sessions") },
  once: { requests: () => rpc("me.requests"), activity: () => rpc("me.activity") },

  /** @param {any} d @param {any} ctx */
  render(d, ctx) {
    const end = (/** @type {any} */ s) => guard(async () => {
      const ok = await confirmDialog({ title: "End session to " + s.resource, danger: true, confirm: "End session", body: el("p", {}, "The connection closes at once.") });
      if (!ok) return;
      await rpc("me.sessions.end", { sid: s.sid }); notice("Session ended"); ctx.reload();
    });
    // 9b (P3): ask for access right here; the server checks the request like `keyway request` does.
    const ask = (/** @type {any} */ r) => guard(async () => {
      const reason = /** @type {HTMLTextAreaElement} */ (el("textarea", { rows: 3, spellcheck: "true", autocomplete: "off", placeholder: "Fix the nightly backup job" }));
      const ok = await confirmDialog({ title: "Request access to " + r.resource, confirm: "Send request",
        body: [el("p", {}, "An admin is notified and approves or denies it. Say what you need it for."), field("Reason", reason)] });
      if (!ok) return;
      if (!reason.value.trim()) { notice("Give a reason, so the admin knows what it is for", "bad"); return; }
      const a = await rpc("me.request", { resource: r.resource, reason: reason.value.trim(), minutes: 60 });
      notice(a.status === "approved" ? "Approved for " + a.minutes + " minutes" : a.status === "already-allowed" ? "You already have access" : "Request sent; an admin has been notified");
      ctx.reload();
    });
    const res = d.access.resources || [];
    return [
      section("What I can reach", "Checked against the access rules for " + (d.access.device || "your device") + ". Use the keyway app to connect",
        table([
          ["Resource", (r) => el("span", {}, el("span", { class: "strong" }, r.resource), r.description ? el("span", { class: "muted small block-line" }, r.description) : null)],
          ["Kind", (r) => r.protocol || "—"],
          ["Site", (r) => r.site || "—"],
          ["Access", (r) => (r.allowed ? state("allowed", "ok") : r.needsApproval ? state("on request", "idle") : r.needsMfa ? state("needs a code", "idle") : state("not now", "bad"))],
          ["Why", (r) => (r.allowed ? el("span", { class: "muted" }, "rule " + (r.rule || "—")) : el("span", { class: "wrap small" }, r.reason || "—"))],
          ["", (r) => (!r.allowed && r.needsApproval ? button("Request", () => ask(r)) : null), "act"],
        ], res, "Nothing is shared with you yet")),
      section("My live sessions", null, table([
        ["Resource", (s) => el("span", { class: "strong" }, s.resource)],
        ["Device", (s) => s.device || "—"],
        ["Started", (s) => when(s.started), "nowrap"],
        ["Route", (s) => s.route || "—"],
        ["", (s) => button("End", () => end(s), { kind: "ghost danger-text" }), "act"],
      ], d.sessions, "No live sessions")),
      section("My requests", "Use Request on a resource above, or keyway request RESOURCE --reason \"…\" on a device", table([
        ["Resource", (a) => a.resource],
        ["Reason", (a) => el("span", { class: "wrap" }, a.reason || "—")],
        ["Status", (a) => state(a.status, a.status === "approved" ? "ok" : a.status === "denied" ? "bad" : "idle")],
        ["Asked", (a) => when(a.requestedAt), "nowrap"],
        ["Until", (a) => (a.until ? when(a.until) : "—"), "nowrap"],
      ], d.requests, "No requests")),
      section("My activity", "The last 100 audit entries by you or about you", d.activity.length ? table([
        ["Time", (a) => whenIso(a.ts), "nowrap"],
        ["Action", (a) => el("code", {}, a.action)],
        ["By", (a) => a.by],
        ["Result", (a) => (a.result === "denied" || a.result === "failed" ? state(a.result, "bad") : a.result)],
      ], d.activity, "") : emptyState("Nothing yet")),
    ];
  },
};
