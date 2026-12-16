// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check  (checked by tsc in CI: console/tsconfig.json)
// Shared pieces: tables, confirmation dialogs, notices, times, fingerprints, states and empty states.
"use strict";
import { el, icon, bitting, $ } from "./dom.js";

/** Unix seconds to local date and time, one format everywhere. @param {number} [t] */
export function when(t) {
  if (!t) return "—";
  const d = new Date(t * 1000);
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) + ", " +
    d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}
/** ISO time string from the audit log. @param {string} iso */
export const whenIso = (iso) => (iso ? when(Date.parse(iso) / 1000) : "—");

/** Seconds as a short duration: 45 s, 12 min, 3 h 20 min, 2 d. @param {number} s */
export function dur(s) {
  s = Math.max(0, Math.round(s));
  if (s < 90) return s + " s";
  const m = Math.round(s / 60);
  if (m < 90) return m + " min";
  const h = Math.floor(m / 60);
  if (h < 48) return h + " h" + (m % 60 ? " " + (m % 60) + " min" : "");
  return Math.round(h / 24) + " d";
}

/** Integer with grouping, tabular in CSS. @param {number} n */
export const num = (n) => (typeof n === "number" ? n.toLocaleString() : "—");

/**
 * @template T
 * @param {Array<[string, (row: T) => any, string?]>} cols label, cell, optional class ("num", "act", "fp")
 * @param {T[]} rows @param {string} empty text when there are no rows
 */
export function table(cols, rows, empty) {
  if (!rows || rows.length === 0) return emptyState(empty);
  return el("div", { class: "table-wrap" },
    el("table", {},
      el("thead", {}, el("tr", {}, cols.map((c) => el("th", { class: c[2] || null, "data-col": c[0] ? null : "actions" }, c[0] || el("span", { class: "sr" }, "Actions"))))),
      el("tbody", {}, rows.map((r) => el("tr", {}, cols.map((c) => el("td", { class: c[2] || null }, c[1](r))))))));
}

/** @param {string} text */
export const emptyState = (text) => el("p", { class: "empty" }, text);

/** A state word with a small dot. The word carries the meaning, the dot only repeats it. @param {string} word @param {"ok"|"bad"|"warn"|"idle"} kind */
export const state = (word, kind) => el("span", { class: "state", "data-state": kind }, el("span", { class: "dot", "aria-hidden": "true" }), word);

/** Full fingerprint in mono with the decorative bitting beside it. @param {string} fp */
export const fingerprint = (fp) => (fp ? el("span", { class: "fp" }, bitting(fp), el("code", {}, fp)) : "—");

/** Section with a heading and optional note. @param {string} title @param {any} [note] @param {...any} kids */
export const section = (title, note, ...kids) =>
  el("section", { class: "block" }, el("div", { class: "block-head" }, el("h2", {}, title), note ? el("p", { class: "note" }, note) : null), kids);

/** Button. @param {string} label @param {() => any} onClick @param {{kind?: string, icon?: any, title?: string}} [o] */
export const button = (label, onClick, o) =>
  el("button", { type: "button", class: "btn" + (o && o.kind ? " " + o.kind : ""), title: (o && o.title) || null, on: { click: onClick } },
    o && o.icon ? icon(o.icon) : null, label);

// ---- notices ---------------------------------------------------------------------------------------------------
/** @param {string} text @param {"ok"|"bad"} [kind] */
export function notice(text, kind) {
  const box = $("#notices");
  const n = el("div", { class: "notice", "data-state": kind || "ok", role: kind === "bad" ? "alert" : "status" },
    icon(kind === "bad" ? "alert" : "check"), el("span", {}, text),
    el("button", { type: "button", class: "btn ghost icon-only", "aria-label": "Dismiss", on: { click: () => n.remove() } }, icon("cross")));
  box.appendChild(n);
  setTimeout(() => n.remove(), kind === "bad" ? 12000 : 6000);
}

/** Runs an action and reports a failure as a notice. @param {() => Promise<any>} fn */
export async function guard(fn) {
  try { return await fn(); } catch (e) { notice(e instanceof Error ? e.message : String(e), "bad"); }
}

// ---- confirmation dialog -----------------------------------------------------------------------------------------
/**
 * Native <dialog>. The title names the exact target, so nobody revokes or ends the wrong thing (vote 7).
 * @param {{title: string, body: any, confirm: string, danger?: boolean}} o @returns {Promise<boolean>}
 */
export function confirmDialog(o) {
  return new Promise((resolve) => {
    const d = /** @type {HTMLDialogElement} */ (el("dialog", { class: "dialog", "aria-labelledby": "dlg-title" }));
    const done = (/** @type {boolean} */ v) => { d.close(); d.remove(); resolve(v); };
    const ok = el("button", { type: "button", class: "btn " + (o.danger ? "danger" : "primary"), on: { click: () => done(true) } }, o.confirm);
    d.append(el("h2", { id: "dlg-title" }, o.title), el("div", { class: "dialog-body" }, o.body),
      el("div", { class: "dialog-actions" }, el("button", { type: "button", class: "btn", on: { click: () => done(false) } }, "Cancel"), ok));
    d.addEventListener("cancel", (ev) => { ev.preventDefault(); done(false); });
    document.body.appendChild(d);
    d.showModal();
    ok.focus();
  });
}

/** Labelled input row for small forms. @param {string} label @param {HTMLElement} control @param {string} [hint] */
export function field(label, control, hint) {
  const id = "f-" + Math.random().toString(36).slice(2, 8);
  control.id = id;
  return el("div", { class: "field" }, el("label", { for: id }, label), control, hint ? el("span", { class: "hint" }, hint) : null);
}
