// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check  (checked by tsc in CI: console/tsconfig.json)
// Audit: the hash chain as a strip of linked entries, verified only by the server's own audit.verify, and the log.
"use strict";
import { el } from "../dom.js";
import { rpc } from "../api.js";
import { whenIso, num, table, section, state, button, guard } from "../ui.js";

const STRIP = 48;   // entries drawn in the strip

/** Last verify result, kept while the page is open so a refresh doesn't hide it. @type {any} */
let verdict = null;
/** Bumped by reset(); a verify that started before a sign-out drops its answer (vote 7c, P1). */
let epoch = 0;

export default {
  id: "audit", title: "Audit", icon: "audit", live: false,
  /** Forgets the verify result at sign-out, so a new session never inherits it (vote 7b, P1). */
  reset() { verdict = null; epoch++; },
  lede: "Audit log",
  sources: { list: () => rpc("audit.list", { limit: 200 }) },
  /** @param {any} d @param {any} ctx */
  render(d, ctx) {
    const full = !ctx.caps || ctx.caps.role === "admin";   // vote 9: verifying reads the whole log, so it is for full admins only
    const list = d.list.slice().sort((/** @type {any} */ a, /** @type {any} */ b) => b.seq - a.seq);   // newest first, whatever order the RPC used
    const lastSeq = list.length ? list[0].seq : 0;
    const bad = verdict && !verdict.ok ? badSeq(verdict.problem) : 0;
    const verify = () => guard(async () => {
      const mine = epoch, v = await rpc("audit.verify");
      if (mine !== epoch) return;
      verdict = v; verdict.at = lastSeq; ctx.rerender();
    });

    const strip = el("ol", { class: "chain", "aria-label": "The last " + Math.min(STRIP, list.length) + " entries of the hash chain, oldest on the left" },
      list.slice(0, STRIP).reverse().map((/** @type {any} */ a) => {
        const s = bad && a.seq === bad ? "bad" : verdict && verdict.ok && a.seq <= verdict.at ? "ok" : bad && a.seq > bad ? "bad-after" : "idle";
        return el("li", { "data-state": s, title: "#" + a.seq + " " + a.action + " · " + a.result },
          el("span", { class: "sr" }, "Entry " + a.seq + ", " + a.action + (s === "bad" ? ", tampered" : s === "ok" ? ", verified" : "")));
      }));

    let summary;
    if (!verdict) summary = el("p", { class: "muted" }, "Not verified in this visit. Verifying reads the whole log on the server and checks every link and signature");
    else if (verdict.ok) summary = el("p", {}, state("Intact", "ok"), " " + num(verdict.entries) + " entries, hash chain and post-quantum signatures verified by the server (experimental, unaudited)");
    else summary = el("p", { class: "tampered", role: "alert" }, state("Tampered", "bad"), " " + verdict.problem +
      (bad && !list.slice(0, STRIP).some((/** @type {any} */ a) => a.seq === bad) ? ". That entry is older than the strip shows" : ""));

    return [
      section("Hash chain", "Each entry is linked to the one before it and signed by the server key",
        el("div", { class: "chain-box" }, strip,
          el("div", { class: "chain-foot" }, full ? summary : el("p", { class: "muted" }, "A full admin can verify the whole log"),
            full ? button(verdict ? "Verify again" : "Verify integrity", verify, { kind: verdict ? "" : "primary" }) : null))),
      section("Entries", "Newest first, the last " + num(list.length), table([
        ["#", (a) => el("span", { class: "mono muted" }, a.seq), "num"],
        ["Time", (a) => whenIso(a.ts), "nowrap"],
        ["Actor", (a) => a.actor],
        ["Action", (a) => el("code", {}, a.action)],
        ["Target", (a) => (a.target ? el("span", { class: "wrap" }, a.target) : el("span", { class: "muted" }, "—"))],
        ["Result", (a) => (a.seq === bad ? state("tampered", "bad") : a.result === "denied" || a.result === "failed" ? state(a.result, "bad") : el("span", {}, a.result))],
        ["Details", (a) => details(a.details)],
      ], list, "The log is empty")),
    ];
  },
};

/** Details as one quiet "key: value" line each, long values cut. @param {any} o */
function details(o) {
  if (!o || typeof o !== "object" || !Object.keys(o).length) return el("span", { class: "muted" }, "—");
  return el("ul", { class: "details" }, Object.entries(o).map(([k, v]) => {
    const s = typeof v === "string" ? v : JSON.stringify(v);
    return el("li", {}, el("span", { class: "muted" }, k + ": "), s.length > 64 ? s.slice(0, 64) + "…" : s);
  }));
}

/** "entry 12 was changed…" -> 12. @param {string} p */
function badSeq(p) { const m = /entry (\d+)/.exec(p || ""); return m ? Number(m[1]) : 0; }
