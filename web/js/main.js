// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check  (checked by tsc in CI: console/tsconfig.json)
// Keyway web app shell: sign-in, navigation (hash router) drawn from the role the server reports, theme, and the auto-refresh.
// Vote 9: the server decides what this session may do (session.caps) and checks every call; this file only hides the rest.
// Plain ES modules, no build step and no third-party code (panel vote 7). The URL hash only ever holds a view id.
"use strict";
import { el, icon, put, $ } from "./dom.js";
import { rpc, login, logout, peekLink, redeemLink, listener, SignedOut, sourceInfo } from "./api.js";
import { dur, notice } from "./ui.js";
import overview from "./views/overview.js";
import { devices, servers } from "./views/fleet.js";
import { sessions, access, approvals, enroll } from "./views/control.js";
import audit from "./views/audit.js";
import { account, myaccess } from "./views/account.js";

/** Admin pages in the order they had before, then the user panel. Which ones show comes from session.caps (vote 9). */
const ALL_VIEWS = [overview, devices, sessions, access, approvals, servers, audit, enroll, account, myaccess];
const MINE = new Set(["account", "myaccess"]);
let VIEWS = /** @type {any[]} */ ([]);
/** @type {any} */ let caps = null;
let where = "console";
let linkToken = "";   // a `keyway account` link, kept only in memory after it is taken out of the address bar
const REFRESH_MS = 10000;   // one RPC per tick at most, paused while the tab is hidden (vote 7, P2 and P5)

/** okAt: when each source last loaded; failing: sources whose last refresh failed (vote 7b, P5).
 * @type {{view: any, data: any, keep: any, okAt: Record<string, number>, failing: Map<string, string>, tick: number, gen: number}} */
const cur = { view: null, data: null, keep: null, okAt: {}, failing: new Map(), tick: 0, gen: 0 };
const SOURCE_NAMES = { status: "server status", nodes: "node list", sessions: "session list", list: "list", runs: "run list", policy: "policy" };
let tenantName = "";
let ticking = false;   // vote 7b (P2): at most one refresh request in flight

// ---- theme -------------------------------------------------------------------------------------------------------
const THEMES = ["system", "light", "dark"];
function applyTheme() {
  let t = "system";
  try { t = localStorage.getItem("kw-theme") || "system"; } catch (e) { /* storage off: follow the system */ }
  if (!THEMES.includes(t)) t = "system";
  if (t === "system") document.documentElement.removeAttribute("data-theme"); else document.documentElement.setAttribute("data-theme", t);
  const b = $("#theme");
  if (b) put(b, icon(t === "dark" ? "moon" : "sun"), "Theme: " + t);
}
function nextTheme() {
  let t = "system";
  try { t = localStorage.getItem("kw-theme") || "system"; } catch (e) { }
  const n = THEMES[(THEMES.indexOf(t) + 1) % THEMES.length];
  try { localStorage.setItem("kw-theme", n); } catch (e) { }   // the only thing the console stores (vote 7, P1)
  applyTheme();
}

// ---- shell -------------------------------------------------------------------------------------------------------
function buildNav() {
  const item = (/** @type {any} */ v) => el("a", { href: "#/" + v.id, class: "nav-item", "data-tab": v.id },
    icon(v.icon), el("span", {}, v.title), v.id === "approvals" ? el("span", { class: "count", id: "pending" }) : null);
  const admin = VIEWS.filter((v) => !MINE.has(v.id)), mine = VIEWS.filter((v) => MINE.has(v.id));
  put($("#nav"), admin.length ? el("p", { class: "nav-label" }, "Administration") : null, admin.map(item),
    mine.length && admin.length ? el("p", { class: "nav-label" }, "Me") : null, mine.map(item));
}

const ROLE_NAME = { admin: "Admin", "scoped-admin": "Site admin", user: "User" };

/** Applies what the server says this session may see. @param {any} c */
function applyCaps(c) {
  caps = c; ctx.caps = c;
  tenantName = c.tenantName || c.tenant;
  VIEWS = ALL_VIEWS.filter((v) => c.views.includes(v.id));
  buildNav();
  $("#who").textContent = c.user || "console token";
  $("#role").textContent = ROLE_NAME[c.role] || c.role;
  $("#breakGlassBanner").hidden = !c.breakGlass;
  const note = $("#roleNote");
  if (c.role === "scoped-admin" && c.abilities) {
    note.textContent = "Your role: site admin. " + Object.entries(c.abilities).map(([k, s]) => k + " in " + /** @type {string[]} */ (s).join(", ")).join("; ") +
      ". You see only those sites; other pages and rows are for full admins";
    note.hidden = false;
  } else note.hidden = true;
}

function showSignIn(message) {
  // Vote 7b (P1): nothing from the previous session stays on the page or in a view, not even a verify result.
  cur.view = null; cur.data = null; cur.keep = null; cur.okAt = {}; cur.failing = new Map(); cur.gen++;
  put($("#view")); $("#stale").hidden = true; pending(0);
  for (const v of ALL_VIEWS) if (v.reset) v.reset();
  caps = null; ctx.caps = null; VIEWS = []; put($("#nav")); $("#breakGlassBanner").hidden = true; $("#roleNote").hidden = true;
  $("#app").hidden = true; $("#signin").hidden = false;
  $("#linkPanel").hidden = true; $("#startPanel").hidden = false;
  $("#ssoGo").hidden = where !== "api";
  $("#breakGlass").hidden = where !== "console";
  $("#tenantField").hidden = false;
  $("#loginError").textContent = message || "";
  /** @type {HTMLInputElement} */ ($("#loginToken")).value = "";
}

async function showApp() {
  $("#signin").hidden = true; $("#app").hidden = false;
  $("#tenant").textContent = tenantName;
  await route();
}

function viewFromHash() {
  const id = location.hash.replace(/^#\/?/, "");
  return VIEWS.find((v) => v.id === id) || VIEWS[0];
}

async function route() {
  const v = viewFromHash();
  if (!v) { showSignIn("This sign-in has no pages to show"); return; }
  if (location.hash !== "#/" + v.id) history.replaceState(null, "", "#/" + v.id);
  document.querySelectorAll(".nav-item").forEach((a) => a.setAttribute("aria-current", a.getAttribute("data-tab") === v.id ? "page" : "false"));
  cur.view = v; cur.data = null; cur.tick = 0; cur.keep = null; cur.okAt = {}; cur.failing = new Map();
  const gen = ++cur.gen;
  $("#title").textContent = v.id === "overview" ? tenantName || "Overview" : v.lede || v.title;
  document.title = (v.id === "overview" ? "Overview" : v.title) + " · Keyway";
  $("#stale").hidden = true;
  put($("#view"), el("p", { class: "loading", "aria-busy": "true" }, "Loading"));
  try {
    const all = Object.assign({}, v.sources || {}, v.once || {});
    const keys = Object.keys(all);
    const vals = await Promise.all(keys.map((k) => all[k]()));
    if (gen !== cur.gen) return;
    cur.data = {}; const now = Date.now(); keys.forEach((k, i) => { cur.data[k] = vals[i]; if (v.sources && k in v.sources) cur.okAt[k] = now; });
    if (!Object.keys(cur.okAt).length) cur.okAt._load = now;   // load-once sources never age "updated" (vote 7c, P5); a view with none still shows its load time
    if (v.keep) cur.keep = v.keep(ctx);
    paint(true);
  } catch (e) { if (gen === cur.gen) failed(e, true); }
}

const ctx = {
  /** @type {any} */ caps: null,
  reload: () => route(),
  rerender: () => paint(false),
};

/** Renders the current view; keeps scroll, open <details> and a focused field. @param {boolean} enter */
function paint(enter) {
  const v = cur.view, box = $("#view");
  if (!v || !cur.data) return;
  if (v.id === "overview" && cur.data.status) pending(cur.data.status.pendingApprovals);
  const open = new Set(Array.from(box.querySelectorAll("details[open] > summary")).map((s) => s.textContent));
  const y = window.scrollY;
  const draw = () => {
    put(box, v.render(cur.data, ctx, cur.keep));
    box.querySelectorAll("details > summary").forEach((s) => { if (open.has(s.textContent)) /** @type {HTMLDetailsElement} */ (s.parentElement).open = true; });
    box.classList.toggle("enter", enter);
    if (!enter) window.scrollTo(0, y);
  };
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  // @ts-ignore  View Transitions where the browser has them; a plain swap everywhere else.
  if (enter && !reduce && document.startViewTransition) document.startViewTransition(draw); else draw();
  fresh();
}

/** @param {number} n */
function pending(n) {
  const c = $("#pending");
  if (c) { c.textContent = n ? String(n) : ""; c.title = n ? n + " waiting" : ""; }
}

/** @param {unknown} e @param {boolean} first @param {string} [key] the source that failed */
function failed(e, first, key) {
  if (e instanceof SignedOut) { showSignIn(e.message); return; }
  const msg = e instanceof Error ? e.message : String(e);
  if (first) { put($("#view"), el("div", { class: "empty error", role: "alert" }, el("p", {}, msg), el("button", { type: "button", class: "btn", on: { click: () => route() } }, icon("refresh"), "Try again"))); return; }
  if (key) cur.failing.set(key, msg);
  staleBanner();
}

/** Shows the stale banner while any source keeps failing, with the age of the oldest failing one. */
function staleBanner() {
  const s = $("#stale");
  if (!cur.failing.size) { s.hidden = true; return; }
  const keys = Array.from(cur.failing.keys());
  const oldest = Math.min(...keys.map((k) => cur.okAt[k] || 0));
  const names = keys.map((k) => SOURCE_NAMES[k] || k).join(" and ");
  put(s, icon("alert"), el("span", {}, "Couldn't refresh the " + names + ": " + cur.failing.get(keys[0]) + ". Those figures are from " + dur((Date.now() - oldest) / 1000) + " ago"),
    el("button", { type: "button", class: "btn ghost", on: { click: () => route() } }, "Retry"));
  s.hidden = false;
}

function fresh() {
  const f = $("#fresh");
  if (!cur.view || !cur.data) { f.textContent = ""; return; }
  const times = Object.values(cur.okAt);   // the oldest source decides, so one stale source can't hide behind fresh ones
  const s = times.length ? Math.round((Date.now() - Math.min(...times)) / 1000) : 0;
  f.textContent = (cur.view.live ? "Live · " : "") + "updated " + (s < 5 ? "just now" : dur(s) + " ago");
}

/** One RPC per tick, rotating through the view's sources, and never while a field is being edited or a dialog is open. */
async function tick() {
  const v = cur.view;
  if (!v || !v.live || !cur.data || document.hidden || document.querySelector("dialog[open]")) return;
  const a = document.activeElement;
  if (a && $("#view").contains(a) && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) return;
  const keys = Object.keys(v.sources || {});
  if (!keys.length) return;
  if (ticking) return;
  const k = keys[cur.tick++ % keys.length], gen = cur.gen;
  ticking = true;
  try {
    const val = await v.sources[k]();
    if (gen !== cur.gen) return;
    cur.data[k] = val; cur.okAt[k] = Date.now(); cur.failing.delete(k); staleBanner();
    paint(false);
  } catch (e) { if (gen === cur.gen) failed(e, false, k); }
  finally { ticking = false; }
}

// ---- start -------------------------------------------------------------------------------------------------------
/** After any sign-in: ask the server what this session may see, then open the first allowed page (or the one asked). @param {string} [want] */
async function enter(want) {
  applyCaps(await rpc("session.caps"));
  if (want) history.replaceState(null, "", "/#/" + want);
  await showApp();
}

/** Vote 9 (X1): a `keyway account` link carries its token in the fragment, which never reaches a server or a log. Take it out
 * of the address bar at once, say whose link it is, and use it only when the person confirms. */
async function linkSignIn() {
  linkToken = location.hash.replace(/^#t=/, "");
  history.replaceState(null, "", "/");
  $("#signin").hidden = false; $("#startPanel").hidden = true; $("#linkPanel").hidden = false;
  const err = $("#linkError"), go = /** @type {HTMLButtonElement} */ ($("#linkGo"));
  err.textContent = "";
  try {
    const who = await peekLink(linkToken);
    $("#linkTitle").textContent = "Sign in as " + who.user + "?";
    $("#linkLede").textContent = "This link was made on the device " + (who.device || "?") + ". Continue only if you just ran keyway account there yourself. If someone sent you this link, choose This isn't me.";
    go.textContent = "Sign in as " + who.user;
    $("#linkCodeField").hidden = !who.needsCode;
    if (who.needsCode) $("#linkCode").focus(); else go.focus();
  } catch (e) { linkToken = ""; showSignIn(e instanceof Error ? e.message : String(e)); }
}

applyTheme();
$("#theme").addEventListener("click", nextTheme);
$("#refresh").addEventListener("click", () => route());
$("#signout").addEventListener("click", async () => { try { await logout(); } catch (e) { } showSignIn("Signed out"); });
$("#loginForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const tenant = /** @type {HTMLInputElement} */ ($("#loginTenant")).value.trim(), tok = /** @type {HTMLInputElement} */ ($("#loginToken"));
  $("#loginError").textContent = "";
  try {
    await login(tenant, tok.value.trim());
    tok.value = "";
    await enter();
  } catch (e) { $("#loginError").textContent = e instanceof Error ? e.message : String(e); }
});
$("#linkForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const code = /** @type {HTMLInputElement} */ ($("#linkCode"));
  $("#linkError").textContent = "";
  try {
    await redeemLink(linkToken, code.value.trim());
    linkToken = ""; code.value = "";
    await enter("account");
  } catch (e) { $("#linkError").textContent = e instanceof Error ? e.message : String(e); }
});
$("#linkCancel").addEventListener("click", () => { linkToken = ""; showSignIn("Not signed in. The link was not used"); });
$("#ssoGo").addEventListener("click", () => {
  const t = /** @type {HTMLInputElement} */ ($("#loginTenant")).value.trim() || "default";
  location.assign("/login/sso?tenant=" + encodeURIComponent(t));
});
window.addEventListener("hashchange", () => { if (!$("#app").hidden) route(); });
document.addEventListener("visibilitychange", () => { if (!document.hidden) tick(); });
setInterval(tick, REFRESH_MS);
setInterval(fresh, 1000);

// Vote 8: hide the AGPL-3.0 source links only when the server says there is nothing to download (offer off, or no archive
// and no sourceUrl: the Overview's Source row then says why), never on a network error.
sourceInfo().then((s) => { if (s === null || (s && !s.available)) document.querySelectorAll(".source-offer").forEach((p) => { /** @type {HTMLElement} */ (p).hidden = true; }); });

(async () => {
  where = await listener();
  if (location.pathname === "/login/once" && location.hash.startsWith("#t=")) { await linkSignIn(); return; }
  try { await enter(); }
  catch (e) { if (e instanceof SignedOut) showSignIn(""); else showSignIn(e instanceof Error ? e.message : String(e)); }
})();
