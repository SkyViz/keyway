// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check  (checked by tsc in CI: console/tsconfig.json)
// Overview: figures, the access map (people -> relay -> sites -> resources, drawn only from what the RPCs return),
// the health margins from status.margins, and the server's identity.
"use strict";
import { el, svg } from "../dom.js";
import { rpc } from "../api.js";
import { num, dur, table, section, fingerprint, state, emptyState } from "../ui.js";

const MAP_LIMIT = 50;   // above this many nodes the map becomes a table (vote 7, P5)

export default {
  id: "overview", title: "Overview", icon: "overview", live: true,
  sources: { status: () => rpc("status"), nodes: () => rpc("nodes.list"), sessions: () => rpc("sessions.list") },
  once: { policy: () => rpc("policy.get") },

  /** @param {any} d @param {any} ctx */
  render(d, ctx) {
    const s = d.status;
    let pol = {};
    try { pol = JSON.parse(d.policy.json); } catch (e) { pol = {}; }
    const nodes = d.nodes.filter((/** @type {any} */ n) => !n.revoked);
    const fleet = s.devices + s.connectors + s.agents;
    return [
      el("div", { class: "stats" },
        stat("Online now", num(s.online), "of " + num(fleet) + " devices, connectors and agents"),
        stat("Relay sessions", num(s.relaySessions), s.relaySessions ? "through the built-in relay" : "none open"),
        stat("Pending approvals", num(s.pendingApprovals), s.pendingApprovals ? el("a", { href: "#/approvals" }, "Review requests") : "nothing waiting", s.pendingApprovals > 0),
        stat("Agents", num(s.agents), "servers reporting checks and runs")),
      accessMap(pol, nodes, d.sessions, s),
      health(s.margins || {}),
      section("Server", null,
        el("dl", { class: "facts" },
          fact("Version", el("code", {}, s.version), el("span", { class: "muted" }, s.mode)),
          fact("Crypto", el("code", {}, s.crypto), el("span", { class: "muted" }, "ML-KEM-1024 + ECDH P-384, ML-DSA + ECDSA P-384. Post-quantum hybrid, experimental and unaudited")),
          fact("Server key", fingerprint(s.serverKey)),
          fact("Root key", fingerprint(s.rootKey)),
          fact("Uptime", dur(s.uptimeSeconds)),
          fact("Source", ...sourceFact(s.source)))),
    ];
  },
};

/** The AGPL-3.0 offer as the server describes it (vote 8): never a checksum the server didn't compute. @param {any} src */
function sourceFact(src) {
  if (!src) return [el("span", {}, "Offer turned off"), el("span", { class: "muted" }, "sourceServe is false in server.json. Only the copyright holder may run without it (AGPL-3.0 section 13)")];
  if (src.redirect) return [el("code", {}, src.url), el("span", { class: "muted" }, "/source sends people there. " + src.note)];
  if (!src.available) return [el("span", {}, "Not bundled"), el("span", { class: "muted" }, src.note)];
  return [el("code", {}, src.file), el("span", { class: "muted" }, num(Math.round(src.bytes / 1024)) + " KB · sha256 " + src.sha256.slice(0, 16) + "… · " +
    (src.commit ? "commit " + src.commit.slice(0, 12) + (src.dirty ? " with local changes" : "") : "commit not recorded") + ". AGPL-3.0, served at /source")];
}

/** @param {string} label @param {string} value @param {any} sub @param {boolean} [lead] */
const stat = (label, value, sub, lead) =>
  el("div", { class: "stat" + (lead ? " lead" : "") }, el("div", { class: "stat-label" }, label), el("div", { class: "stat-value" }, value), el("div", { class: "stat-sub" }, sub));

/** @param {string} k @param {...any} v */
const fact = (k, ...v) => [el("dt", {}, k), el("dd", {}, v)];

// ---- access map ------------------------------------------------------------------------------------------------

/** @param {any} pol @param {any[]} nodes @param {any[]} sessions @param {any} s */
function accessMap(pol, nodes, sessions, s) {
  const resources = Object.entries(pol.resources || {}).map(([name, r]) => ({ name, site: r.site || "", protocol: r.protocol || "", address: r.address || "" }));
  const siteNames = Array.from(new Set([...Object.keys(pol.sites || {}), ...resources.map((r) => r.site).filter(Boolean)])).sort();
  const people = new Map();
  for (const g of Object.values(pol.groups || {})) for (const u of (g.users || [])) people.set(u, { name: u, devices: 0, online: 0 });
  for (const n of nodes) if (n.kind === "user" && n.user) {
    const p = people.get(n.user) || { name: n.user, devices: 0, online: 0 };
    p.devices++; if (n.online) p.online++;
    people.set(n.user, p);
  }
  const users = Array.from(people.values()).sort((a, b) => a.name.localeCompare(b.name));
  const connectors = nodes.filter((n) => n.kind === "connector");
  const sites = siteNames.map((name) => {
    const cs = connectors.filter((c) => c.site === name);
    return { name, connectors: cs.length, online: cs.filter((c) => c.online).length };
  });
  const live = sessions.filter((x) => x.state !== "ended");
  const byRes = countBy(live, (x) => x.resource), byUser = countBy(live, (x) => x.user || "");
  const bySite = new Map();
  for (const r of resources) bySite.set(r.site, (bySite.get(r.site) || 0) + (byRes.get(r.name) || 0));

  const head = "Access map";
  const note = num(s.users) + " people with " + num(s.devices) + " devices, " + num(s.connectors) + " connectors in " + sites.length +
    " sites, " + num(s.resources) + " resources under " + num(s.rules) + " rules";
  if (users.length + sites.length + resources.length === 0)
    return section(head, null, emptyState("No people, sites or resources yet. Add them to the access policy, then enroll a connector for each site"));

  const rows = paths(resources, sites, live);
  /** @type {Array<[string, (r: any) => any, string?]>} */
  const cols = [["Resource", (r) => el("code", {}, r.resource)], ["Site", (r) => r.site], ["Connectors online", (r) => r.connectors],
    ["Live sessions", (r) => num(r.live), "num"], ["People in a session", (r) => r.people || el("span", { class: "muted" }, "—")]];
  const asTable = table(cols, rows, "No resources yet");
  if (users.length + sites.length + resources.length > MAP_LIMIT)
    return section(head, note + ". Too many to draw, so here they are as a table", asTable);

  return section(head, note,
    el("figure", { class: "map" }, drawMap(users, sites, resources, byRes, byUser, bySite, live),
      el("figcaption", { class: "map-legend" },
        el("span", { class: "key live" }, "Path with a live session"), el("span", { class: "key" }, "Configured route, not a permission. Who can reach what is on the Access page"),
        el("span", { class: "key off" }, "Site without an online connector"))),
    el("details", { class: "disclose" }, el("summary", {}, "Show the paths as a table"), asTable),
    // Phones get the table instead of a map too small to read; CSS shows one or the other.
    el("div", { class: "map-small" }, table(cols, rows, "No resources yet")));
}

/** @template T @param {T[]} xs @param {(x: T) => string} f */
function countBy(xs, f) { const m = new Map(); for (const x of xs) m.set(f(x), (m.get(f(x)) || 0) + 1); return m; }

/** Rows for the table form: each resource with its site, connectors and who is in a live session to it. */
function paths(resources, sites, live) {
  return resources.map((r) => {
    const st = sites.find((x) => x.name === r.site);
    const ss = live.filter((x) => x.resource === r.name);
    return { resource: r.name, site: r.site || "—", connectors: st ? st.online + " of " + st.connectors : "—", live: ss.length,
      people: Array.from(new Set(ss.map((x) => x.user).filter(Boolean))).sort().join(", ") };
  });
}

/** The drawing. Four columns, one row step, links as smooth curves; live paths in the accent. */
function drawMap(users, sites, resources, byRes, byUser, bySite, live) {
  const liveTotal = live.length;
  const W = 960, ROW = 36, TOP = 44;
  const col = { people: 24, relay: 330, sites: 530, res: 744 };
  const n = Math.max(users.length, sites.length, resources.length, 1);
  const H = TOP + n * ROW + 8;
  const yOf = (/** @type {number} */ i, /** @type {number} */ count) => TOP + (n - count) * ROW / 2 + i * ROW + ROW / 2;
  const relayY = TOP + n * ROW / 2;
  const g = svg("svg", { class: "map-svg", viewBox: "0 0 " + W + " " + H, role: "img",
    "aria-label": "Access map: " + users.length + " people, " + sites.length + " sites, " + resources.length + " resources, " + liveTotal + " live sessions. The same paths are in the table below" });

  const header = (/** @type {number} */ x, /** @type {string} */ t, /** @type {string} */ anchor) => svg("text", { x, y: 16, class: "map-col", "text-anchor": anchor }, t);
  g.append(header(col.people, "People", "start"), header(col.relay, "Server and relay", "middle"), header(col.sites, "Sites", "start"), header(col.res, "Resources", "start"));

  const curve = (/** @type {number} */ x1, /** @type {number} */ y1, /** @type {number} */ x2, /** @type {number} */ y2, /** @type {string} */ cls) => {
    const mx = (x1 + x2) / 2;
    return svg("path", { d: "M" + x1 + " " + y1 + " C" + mx + " " + y1 + " " + mx + " " + y2 + " " + x2 + " " + y2, class: "link " + cls, fill: "none" });
  };
  const links = svg("g", {}), dots = svg("g", {});
  g.append(links, dots);

  users.forEach((u, i) => {
    const y = yOf(i, users.length), live = byUser.get(u.name) || 0;
    if (u.devices) links.append(curve(col.people + 168, y, col.relay - 22, relayY, live ? "live" : ""));
    dots.append(svg("circle", { cx: col.people + 4, cy: y, r: 3.5, class: "pin " + (u.online ? "on" : "") }),
      svg("text", { x: col.people + 16, y, class: "map-label", "dominant-baseline": "middle" }, u.name),
      svg("text", { x: col.people + 160, y, class: "map-meta", "text-anchor": "end", "dominant-baseline": "middle" },
        u.devices ? (live ? live + " live" : u.devices + (u.devices === 1 ? " device" : " devices")) : "no device"));
  });

  sites.forEach((st, i) => {
    const y = yOf(i, sites.length), live = bySite.get(st.name) || 0;
    links.append(curve(col.relay + 22, relayY, col.sites - 10, y, live ? "live" : st.online ? "" : "off"));
    dots.append(svg("circle", { cx: col.sites - 2, cy: y, r: 3.5, class: "pin " + (st.online ? "on" : "off") }),
      svg("text", { x: col.sites + 10, y: y - 6, class: "map-label", "dominant-baseline": "middle" }, st.name),
      svg("text", { x: col.sites + 10, y: y + 9, class: "map-meta", "dominant-baseline": "middle" },
        st.connectors ? st.online + " of " + st.connectors + " connectors online" : "no connector"));
  });

  resources.forEach((r, i) => {
    const y = yOf(i, resources.length), live = byRes.get(r.name) || 0;
    const si = sites.findIndex((x) => x.name === r.site);
    if (si >= 0) links.append(curve(col.sites + 150, yOf(si, sites.length), col.res - 10, y, live ? "live" : sites[si].online ? "" : "off"));
    dots.append(svg("circle", { cx: col.res - 2, cy: y, r: 3.5, class: "pin res" }),
      svg("text", { x: col.res + 10, y: y - 6, class: "map-label mono", "dominant-baseline": "middle" }, r.name),
      svg("text", { x: col.res + 10, y: y + 9, class: "map-meta", "dominant-baseline": "middle" }, r.protocol + " · " + r.address),
      svg("text", { x: W - 8, y: y - 6, class: "map-count" + (live ? " live" : ""), "text-anchor": "end", "dominant-baseline": "middle" }, live ? live + " live" : ""));
  });

  // The relay: a small keyway, the product's mark, at the centre of the paths.
  dots.append(svg("circle", { cx: col.relay, cy: relayY, r: 20, class: "relay" }),
    svg("path", { d: "M" + col.relay + " " + (relayY - 9) + " a4 4 0 0 1 2.2 7.3 l1.8 9.2 h-8 l1.8 -9.2 A4 4 0 0 1 " + col.relay + " " + (relayY - 9) + "z", class: "relay-mark" }),
    svg("text", { x: col.relay, y: relayY + 36, class: "map-meta", "text-anchor": "middle" }, liveTotal ? routeCount(live) : "idle"));
  return g;
}

/** "2 live via relay, 1 direct": direct sessions skip the relay (vote 7b, P3). @param {any[]} live */
function routeCount(live) {
  const relay = live.filter((x) => x.route === "relay").length, direct = live.length - relay;
  return [relay ? relay + " live via relay" : "", direct ? direct + " direct" : ""].filter(Boolean).join(", ");
}

// ---- health ----------------------------------------------------------------------------------------------------

/** status.margins as value against limit, with the state in words (ok, near, over), not colour alone (vote 7, P5). */
function health(m) {
  const rows = [];
  const judge = (/** @type {number} */ v, /** @type {number} */ lim) => (lim > 0 && v >= lim ? "over" : lim > 0 && v >= lim * 0.66 ? "near" : "ok");
  const w = m.watchdog;
  if (!w || !w.on) rows.push(["HA watchdog", "off", "fenceAfterSeconds is 0 or this server is not serving", "idle"]);
  else rows.push(["HA watchdog", "last good probe " + dur(w.lastGoodProbeSecondsAgo) + " ago", "fences itself after " + dur(w.fenceAfterSeconds) +
    (w.failedProbes ? " · " + w.failedProbes + " failed probes" : ""), judge(w.lastGoodProbeSecondsAgo, w.fenceAfterSeconds)]);
  const r = m.runs;
  if (r) {
    rows.push(["Run reports", r.running ? "longest silence " + dur(r.longestSilentSeconds) : "no runs in progress", "a run is lost after " + dur(r.silentLimitSeconds) + " of silence",
      r.running ? judge(r.longestSilentSeconds, r.silentLimitSeconds) : "ok"]);
    rows.push(["Run deadline", r.running ? "oldest run " + dur(r.oldestSentSeconds) : "no runs in progress", "no run stays open past " + dur(r.deadlineSeconds),
      r.running ? judge(r.oldestSentSeconds, r.deadlineSeconds) : "ok"]);
  }
  const sm = m.siem;
  if (!sm) rows.push(["SIEM export", "not configured", "policy siem.syslog", "idle"]);
  else rows.push(["SIEM export", sm.behindSeconds ? "behind by " + dur(sm.behindSeconds) : "caught up", "alert after " + dur(sm.maxLagMinutes * 60) + " · " + num(sm.sent) + " sent, " + num(sm.failures) + " failures",
    judge(sm.behindSeconds, sm.maxLagMinutes * 60)]);
  const kind = { ok: "ok", near: "warn", over: "bad", idle: "idle" };
  const words = { ok: "ok", near: "near the limit", over: "over the limit", idle: "off" };
  return section("Health", "Each margin against its limit",
    el("ul", { class: "health" }, rows.map((x) => el("li", {},
      el("span", { class: "h-name" }, x[0]), el("span", { class: "h-value" }, x[1]), el("span", { class: "h-limit" }, x[2]),
      el("span", { class: "h-state" }, state(words[x[3]], kind[x[3]]))))));
}
