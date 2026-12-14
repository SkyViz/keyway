// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check  (documentation only: nothing runs tsc on these files yet, see docs/panel/round-6-tally.md vote 7)
// DOM helpers. Everything on screen is built with createElement / createElementNS and textContent, never from HTML
// strings, so server data can't become markup. Attributes go through an allow-list; event handlers are functions.
"use strict";

const SVG_NS = "http://www.w3.org/2000/svg";
const ATTRS = new Set(["class", "id", "type", "name", "value", "placeholder", "title", "role", "for", "hidden", "disabled",
  "spellcheck", "autocomplete", "rows", "href", "tabindex", "colspan", "open", "datetime", "lang",
  "aria-label", "aria-hidden", "aria-current", "aria-live", "aria-describedby", "aria-labelledby", "aria-busy", "aria-sort", "inputmode", "maxlength",
  "data-tab", "data-state", "data-kind", "data-seq", "data-theme", "data-col",
  // SVG
  "viewBox", "width", "height", "d", "x", "y", "x1", "y1", "x2", "y2", "cx", "cy", "r", "rx", "points", "fill", "stroke",
  "stroke-width", "stroke-linecap", "stroke-linejoin", "stroke-dasharray", "text-anchor", "dominant-baseline", "focusable"]);

/** @param {string} k @param {unknown} v */
function safe(k, v) {
  if (!ATTRS.has(k)) throw new Error("attribute not allowed: " + k);
  const s = String(v);
  if (k === "href" && !s.startsWith("#")) throw new Error("only in-page links are allowed");
  return s;
}

/**
 * Builds an element. `on` holds event handlers; children may be nodes, strings, numbers, arrays, null or false.
 * @param {string} tag @param {Record<string, any> | null} [attrs] @param {...any} kids @returns {HTMLElement}
 */
export function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  apply(e, attrs);
  append(e, kids);
  return e;
}

/** SVG element, same rules. @param {string} tag @param {Record<string, any> | null} [attrs] @param {...any} kids */
export function svg(tag, attrs, ...kids) {
  const e = document.createElementNS(SVG_NS, tag);
  apply(e, attrs);
  append(e, kids);
  return e;
}

/** @param {Element} e @param {Record<string, any> | null | undefined} attrs */
function apply(e, attrs) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "on") { for (const [ev, fn] of Object.entries(v)) e.addEventListener(ev, fn); continue; }
    if (v === null || v === undefined || v === false) continue;
    e.setAttribute(k, v === true ? "" : safe(k, v));
  }
}

/** @param {Node} e @param {any[]} kids */
function append(e, kids) {
  for (const c of kids.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    e.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

/** Replaces all children. @param {Element} e @param {...any} kids */
export function put(e, ...kids) { e.replaceChildren(); append(e, kids); return e; }

export const $ = (/** @type {string} */ s) => /** @type {HTMLElement} */ (document.querySelector(s));

// In-house line icons: 16 px box, 1.5 stroke, currentColor, so they take the colour of their text role.
const PATHS = {
  overview: ["M2.5 13.5h11", "M4 11V7.5", "M7 11V4.5", "M10 11V6", "M13 11V8.5"],
  devices: ["M3 4.5h10v6.5H3z", "M1.5 13h13"],
  sessions: ["M2 5.5h9", "M8.5 3l2.5 2.5L8.5 8", "M14 10.5H5", "M7.5 8L5 10.5 7.5 13"],
  access: ["M8 1.8l5 2v3.7c0 3.1-2.1 5.4-5 6.7-2.9-1.3-5-3.6-5-6.7V3.8z", "M5.8 8l1.6 1.6L10.4 6.6"],
  approvals: ["M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2z", "M8 4.8V8l2.2 1.4"],
  servers: ["M2.5 2.5h11v4.5h-11z", "M2.5 9h11v4.5h-11z", "M5 4.75h.01", "M5 11.25h.01"],
  audit: ["M4 1.5h6l3 3v10H4z", "M10 1.5v3h3", "M6 8h5", "M6 10.5h5", "M6 5.5h2"],
  enroll: ["M6 10a3.5 3.5 0 1 1 2.6-1.2L14 14.2", "M11.5 11.7l1.2-1.2", "M5.2 6.3h.01"],
  signout: ["M6 2.5H3.5v11H6", "M10 5l3 3-3 3", "M13 8H6.5"],
  sun: ["M8 5a3 3 0 1 0 0 6 3 3 0 0 0 0-6z", "M8 1v1.5", "M8 13.5V15", "M1 8h1.5", "M13.5 8H15", "M3 3l1 1", "M12 12l1 1", "M3 13l1-1", "M12 4l1-1"],
  moon: ["M13.5 9.5A5.5 5.5 0 0 1 6.5 2.5a5.5 5.5 0 1 0 7 7z"],
  refresh: ["M13.5 8a5.5 5.5 0 1 1-1.6-3.9", "M12.5 1.5v3h-3"],
  check: ["M3 8.5l3 3 7-7"],
  cross: ["M4 4l8 8", "M12 4l-8 8"],
  alert: ["M8 2l6.5 11.5h-13z", "M8 6.5v3", "M8 11.5h.01"],
  copy: ["M5.5 5.5h8v8h-8z", "M10.5 5.5v-3h-8v8h3"],
  link: ["M6.5 9.5l3-3", "M7.5 4.5l1-1a2.8 2.8 0 0 1 4 4l-1 1", "M8.5 11.5l-1 1a2.8 2.8 0 0 1-4-4l1-1"],
  account: ["M8 2.2a2.8 2.8 0 1 0 0 5.6 2.8 2.8 0 0 0 0-5.6z", "M2.5 14c.6-2.8 2.8-4.4 5.5-4.4s4.9 1.6 5.5 4.4"],
  key: ["M5.5 7a3 3 0 1 1 2.6 3H7v1.5H5.5V13H3v-2.2l2.7-2.7A3 3 0 0 1 5.5 7z", "M9.5 5.5h.01"],
};

/** @param {keyof typeof PATHS} name @param {string} [label] when given, the icon is announced; otherwise hidden */
export function icon(name, label) {
  return svg("svg", { class: "icon", viewBox: "0 0 16 16", width: 16, height: 16, fill: "none", stroke: "currentColor",
    "stroke-width": 1.5, "stroke-linecap": "round", "stroke-linejoin": "round", focusable: "false",
    "aria-hidden": label ? null : "true", role: label ? "img" : null, "aria-label": label || null },
  PATHS[name].map((d) => svg("path", { d })));
}

/**
 * The signature detail: a key-blade profile drawn from a fingerprint. Decoration only (aria-hidden, low entropy),
 * always shown beside the full fingerprint and never as a way to compare keys (vote 7).
 * @param {string} fp
 */
export function bitting(fp) {
  const cuts = 9, w = 56, h = 14, step = w / (cuts + 1);
  let acc = 0;
  const pts = [[0, 3]];
  for (let i = 0; i < cuts; i++) {
    for (let j = i; j < fp.length; j += cuts) acc = (acc * 31 + fp.charCodeAt(j)) >>> 0;
    const depth = 4 + (acc % 5) * 2;
    const x = step * (i + 1);
    pts.push([x - step / 2.6, 3], [x - 1, depth], [x + 1, depth], [x + step / 2.6, 3]);
  }
  pts.push([w, 3]);
  return svg("svg", { class: "bitting", viewBox: "0 0 " + w + " " + h, width: w, height: h, "aria-hidden": "true", focusable: "false" },
    svg("path", { d: "M" + pts.map((p) => p[0].toFixed(1) + " " + p[1]).join(" L"), fill: "none", stroke: "currentColor", "stroke-width": 1.2, "stroke-linejoin": "round" }),
    svg("path", { d: "M0 " + (h - 1.5) + " H" + w, stroke: "currentColor", "stroke-width": 1, fill: "none" }));
}
