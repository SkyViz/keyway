// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check  (checked by tsc in CI: console/tsconfig.json)
// The web app's only way to the server: same-origin POST with the X-Keyway header and the SameSite=Strict cookie.
// The server checks the session's role on every call (vote 9); a refusal comes back as an error like any other.
"use strict";

export class SignedOut extends Error {}
const TIMEOUT_MS = 15000;

/** A server message and its hint as one sentence pair, without a doubled full stop. @param {string} msg @param {string} [hint] */
const withHint = (msg, hint) => !hint ? msg : msg + (/[.!?]$/.test(msg) ? " " : ". ") + hint;

/** @param {string} path @param {object} [body] */
async function post(path, body) {
  let r;
  try {
    r = await fetch(path, {
      method: "POST", credentials: "same-origin", cache: "no-store",
      headers: { "Content-Type": "application/json", "X-Keyway": "1" },
      body: JSON.stringify(body || {}),
      // Vote 7b (P2): a stalled server must not pile up open requests; the caller sees the error and shows it.
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (e) {
    if (e instanceof DOMException && (e.name === "TimeoutError" || e.name === "AbortError")) throw new Error("The server did not answer within " + TIMEOUT_MS / 1000 + " s");
    throw new Error("Could not reach the server (" + (e instanceof Error ? e.message : String(e)) + ")");
  }
  const signin = path.startsWith("/api/login") || path === "/api/logout";
  if (r.status === 401 && !signin) throw new SignedOut("Your session ended. Sign in again");
  let j;
  try { j = await r.json(); } catch (e) { throw new Error("The server sent an answer this page could not read (HTTP " + r.status + ")"); }
  if (signin) { if (!r.ok) throw new Error(withHint(j.error || "Sign-in failed", j.hint)); return j; }
  if (!j.ok) {
    const err = new Error(withHint(j.err, j.hint));
    if (j.setupEnded) /** @type {any} */ (err).setupEnded = true;   // vote 10b: a two-factor setup is over
    throw err;
  }
  return j.r;
}

/** One RPC, checked against the session's role on the server. @param {string} m @param {object} [p] */
export const rpc = (m, p) => post("/api/rpc", { m, p: p || {} });
/** Break-glass sign-in with the console token (console listener only). @param {string} tenant @param {string} token */
export const login = (tenant, token) => post("/api/login", { tenant, token });
/** Whose `keyway account` link this is, without using it. @param {string} t */
export const peekLink = (t) => post("/api/login/peek", { t });
/** Uses the link. @param {string} t @param {string} code */
export const redeemLink = (t, code) => post("/api/login/once", { t, code });
export const logout = () => post("/api/logout");

/** Which listener served this page: "console" (127.0.0.1, admin roles) or "api" (user panel only). */
export async function listener() {
  try {
    const r = await fetch("/api/health", { credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(TIMEOUT_MS) });
    return r.ok ? (await r.json()).listener || "console" : "console";
  } catch (e) { return "console"; }
}

/** Vote 8: the AGPL-3.0 source offer, readable before sign-in. null when the operator turned it off. */
export async function sourceInfo() {
  try {
    const r = await fetch("/source.json", { credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(TIMEOUT_MS) });
    return r.ok ? await r.json() : null;
  } catch (e) { return undefined; }   // unknown: leave the links as they are
}
