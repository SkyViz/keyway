// SPDX-License-Identifier: AGPL-3.0-only
// @ts-check  (documentation only until tsc runs in CI)
// The console's only way to the server: same-origin POST with the X-Keyway header and the SameSite=Strict cookie.
"use strict";

export class SignedOut extends Error {}
const TIMEOUT_MS = 15000;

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
  if (r.status === 401 && path !== "/api/login") throw new SignedOut("Your console session ended. Sign in again");
  let j;
  try { j = await r.json(); } catch (e) { throw new Error("The server sent an answer the console could not read (HTTP " + r.status + ")"); }
  if (path === "/api/login" || path === "/api/logout") { if (!r.ok) throw new Error(j.error || "Sign-in failed"); return j; }
  if (!j.ok) throw new Error(j.err + (j.hint ? ". " + j.hint : ""));
  return j.r;
}

/** One admin RPC. @param {string} m @param {object} [p] */
export const rpc = (m, p) => post("/api/rpc", { m, p: p || {} });
/** @param {string} tenant @param {string} token */
export const login = (tenant, token) => post("/api/login", { tenant, token });
export const logout = () => post("/api/logout");

/** Vote 8: the AGPL-3.0 source offer, readable before sign-in. null when the operator turned it off. */
export async function sourceInfo() {
  try {
    const r = await fetch("/source.json", { credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(TIMEOUT_MS) });
    return r.ok ? await r.json() : null;
  } catch (e) { return undefined; }   // unknown: leave the links as they are
}
