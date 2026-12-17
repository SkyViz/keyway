# console

The web admin console is in [`../web/`](../web/). The server serves it from `src/Keyway.Server/ConsoleHttp.cs`, on
127.0.0.1 by default. Features: F19, F31, F32 (browser client), F40, F48, F57, F60.

## Stack (panel vote 7, 2026-12-13, accepted 5/5)

- **The modern web platform, with no build step and no third-party code.** The console has nine ES modules
  (`web/js/`), one stylesheet and `index.html`. All of them are listed with `<link rel="modulepreload">`, so the
  browser loads them in one round trip even though the server closes every connection. The modern parts are:
  - CSS `@layer`, nesting, container queries, `color-mix()` and `:focus-visible`;
  - a native `<dialog>` for every confirmation;
  - View Transitions where the browser has them;
  - light and dark themes plus a manual toggle;
  - `prefers-reduced-motion`.
- **Why not React, Preact, Lit or a Vite/TypeScript build:**
  - each would need a download and a dependency to keep patched;
  - React or Vite/TypeScript would also put Node in the build and CI;
  - the console has to work air-gapped and fit the strict CSP.
- **Types:** `// @ts-check` and JSDoc are checked: the CI ubuntu job runs TypeScript 6.0.3 (`tsc -p console/tsconfig.json`,
  no emit) over `web/js`. Keep new code typed the same way; `any` is allowed where a server payload has no type yet.
  Run it locally with `npx --yes --package=typescript@6.0.3 -- tsc -p console/tsconfig.json`. Dependabot does not see
  this pin: bump it by hand. `strictNullChecks` is on; the rest of `strict` (mostly `noImplicitAny`) is the next step.

## Rules (tested by `ConsoleWebTests` and `tools/e2e.sh`)

**Serving:**
- The server serves an explicit list of files (`ConsoleHttp.StaticFiles`), never a directory.
- Every file has the `AGPL-3.0-only` SPDX header.
- Headers:
  - CSP `default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`;
  - plus `require-trusted-types-for 'script'`;
  - `Cache-Control: no-store`, so an upgrade never mixes old and new modules.

**DOM:**
- The DOM is built only with `createElement`/`createElementNS`, `textContent` and an allow-list of attributes
  (`web/js/dom.js`).
- No `innerHTML`, inline script or style, `on*` attribute or other origin.

**Roles (vote 9):**
- The pages shown come only from `session.caps`; the server checks every call against its method table
  (`KeywayServer.WebMethods`, default deny), so hiding a page is never the protection.
- A `keyway account` link is taken out of the address bar before anything else runs, kept only in memory, and used only
  after the person confirms the name and device the server reports.
- One-time secrets (an authenticator secret, a device token) are shown once and cleared at sign-out.

**Behaviour:**
- The URL hash holds only a view id: never a token, a fingerprint or a user name. The one exception is the
  `/login/once#t=...` link, which the page removes at once.
- localStorage holds only the theme choice.
- Auto-refresh makes one RPC every 10 s at most, rotating through the view's sources, and pauses while the tab is
  hidden. The header shows "updated N s ago", and a failed refresh shows a stale banner.
- Every destructive action asks in a dialog that names its exact target.
- The AGPL-3.0 source offer (vote 8): `/source` links on the sign-in panel and in the sidebar, and a Source row on the
  Overview. The links hide only when `/source.json` says the offer is off. See `docs/OPERATIONS.md`.

**Honest visuals:**
- The access map and the audit hash-chain strip show only what the RPCs return.
- The chain turns "verified" only after the server's own `audit.verify`. A tampered entry is named in words and
  marked in place.
- The key-bitting drawing next to each fingerprint is decoration (aria-hidden). It is never a way to compare keys.

## Design

Direction:
- **Character:** exact, watchful, unhurried.
- **World:** a key cabinet on a night-shift operations desk.
- **Palette:** graphite neutrals with brass as the one accent.
- **Moments:** the access map on Overview and the hash chain on Audit.
- **Signature:** the key-bitting profile beside fingerprints.

The design pass followed [unslop](https://github.com/heydamir/unslop) by Damir Sokolovsky (@heydamir), CC BY 4.0.
