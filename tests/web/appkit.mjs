// Boot the real application (web/app.js) in the fake DOM against the real server
// (web/dev_server.py --demo: trailgrep.server.App in process, seeded with demo data), with
// no socket in between: requests travel over the standard input and output of a Python
// child process (helpers.mjs startServer). Sign-in, cookies, the CSRF check, permissions
// and every response are the server's own.
//
//   const app = await boot(t, { hash: "#/search", role: "analyst" });
//   await app.until(() => app.document.querySelector("tr[data-index]"), "search results");
//
// Options: role (the demo user to be signed in as; default admin), signedOut (start
// with no session), firstRun (no administrator yet; demoEvents is then the size of the
// demo "Load demo data" loads, instead of the server's default of 200,000 events), hash,
// width, fetch (a fetch of the test's own instead of a server), mock (the
// fixture-backed mock API instead of the real server; role and signedOut then travel
// as the mock's cookies).
//
// `t` is the test context: boot() registers the clean-up on it, so the server process
// ends even when the test fails (a live child would keep the Node process running).
//
// One Node process loads web/lib/state.js and web/lib/api.js once, so the store and the
// API client are shared between boots; boot() resets them, and close() signs the old
// instance out so that its shell and page unsubscribe before the next one starts.
//
// app.until(check, label, limit) waits for the page; the limit is WAIT_MS unless the
// test names another. A wait for real work of the server names SERVER_WORK_WAIT_MS.

import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { installDom, makeEvent, textOf, tick } from "./fakedom.mjs";
import { WEB, startServer } from "./helpers.mjs";

const { store, DEFAULT_TIME_RANGE } = await import(join(WEB, "lib", "state.js"));
const { api } = await import(join(WEB, "lib", "api.js"));
let boots = 0;

// How long a wait for the page may take, in milliseconds, before the test fails with
// what the page shows instead.
const WAIT_MS = 20000;

// The limit of a wait for real work of the server: a load of demo data, a rule checked
// against days of events, evidence for every control of a pack, and the first list of a
// server that was seeded a moment ago, which also loads the page's modules. Such a wait
// takes five to fifty seconds when this suite runs alone on a busy machine, and a
// multiple of that with a second suite beside it, so WAIT_MS is too little for it. The
// limit stays under the time the runner gives one test (tests/web/test_web_node.py), so
// that a wait that runs out still says what the page showed.
export const SERVER_WORK_WAIT_MS = 120000;

export { store, api };

export async function boot(t, options) {
  const o = options || {};
  const dom = installDom({ hash: o.hash || "", width: o.width });
  const server = o.fetch ? null : startServer({ firstRun: o.firstRun, mock: o.mock, demoEvents: o.demoEvents });
  globalThis.fetch = o.fetch || server.fetch;
  if (server) t.after(() => server.close());
  if (server && o.mock) {
    if (o.role) server.cookies.set("trailgrep_mock_role", o.role);
    if (o.signedOut) server.cookies.set("trailgrep_mock_signed_out", "1");
  } else if (server && !o.signedOut && !o.firstRun) {
    await server.signIn(o.role || "admin");
  }
  store.set("me", null);
  store.set("health", null);
  store.set("timeRange", DEFAULT_TIME_RANGE);
  store.set("theme", "system");
  api.setCsrfToken(null);
  api.setBearer(null);

  const errors = [];
  const realError = console.error;
  console.error = (...args) => errors.push(args.map((a) => (a && a.stack) || String(a)).join(" "));

  const { document, window } = dom;
  const main = () => document.getElementById("main");

  // Wait for something to be true on the page; fail with what the page shows instead.
  async function until(check, label, timeoutMs) {
    // Generous on purpose: the server is a second process, and a busy machine (other test
    // files, other work) can keep it waiting for seconds. It only costs time on a failure.
    const deadline = Date.now() + (timeoutMs || WAIT_MS);
    for (;;) {
      let value;
      try {
        value = check();
      } catch (err) {
        value = null;
      }
      if (value) return value;
      if (Date.now() > deadline) {
        throw new Error("Timed out waiting for " + label + ". Location " + (window.location.hash || "(none)") + "; the page shows: " + textOf(document.body).slice(0, 400) + (errors.length ? " | console.error: " + errors.join(" | ").slice(0, 600) : ""));
      }
      await tick(5);
    }
  }

  let closed = false;
  async function close() {
    if (closed) return;
    closed = true;
    // Sign the instance out locally: the router sends it to the sign-in page, which
    // destroys the shell and the mounted page (and with them every subscription).
    try {
      store.set("me", null);
      window.dispatchEvent(makeEvent("hashchange"));
      await tick(20);
    } finally {
      console.error = realError;
      if (server) await server.close();
    }
  }
  t.after(close);

  await import(pathToFileURL(join(WEB, "app.js")).href + "?boot=" + (boots += 1));

  return {
    dom,
    document,
    window,
    server,
    errors,
    main,
    until,
    hash: () => window.location.hash,
    title: () => document.title,
    text: () => textOf(main() || document.body),
    nav: () => document.querySelectorAll(".nav-item").map((a) => textOf(a)),
    currentNav: () => document.querySelectorAll('.nav-item[aria-current="page"]').map((a) => textOf(a)),
    sent: (method, path) => server.requests.filter((r) => r.method === method && r.target.split("?")[0] === path),
    // Follow a link or type an address.
    go(hash) {
      window.location.hash = hash;
    },
    // Open the account menu and choose an item.
    async account(label) {
      document.querySelector(".user-button").click();
      const item = await until(() => document.getElementById("overlays").querySelectorAll('[role="menuitem"], [role="menuitemradio"], [role="menuitemcheckbox"]').find((el) => textOf(el) === label), "the account menu item " + label);
      item.click();
    },
    close,
  };
}
