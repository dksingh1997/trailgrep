// The timer of the health mark and the page it belongs to.
//
// The app reads the system health again once a minute for the mark in its shell. That
// timer is the page's and the session's: after a sign-out there is none, a page that was
// put away asks for nothing, and of two pages started one after the other in one process
// only the one that is there asks. A second start is how a page changes in these tests:
// the store and the API client are shared between starts (appkit.mjs), so a timer that
// the first page left behind asks the server of the second.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";

// The timers of this process are held by the test: a minute goes by when the test says
// so. The fake DOM keeps the `setInterval` it finds when it is loaded, so these are put in
// place first and the kit is loaded after them.
const timers = new Map(); // id -> {fn, ms}
let made = 0;
globalThis.setInterval = (fn, ms) => {
  made += 1;
  timers.set(made, { fn, ms });
  return made;
};
globalThis.clearInterval = (id) => {
  timers.delete(id);
};

const { boot, store } = await import("./appkit.mjs");
const { makeEvent, tick } = await import("./fakedom.mjs");
const { WEB } = await import("./helpers.mjs");
const { REFRESH_MS } = await import(join(WEB, "lib", "limits.js"));

const everyMinute = () => Array.from(timers.values()).filter((timer) => timer.ms === REFRESH_MS);
// The server writes a request down the moment it is sent.
const healthReads = (app) => app.sent("GET", "/v1/health").length;

// A minute goes by: every timer of a minute that is alive fires once.
async function minute() {
  for (const timer of everyMinute()) timer.fn();
  await tick(20);
}

async function start(t) {
  const app = await boot(t, { mock: true });
  await app.until(() => app.document.querySelector(".user-button"), "the shell of a signed-in page");
  await app.until(() => healthReads(app) >= 1, "the first read of the health");
  await tick(20);
  return app;
}

test("the health is read again every minute while someone is signed in, and the timer goes with the session", async (t) => {
  const app = await start(t);
  const before = healthReads(app);
  await minute();
  assert.equal(healthReads(app) - before, 1, "one read of the health for one minute");

  await app.account("Sign out");
  await app.until(() => app.document.querySelector(".auth-card form"), "the sign-in page after signing out");
  assert.equal(store.get("me"), null);
  assert.deepEqual(everyMinute().map((timer) => timer.ms), [], "no timer of a minute is left on a page that nobody is signed in on");
  const signedOut = healthReads(app);
  await minute();
  assert.equal(healthReads(app), signedOut, "and a minute later nothing was asked");
});

test("a page that was left asks for nothing once the next page is there", async (t) => {
  const first = await start(t);
  await first.close();
  const second = await start(t);
  const before = healthReads(second);
  await minute();
  assert.equal(healthReads(second) - before, 1, "one page is there, so one read of the health goes to its server in a minute");
});

test("a page that is put away asks no more, and reads the health at once when the browser brings it back", async (t) => {
  const app = await start(t);
  app.window.dispatchEvent(makeEvent("pagehide"));
  const hidden = healthReads(app);
  await minute();
  assert.equal(healthReads(app), hidden, "nothing is asked for a page that is put away");

  app.window.dispatchEvent(makeEvent("pageshow", { persisted: true }));
  await tick(20);
  assert.equal(healthReads(app) - hidden, 1, "back from the browser's cache: read at once");
  await minute();
  assert.equal(healthReads(app) - hidden, 2, "and again a minute later");

  // The first showing of a page is not a return: it starts no second timer.
  app.window.dispatchEvent(makeEvent("pageshow", { persisted: false }));
  await tick(20);
  const shown = healthReads(app);
  await minute();
  assert.equal(healthReads(app) - shown, 1, "still one read a minute");
});
