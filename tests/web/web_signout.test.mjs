// Signing out is over when the server says so.
//
// A sign-out the server did not confirm is no sign-out: the session is still good on the
// server, so the console must not show the sign-in page as if it were over. Whoever
// loaded the browser next would be signed in as the user who thought they had left.
//
// The application is booted from web/app.js against the real API server in process
// (appkit.mjs): the session, its cookie and every answer but the one a test replaces
// are the server's own.

import test from "node:test";
import assert from "node:assert/strict";
import { textOf } from "./fakedom.mjs";
import { boot, store } from "./appkit.mjs";

function failing(real, answer) {
  return (url, init) => (String(url).split("?")[0].endsWith("/v1/auth/logout") ? answer() : real(url, init));
}

function response(status, body) {
  const text = JSON.stringify(body);
  return Promise.resolve({ ok: status >= 200 && status < 300, status, headers: { get: (name) => (name.toLowerCase() === "content-type" ? "application/json" : null) }, text: () => Promise.resolve(text) });
}

const toasts = (app) => app.document.querySelectorAll(".toast-error").map((el) => textOf(el));

test("a sign-out the server did not confirm leaves the user signed in, and says so", async (t) => {
  const app = await boot(t, { role: "analyst" });
  await app.until(() => app.document.querySelector(".user-button"), "the analyst's console");
  const real = globalThis.fetch;
  const session = app.server.cookies.get("trailgrep_session");
  assert.ok(session, "signed in with a session cookie");
  const who = store.get("me").user.id;

  // The server cannot be reached.
  globalThis.fetch = failing(real, () => Promise.reject(new TypeError("fetch failed")));
  await app.account("Sign out");
  await app.until(() => toasts(app).length === 1, "word that the sign-out failed");
  assert.match(toasts(app)[0], /^Could not sign out, so you are still signed in\. Could not reach the server\./);
  assert.equal(app.hash(), "", "still on the page the user was on");
  assert.ok(app.document.querySelector(".shell"), "the console is still there");
  assert.equal(store.get("me").user.id, who);
  // And that is the truth: the session is as good as it was.
  assert.equal(app.server.cookies.get("trailgrep_session"), session);
  assert.equal((await app.server.fetch("/v1/me")).status, 200);

  // The server answers with an error.
  app.document.querySelector(".toast-error .toast-x").click();
  globalThis.fetch = failing(real, () => response(500, { error: { code: "server_error", message: "The session store is not answering." } }));
  await app.account("Sign out");
  await app.until(() => toasts(app).length === 1, "word that the sign-out failed again");
  assert.match(toasts(app)[0], /still signed in\. The session store is not answering\./);
  assert.ok(app.document.querySelector(".shell"));
  assert.notEqual(store.get("me"), null);
  assert.equal(app.document.querySelector(".auth-card"), null, "no sign-in page over a session that is still good");

  // The server confirms: now it is a sign-out.
  globalThis.fetch = real;
  await app.account("Sign out");
  await app.until(() => app.document.querySelector(".auth-card form"), "the sign-in page after a sign-out the server confirmed");
  assert.equal(app.hash(), "#/login");
  assert.equal(store.get("me"), null);
  assert.equal(app.server.cookies.has("trailgrep_session"), false);
  assert.equal((await app.server.fetch("/v1/me", { headers: { Cookie: "trailgrep_session=" + session } })).status, 401);
  assert.deepEqual(app.errors, []);
});

test("a session the server no longer knows is signed out", async (t) => {
  const app = await boot(t, { role: "analyst" });
  await app.until(() => app.document.querySelector(".user-button"), "the analyst's console");
  globalThis.fetch = failing(globalThis.fetch, () => response(401, { error: { code: "unauthenticated", message: "Sign in to continue." } }));
  await app.account("Sign out");
  await app.until(() => app.document.querySelector(".auth-card form"), "the sign-in page");
  assert.equal(app.hash(), "#/login", "to the sign-in page, with no page to come back to");
  assert.equal(store.get("me"), null);
  assert.deepEqual(toasts(app), []);
  assert.deepEqual(app.errors, []);
});
