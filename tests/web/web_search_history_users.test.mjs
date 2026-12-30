// The search history a browser keeps is one user's.
//
// The queries one user ran are not shown to the next user of the same browser, the list
// every user shared before is read by nobody, and signing out leaves none of it behind.
//
// The last test boots web/app.js against the real API server in process (appkit.mjs);
// the others need no server.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { WEB } from "./helpers.mjs";
import { boot, store } from "./appkit.mjs";

const history = await import(join(WEB, "lib", "searchhistory.js"));
const model = await import(join(WEB, "pages", "search", "model.js"));

// localStorage as a browser has it: it can be listed.
function browserStorage(initial) {
  const map = new Map(Object.entries(initial || {}));
  return {
    map,
    get length() { return map.size; },
    key: (i) => Array.from(map.keys())[i] ?? null,
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
  };
}

test("each user of a browser has a history of their own", () => {
  const storage = browserStorage();
  history.pushHistory(storage, "user.name=alice AND action=delete", "usr_a");
  history.pushHistory(storage, "src.ip=10.1.2.3", "usr_a");
  assert.deepEqual(history.readHistory(storage, "usr_a"), ["src.ip=10.1.2.3", "user.name=alice AND action=delete"]);
  assert.deepEqual(Array.from(storage.map.keys()), ["trailgrep.search.history.usr_a"]);

  // The next user of the same browser sees none of it, and none of it is left.
  assert.deepEqual(history.readHistory(storage, "usr_b"), []);
  assert.deepEqual(Array.from(storage.map.keys()), [], "the first user's list is dropped, not kept beside the second's");
  history.pushHistory(storage, "host=web-1", "usr_b");
  assert.deepEqual(history.readHistory(storage, "usr_b"), ["host=web-1"]);
  assert.deepEqual(history.readHistory(storage, "usr_a"), [], "and the first user does not get the second's either");
});

test("the list every user shared before is read by nobody and dropped", () => {
  const shared = JSON.stringify(["user.name=alice", "secret-project"]);
  const storage = browserStorage({ [history.HISTORY_KEY]: shared, "trailgrep.theme": "dark" });
  assert.deepEqual(history.readHistory(storage, "usr_b"), []);
  assert.equal(storage.getItem(history.HISTORY_KEY), null);
  assert.equal(storage.getItem("trailgrep.theme"), "dark", "nothing else in the browser is touched");

  const again = browserStorage({ [history.HISTORY_KEY]: shared });
  assert.deepEqual(history.pushHistory(again, "host=web-1", "usr_b"), ["host=web-1"], "it is not carried into anyone's list");
  assert.deepEqual(Array.from(again.map.keys()), ["trailgrep.search.history.usr_b"]);
});

test("the user is the one who is signed in, and without one nothing is kept", () => {
  const before = store.get("me");
  const storage = browserStorage();
  try {
    store.set("me", { user: { id: "usr_a" } });
    assert.equal(history.historyKey(), "trailgrep.search.history.usr_a");
    history.pushHistory(storage, "a=1");
    assert.deepEqual(model.readHistory(storage), ["a=1"], "the Search page's model reads the same list");
    store.set("me", { user: { id: "usr_b" } });
    assert.deepEqual(model.readHistory(storage), []);
    model.pushHistory(storage, "b=2");
    assert.deepEqual(Array.from(storage.map.keys()), ["trailgrep.search.history.usr_b"]);

    store.set("me", null);
    assert.equal(history.historyKey(), null);
    assert.deepEqual(history.pushHistory(storage, "c=3"), ["c=3"], "a search still gets its answer");
    assert.deepEqual(Array.from(storage.map.keys()), [], "and nothing is written, or left, with nobody signed in");
    assert.equal(history.historyKey(null), null);
    assert.equal(history.historyKey(""), null);
  } finally {
    store.set("me", before);
  }
});

test("forgetting leaves nothing of anyone's history, also in a storage that cannot be listed", () => {
  const storage = browserStorage({
    [history.HISTORY_KEY]: '["old"]',
    "trailgrep.search.history.usr_a": '["a=1"]',
    "trailgrep.search.history.usr_b": '["b=2"]',
    "trailgrep.rail": "small",
  });
  history.forgetHistory(storage, "usr_a");
  assert.deepEqual(Array.from(storage.map.keys()), ["trailgrep.rail"]);

  const map = new Map([["trailgrep.search.history.usr_a", '["a=1"]'], [history.HISTORY_KEY, '["old"]']]);
  const plain = { getItem: (k) => (map.has(k) ? map.get(k) : null), setItem: (k, v) => map.set(k, String(v)), removeItem: (k) => map.delete(k) };
  history.forgetHistory(plain, "usr_a");
  assert.equal(map.size, 0);
  history.forgetHistory(null, "usr_a"); // no storage: nothing to do, and no error
});

test("a search is kept for the user who ran it, and signing out takes it out of the browser", async (t) => {
  const app = await boot(t, { hash: "#/search?q=eventName%3DAssumeRole", role: "analyst" });
  await app.until(() => app.sent("POST", "/v1/query").length > 0 && app.document.querySelectorAll("tr[data-index]").length > 0, "the analyst's search");
  const id = store.get("me").user.id;
  const stored = app.window.localStorage.map;
  assert.deepEqual(JSON.parse(stored.get("trailgrep.search.history." + id)), ["eventName=AssumeRole"]);
  assert.equal(stored.has("trailgrep.search.history"), false, "nothing under the key every user shared");

  await app.account("Sign out");
  await app.until(() => app.document.querySelector(".auth-card form"), "the sign-in page");
  assert.deepEqual(Array.from(stored.keys()).filter((key) => key.startsWith("trailgrep.search.history")), [], "the next person at this browser finds no queries");
  assert.deepEqual(app.errors, []);
});
