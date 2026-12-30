// The search history this browser keeps: the queries one user ran, newest first.
//
// A browser is shared more often than an account is. What someone searched for names what
// they were looking into, and it is not the next person's to recall. So the list is kept
// under a key that names its user, the list of anyone else is dropped the first time
// another user's is read or written here, and signing out drops it too (app.js). Recall
// does not depend on it: the server keeps each user's own history (GET /v1/query/history).
//
//   readHistory(localStorage)           the signed-in user's queries
//   pushHistory(localStorage, "a=1")    one more of them
//   forgetHistory(localStorage)         nothing of anyone's stays (signing out)
//
// `storage` is localStorage or a fake. `user` is a user id; left out, it is the user who
// is signed in. Where there is no user there is no history: nothing is read or kept.

import { store } from "./state.js";

// One list for each user is kept under this name, a dot and the user's id. The bare name
// is the key of before, which held every user's queries together. Whose they were cannot
// be told any more, so that list is never read and is dropped where it is found.
export const HISTORY_KEY = "trailgrep.search.history";
export const HISTORY_MAX = 50;

function signedIn() {
  const me = store.get("me");
  return me && me.user ? me.user.id : null;
}

// The key of one user's list, or null where there is no user to keep a list for.
export function historyKey(user) {
  const id = user === undefined ? signedIn() : user;
  return id === null || id === undefined || String(id) === "" ? null : HISTORY_KEY + "." + String(id);
}

// Every history key the storage holds: the shared one of before and each user's.
function historyKeys(storage) {
  const out = [HISTORY_KEY];
  try {
    if (typeof storage.key === "function" && typeof storage.length === "number") {
      for (let i = 0; i < storage.length; i += 1) {
        const key = storage.key(i);
        if (typeof key === "string" && key.startsWith(HISTORY_KEY + ".")) out.push(key);
      }
    }
  } catch (err) {
    // A storage that cannot be listed: the keys that are known are still dropped.
  }
  return out;
}

function drop(storage, keys) {
  for (const key of keys) {
    try {
      if (typeof storage.removeItem === "function") storage.removeItem(key);
    } catch (err) {
      // Storage disabled: nothing is kept there either.
    }
  }
}

// Query history, newest first, without repeats.
export function readHistory(storage, user) {
  if (!storage) return [];
  const key = historyKey(user);
  drop(storage, historyKeys(storage).filter((other) => other !== key));
  if (!key) return [];
  try {
    const list = JSON.parse(storage.getItem(key) || "[]");
    return Array.isArray(list) ? list.filter((t) => typeof t === "string" && t !== "") : [];
  } catch (err) {
    return [];
  }
}

export function pushHistory(storage, text, user) {
  const clean = String(text || "").trim();
  if (clean === "") return readHistory(storage, user);
  const next = [clean].concat(readHistory(storage, user).filter((t) => t !== clean)).slice(0, HISTORY_MAX);
  const key = historyKey(user);
  try {
    if (storage && key) storage.setItem(key, JSON.stringify(next));
  } catch (err) {
    // Storage full or disabled: history is a convenience, not a requirement.
  }
  return next;
}

// Nothing of anyone's history stays in this browser. `user` names a list to drop even in
// a storage that cannot be listed.
export function forgetHistory(storage, user) {
  if (!storage) return;
  const key = historyKey(user);
  drop(storage, historyKeys(storage).concat(key ? [key] : []));
}
