// Shared by the connections page tests: the captured server answers in this folder (see
// capture.py), captured errors as the error object the API client raises, and a clean
// page for each test.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));

export function payloadIn(folder) {
  return (name) => JSON.parse(readFileSync(join(folder, name + ".json"), "utf8"));
}

export const payload = payloadIn(HERE);
export const settingsPayload = payloadIn(join(HERE, "..", "settings"));

// A captured error is saved as {status, body: {error: {code, message, ...extra}}}. The
// server sends the extra fields flat, so they sit on the error itself.
export function errorFrom(saved) {
  const e = saved.body.error;
  return Object.assign(new Error(e.message), e, { status: saved.status });
}

export const apiError = (name) => errorFrom(payload(name));
export const rejects = (name) => () => Promise.reject(apiError(name));
export const answers = (name) => () => Promise.resolve(payload(name));

// The same error the way an older client shaped it: extra fields under `details`.
export function nestedError(name) {
  const e = payload(name).body.error;
  const { code, message, ...details } = e;
  return Object.assign(new Error(message), { code, status: payload(name).status, details });
}

export function resetPage(document) {
  for (const id of ["app", "overlays", "toasts"]) {
    const el = document.getElementById(id);
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }
  if (globalThis.sessionStorage) globalThis.sessionStorage.clear();
}

export const ME = {
  admin: settingsPayload("me_admin"),
  analyst: settingsPayload("me_analyst"),
  reader: settingsPayload("me_reader"),
  detection_engineer: settingsPayload("me_detection_engineer"),
};

// A promise the test settles by hand, to look at the loading state.
export function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

export function buttonNamed(root, name) {
  return root.querySelectorAll("button, a").find((el) => (el.getAttribute("aria-label") || el.textContent.replace(/\s+/g, " ").trim()) === name) || null;
}

export function fieldNamed(root, name) {
  return root.querySelectorAll("input, select, textarea").find((el) => el.getAttribute("name") === name) || null;
}
