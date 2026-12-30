// Shared helpers for the web tests: paths, fixtures, a page context, a fake fetch.

import { spawn } from "node:child_process";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { after } from "node:test";
import { fileURLToPath } from "node:url";

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
export const WEB = join(ROOT, "web");

export function fixture(name) {
  return JSON.parse(readFileSync(join(WEB, "mock", name), "utf8"));
}

// Every file under web/ whose name ends with one of `extensions`, skipping the mock
// backend's directories.
export function webFiles(extensions) {
  const out = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) {
        if (!["mock", "mockgen", "__pycache__"].includes(name)) walk(path);
      } else if (extensions.some((ext) => name.endsWith(ext))) {
        out.push(path);
      }
    }
  };
  walk(WEB);
  return out;
}

// A page context like the one app.js builds, with recorded navigation.
// `api` is an object of async functions; missing ones reject so a test notices.
export async function makeCtx(options) {
  const o = options || {};
  const { buildHash } = await import(join(WEB, "lib", "router.js"));
  const { createStore } = await import(join(WEB, "lib", "state.js"));
  const { makeCan } = await import(join(WEB, "lib", "perms.js"));
  const store = createStore({ me: o.me || fixture("GET_v1_me.json"), timeRange: o.timeRange || { start: "-24h", end: "now" }, theme: "system", health: null });
  const can = (wanted) => makeCan((store.get("me") || {}).permissions || [])(wanted);
  const calls = [];
  const api = new Proxy(o.api || {}, {
    get(target, name) {
      if (name === "cancel") return target.cancel || (() => {});
      // The client's own settings are not requests: a page may call them freely.
      if (name === "setCsrfToken" || name === "setBearer" || name === "configure") return target[name] || (() => {});
      if (name in target) {
        return (...args) => {
          calls.push({ name, args });
          return target[name](...args);
        };
      }
      return () => Promise.reject(Object.assign(new Error("No fake for api." + String(name)), { code: "no_fake" }));
    },
  });
  const ctx = {
    params: o.params || {},
    query: Object.assign({}, o.query || {}),
    path: o.path || "/",
    route: o.route || { path: o.path || "/" },
    navigations: [],
    calls,
    href: (path, query) => buildHash(path, query),
    navigate(path, query) {
      ctx.navigations.push({ kind: "navigate", path, query: query || {} });
    },
    replace(path, query) {
      ctx.navigations.push({ kind: "replace", path, query: query || {} });
    },
    setQuery(patch, opts) {
      ctx.navigations.push({ kind: "setQuery", patch, push: Boolean(opts && opts.push) });
      for (const key of Object.keys(patch)) {
        if (patch[key] === null || patch[key] === undefined || patch[key] === "") delete ctx.query[key];
        else ctx.query[key] = String(patch[key]);
      }
    },
    api,
    store,
    can,
    session: { signedIn() { ctx.signedInCalls = (ctx.signedInCalls || 0) + 1; }, signOut() {} },
  };
  return ctx;
}

// An api object that answers every endpoint with its fixture file. Pass `overrides`
// ({name: fn}) for the calls a test cares about.
export async function fixtureApi(overrides) {
  const { ENDPOINTS, fixtureName } = await import(join(WEB, "lib", "endpoints.js"));
  const out = {};
  for (const name of Object.keys(ENDPOINTS)) {
    const [method, template] = ENDPOINTS[name];
    out[name] = () => Promise.resolve(fixture(fixtureName(method, template)));
  }
  return Object.assign(out, overrides || {});
}

// Accessibility problems that can be seen in the tree, as a list of sentences. An empty
// list means: every control has a name, every field has a label, every picture is either
// named or hidden from assistive technology, ids are unique and references resolve.
export function a11yProblems(document) {
  const problems = [];
  const all = [];
  const walk = (node) => {
    for (const child of node.childNodes) {
      if (child.nodeType === 1) {
        all.push(child);
        walk(child);
      }
    }
  };
  walk(document.documentElement);
  const text = (el) => el.textContent.replace(/\s+/g, " ").trim();
  const describe = (el) => "<" + el.localName + (el.getAttribute("class") ? "." + el.getAttribute("class").split(/\s+/)[0] : "") + ">" + (text(el) ? " '" + text(el).slice(0, 40) + "'" : "");
  const byId = new Map();
  for (const el of all) {
    const id = el.getAttribute("id");
    if (id === null) continue;
    if (id === "") problems.push("empty id on " + describe(el));
    if (byId.has(id)) problems.push("duplicate id '" + id + "'");
    byId.set(id, el);
  }
  const refs = (el, attr) => (el.getAttribute(attr) || "").split(/\s+/).filter(Boolean);
  const hiddenFromAt = (el) => {
    for (let n = el; n && n.nodeType === 1; n = n.parentNode) if (n.getAttribute("aria-hidden") === "true" || n.hasAttribute("hidden")) return true;
    return false;
  };
  const name = (el) => {
    if ((el.getAttribute("aria-label") || "").trim()) return el.getAttribute("aria-label").trim();
    const labelled = refs(el, "aria-labelledby").map((id) => (byId.has(id) ? text(byId.get(id)) : "")).join(" ").trim();
    if (labelled) return labelled;
    return text(el) || (el.getAttribute("title") || "").trim();
  };
  for (const el of all) {
    const tag = el.localName;
    const role = el.getAttribute("role");
    for (const attr of ["aria-labelledby", "aria-describedby", "aria-controls", "aria-activedescendant", "for"]) {
      for (const id of refs(el, attr)) if (!byId.has(id)) problems.push(attr + " points at missing id '" + id + "' on " + describe(el));
    }
    const tabindex = el.getAttribute("tabindex");
    if (tabindex !== null && Number(tabindex) > 0) problems.push("positive tabindex on " + describe(el));
    if (hiddenFromAt(el)) continue;
    if (tag === "button" || (tag === "a" && el.hasAttribute("href")) || ["button", "tab", "menuitem", "menuitemradio", "option", "link"].includes(role)) {
      if (!name(el)) problems.push("no accessible name on " + describe(el));
    }
    if (tag === "a" && !el.hasAttribute("href") && !role) problems.push("a link without href: " + describe(el));
    if ((tag === "input" && el.getAttribute("type") !== "hidden") || tag === "select" || tag === "textarea") {
      const id = el.getAttribute("id");
      const hasLabel = all.some((other) => other.localName === "label" && id && other.getAttribute("for") === id) || Boolean(el.closest("label"));
      if (!hasLabel && !(el.getAttribute("aria-label") || "").trim() && refs(el, "aria-labelledby").length === 0) problems.push("no label on " + describe(el) + " name=" + el.getAttribute("name"));
    }
    if (tag === "svg" && !(role === "img" && (el.getAttribute("aria-label") || "").trim())) problems.push("an svg is neither named nor aria-hidden: " + describe(el) + " in " + describe(el.parentNode));
    if (["dialog", "tablist", "listbox", "menu", "region", "group", "tree", "progressbar", "img"].includes(role) && !name(el) && !(role === "img" && tag === "svg")) {
      if (!(el.getAttribute("aria-label") || "").trim() && refs(el, "aria-labelledby").length === 0) problems.push("role=" + role + " without a name: " + describe(el));
    }
    if (tag === "table" && !(el.getAttribute("aria-label") || "").trim() && refs(el, "aria-labelledby").length === 0 && !el.querySelector("caption")) problems.push("a table without a caption or label: " + describe(el));
    if (tag === "th" && !el.hasAttribute("scope")) problems.push("th without scope: " + describe(el));
    if (/^h[1-6]$/.test(tag) && !text(el)) problems.push("empty heading " + describe(el));
    if (tag === "nav" && !name(el)) problems.push("nav without a name");
    if (tag === "img") problems.push("img element: " + describe(el));
  }
  return problems;
}

// The dev server without a socket: a Python child process that answers requests over its
// standard input and output (tests/web/web_mock_bridge.py). `fetch` behaves like the
// browser's for one origin, cookies included, so the real app can run against a real
// backend inside a test.
//
//   const server = startServer();                 // the real server over demo data
//   const server = startServer({firstRun: true}); // ... with no administrator yet
//   const server = startServer({firstRun: true, demoEvents: 2000}); // ... where "Load
//                                                 // demo data" loads a small demo
//   const server = startServer({mock: true});     // the fixture-backed mock API instead
//   t.after(() => server.close());                // always: a live child keeps Node alive
//   await server.signIn("analyst");               // real sign-in as that role's demo user
//   globalThis.fetch = server.fetch;
//   ... server.requests, server.cookies ...
//
// Seeding the real server takes several seconds, so the tests of one file share one
// seeded server process: each startServer() is a new browser (its own cookies and its
// own request log) talking to it, and what one test writes the next can see. Pass
// {own: true} for a server no other test has touched. The first-run and the mock
// server are quick to start and are always the test's own.
// How much of what the server process wrote to its standard error is kept, in
// characters and in lines, to say in a test's failure why the process ended.
const LAST_WORDS_CHARS = 4000;
const LAST_WORDS_LINES = 3;

function openBridge(args) {
  const child = spawn("/usr/bin/python3", [join(ROOT, "tests", "web", "web_mock_bridge.py")].concat(args), { stdio: ["pipe", "pipe", "pipe"] });
  const waiting = new Map();
  let nextId = 0;
  let buffer = "";
  // What the server writes to its standard error goes on to this process's, as before,
  // and its end is kept: a server that ends says there why (a traceback's last lines).
  let lastWords = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => {
    process.stderr.write(chunk);
    lastWords = (lastWords + chunk).slice(-LAST_WORDS_CHARS);
  });
  const gone = () => {
    const lines = lastWords.split("\n").map((line) => line.trim()).filter(Boolean).slice(-LAST_WORDS_LINES);
    return new TypeError("The server process ended." + (lines.length ? " It wrote: " + lines.join(" | ") : ""));
  };
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    buffer += chunk;
    let at = buffer.indexOf("\n");
    while (at !== -1) {
      const line = buffer.slice(0, at);
      buffer = buffer.slice(at + 1);
      at = buffer.indexOf("\n");
      if (line.trim() === "") continue;
      const reply = JSON.parse(line);
      const entry = waiting.get(reply.id);
      waiting.delete(reply.id);
      if (entry) entry(reply);
    }
  });
  // "close" comes after "exit", when the last of what the process wrote has been read.
  child.on("close", () => {
    for (const entry of waiting.values()) entry(null);
    waiting.clear();
  });

  const ended = () => child.exitCode !== null || child.signalCode !== null;

  function write(message) {
    return new Promise((resolve, reject) => {
      if (ended()) return reject(gone());
      const id = (nextId += 1);
      waiting.set(id, (reply) => (reply ? resolve(reply) : reject(gone())));
      child.stdin.write(JSON.stringify(Object.assign({ id }, message)) + "\n");
    });
  }

  // Ends the child. Safe to call twice; pending requests reject.
  function end() {
    if (ended()) return Promise.resolve();
    return new Promise((resolve) => {
      child.once("exit", resolve);
      child.stdin.end();
      const timer = setTimeout(() => child.kill(), 2000);
      timer.unref();
    });
  }

  return { write, end, ended };
}

let sharedDemo = null;
// A live child keeps Node alive: the shared server ends when the file's tests have.
after(() => (sharedDemo ? sharedDemo.end() : undefined));

export function startServer(options) {
  const o = options || {};
  const own = Boolean(o.mock || o.firstRun || o.own);
  const args = [].concat(o.mock ? [] : ["--demo"], o.firstRun ? ["--first-run"] : [], o.demoEvents ? ["--demo-events", String(o.demoEvents)] : []);
  if (!own && (!sharedDemo || sharedDemo.ended())) sharedDemo = openBridge(args);
  const bridge = own ? openBridge(args) : sharedDemo;
  const write = bridge.write;
  const cookies = new Map();
  const requests = [];

  function send(method, target, headers, body) {
    return write({ method, target, headers, body: body || "" });
  }

  function keepCookies(reply) {
    for (const [name, value] of reply.headers) {
      if (name.toLowerCase() !== "set-cookie") continue;
      const m = /^([^=;\s]+)=([^;]*)/.exec(value);
      if (!m) continue;
      if (m[2] === "" || /max-age=0/i.test(value)) cookies.delete(m[1]);
      else cookies.set(m[1], m[2]);
    }
  }

  // Sign in as the demo user of a role (admin, detection_engineer, analyst, reader,
  // ingest) through the server's own sign-in, before the page loads. Resolves with what
  // POST /v1/auth/login answered.
  async function signIn(role) {
    const reply = await write({ control: "sign_in", role: role || "admin" });
    if (reply.status !== 200) throw new Error("Could not sign in as " + role + ": " + reply.status + " " + reply.body);
    keepCookies(reply);
    return JSON.parse(reply.body);
  }

  function fetch(url, init) {
    const o = init || {};
    const method = o.method || "GET";
    const target = String(url).replace(/^https?:\/\/[^/]+/, "");
    const headers = Object.assign({}, o.headers || {});
    // The cookie jar plus anything the page set through document.cookie.
    const pageCookie = /^\s*([^=;\s]+)=([^;]*)/.exec((globalThis.document && globalThis.document.cookie) || "");
    if (pageCookie) cookies.set(pageCookie[1], pageCookie[2]);
    if (cookies.size) headers.Cookie = Array.from(cookies, ([k, v]) => k + "=" + v).join("; ");
    const record = { method, target, headers, body: o.body };
    requests.push(record);
    return new Promise((resolve, reject) => {
      const aborted = () => reject(Object.assign(new Error("The operation was aborted."), { name: "AbortError" }));
      if (o.signal) {
        if (o.signal.aborted) return aborted();
        o.signal.addEventListener("abort", aborted, { once: true });
      }
      send(method, target, headers, typeof o.body === "string" ? o.body : "").then((reply) => {
        record.status = reply.status;
        record.reply = reply.body;
        keepCookies(reply);
        const get = (name) => {
          const found = reply.headers.find(([k]) => k.toLowerCase() === name.toLowerCase());
          return found ? found[1] : null;
        };
        resolve({ ok: reply.status >= 200 && reply.status < 300, status: reply.status, headers: { get }, text: () => Promise.resolve(reply.body), json: () => Promise.resolve(JSON.parse(reply.body)) });
      }, reject);
    });
  }

  return {
    fetch,
    requests,
    cookies,
    signIn,
    mock: Boolean(o.mock),
    // Ends the test's own server; the shared one goes on for the file's other tests.
    // Safe to call twice.
    close() {
      return own ? bridge.end() : Promise.resolve();
    },
  };
}

// A fetch that records requests and answers from a list of responders.
export function fakeFetch(responder) {
  const requests = [];
  const fetch = (url, init) => {
    const request = { url: String(url), method: (init && init.method) || "GET", headers: Object.assign({}, (init && init.headers) || {}), body: init && init.body, signal: init && init.signal };
    requests.push(request);
    return new Promise((resolve, reject) => {
      if (request.signal) {
        if (request.signal.aborted) return reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
        request.signal.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })));
      }
      Promise.resolve(responder(request)).then((reply) => {
        if (reply === undefined) return; // never answers: stays pending until aborted
        const status = reply.status || 200;
        const text = typeof reply.body === "string" ? reply.body : JSON.stringify(reply.body === undefined ? {} : reply.body);
        resolve({
          ok: status >= 200 && status < 300,
          status,
          headers: { get: (name) => (reply.headers || { "content-type": "application/json" })[name.toLowerCase()] || null },
          text: () => Promise.resolve(text),
          json: () => Promise.resolve(JSON.parse(text)),
        });
      }, reject);
    });
  };
  fetch.requests = requests;
  return fetch;
}
