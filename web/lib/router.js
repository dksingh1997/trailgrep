// Hash router. The pure functions at the top are what the tests cover; createRouter()
// binds them to a window.
//
// URL shape:  #/<path>?<query>      e.g.  #/search?q=errorCode%3A*&start=-24h&end=now
// Patterns:   "/alerts/:id"  named parameter (one segment)
//             "/docs/*rest"  the rest of the path, slashes included

export function parseQueryString(text) {
  const query = {};
  if (!text) return query;
  for (const part of text.split("&")) {
    if (part === "") continue;
    const eq = part.indexOf("=");
    const rawKey = eq === -1 ? part : part.slice(0, eq);
    const rawValue = eq === -1 ? "" : part.slice(eq + 1);
    const key = decode(rawKey);
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
    query[key] = decode(rawValue);
  }
  return query;
}

function decode(value) {
  try {
    return decodeURIComponent(value.replace(/\+/g, " "));
  } catch (err) {
    return value;
  }
}

export function buildQueryString(query) {
  if (!query) return "";
  const parts = [];
  for (const key of Object.keys(query)) {
    const value = query[key];
    if (value === undefined || value === null || value === "") continue;
    parts.push(encodeURIComponent(key) + "=" + encodeURIComponent(String(value)));
  }
  return parts.join("&");
}

// "#/search?q=a" -> {path: "/search", query: {q: "a"}}. An empty hash is "/".
export function parseHash(hash) {
  let text = hash || "";
  if (text.startsWith("#")) text = text.slice(1);
  const mark = text.indexOf("?");
  let path = mark === -1 ? text : text.slice(0, mark);
  const query = parseQueryString(mark === -1 ? "" : text.slice(mark + 1));
  if (!path.startsWith("/")) path = "/" + path;
  if (path.length > 1 && path.endsWith("/")) path = path.slice(0, -1);
  return { path, query };
}

export function buildHash(path, query) {
  const qs = buildQueryString(query);
  const clean = path.startsWith("/") ? path : "/" + path;
  return "#" + clean + (qs ? "?" + qs : "");
}

// Fill ":name" and "*name" in a pattern: buildPath("/alerts/:id", {id: "a 1"}) -> "/alerts/a%201"
export function buildPath(pattern, params) {
  return pattern
    .split("/")
    .map((segment) => {
      if (segment.startsWith(":")) return encodeURIComponent(String((params || {})[segment.slice(1)]));
      if (segment.startsWith("*")) {
        return String((params || {})[segment.slice(1)] || "").split("/").map(encodeURIComponent).join("/");
      }
      return segment;
    })
    .join("/");
}

export function compilePattern(pattern) {
  const keys = [];
  const source = pattern
    .split("/")
    .map((segment) => {
      if (segment.startsWith(":")) {
        keys.push(segment.slice(1));
        return "([^/]+)";
      }
      if (segment.startsWith("*")) {
        keys.push(segment.slice(1) || "rest");
        return "(.*)";
      }
      return segment.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    })
    .join("/");
  return { pattern, keys, regex: new RegExp("^" + source + "$") };
}

// First route whose pattern matches wins, so list specific routes before general ones.
export function matchRoute(routes, path) {
  for (const route of routes) {
    const compiled = route._compiled || (route._compiled = compilePattern(route.path));
    const m = compiled.regex.exec(path);
    if (!m) continue;
    const params = {};
    compiled.keys.forEach((key, i) => {
      params[key] = decode(m[i + 1]);
    });
    return { route, params };
  }
  return null;
}

// Merge a patch into a query object; undefined, null and "" remove a key.
export function patchQuery(query, patch) {
  const next = Object.assign({}, query);
  for (const key of Object.keys(patch)) {
    const value = patch[key];
    if (value === undefined || value === null || value === "") delete next[key];
    else next[key] = String(value);
  }
  return next;
}

// createRouter({routes, onRoute, win})
//   onRoute({route, params, query, path, previous}) is called on every change.
// Returns {start, navigate, replace, setQuery, current, href}.
export function createRouter(options) {
  const win = options.win || globalThis.window;
  const routes = options.routes;
  let current = null;

  function resolve() {
    const { path, query } = parseHash(win.location.hash);
    const match = matchRoute(routes, path);
    const previous = current;
    current = {
      path,
      query,
      route: match ? match.route : null,
      params: match ? match.params : {},
    };
    options.onRoute(Object.assign({ previous }, current));
  }

  function href(path, query) {
    return buildHash(path, query);
  }

  function navigate(path, query) {
    const target = buildHash(path, query);
    if (win.location.hash === target) resolve();
    else win.location.hash = target;
  }

  // Change the URL without adding a history entry (typing in the search box).
  function replace(path, query) {
    const target = buildHash(path, query);
    if (win.location.hash === target) return;
    const base = win.location.href.split("#")[0];
    win.history.replaceState(null, "", base + target);
    resolve();
  }

  function setQuery(patch, opts) {
    const next = patchQuery(current ? current.query : {}, patch);
    const path = current ? current.path : "/";
    if (opts && opts.push) navigate(path, next);
    else replace(path, next);
  }

  function start() {
    win.addEventListener("hashchange", resolve);
    resolve();
  }

  return {
    start,
    navigate,
    replace,
    setQuery,
    href,
    get current() {
      return current;
    },
  };
}
