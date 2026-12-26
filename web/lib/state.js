// Shared application state: a small keyed store with subscriptions.
//
// Keys every page can rely on:
//   me         the caller from GET /v1/me, or null when signed out
//   timeRange  {start, end}; each is relative ("-24h", "now") or RFC 3339
//   theme      "system" | "light" | "dark"
//   health     the last GET /v1/health response, or null
//
// Pages read with store.get(key) and react with store.subscribe(key, fn), which returns
// an unsubscribe function. Always unsubscribe in the page's destroy().

export function createStore(initial) {
  const values = Object.assign({}, initial);
  const listeners = new Map();

  function get(key) {
    return values[key];
  }

  function set(key, value) {
    const previous = values[key];
    if (sameValue(previous, value)) return false;
    values[key] = value;
    const subs = listeners.get(key);
    if (subs) {
      for (const fn of Array.from(subs)) fn(value, previous);
    }
    return true;
  }

  function subscribe(key, fn) {
    if (!listeners.has(key)) listeners.set(key, new Set());
    listeners.get(key).add(fn);
    return () => {
      const subs = listeners.get(key);
      if (subs) subs.delete(fn);
    };
  }

  return { get, set, subscribe };
}

// Shallow equality for the plain objects the store holds, so that setting the same
// time range twice does not re-run every search.
function sameValue(a, b) {
  if (a === b) return true;
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return false;
  if (Array.isArray(a) || Array.isArray(b)) return false;
  const ka = Object.keys(a);
  const kb = Object.keys(b);
  if (ka.length !== kb.length) return false;
  return ka.every((key) => a[key] === b[key]);
}

export const DEFAULT_TIME_RANGE = Object.freeze({ start: "-24h", end: "now" });

export const store = createStore({
  me: null,
  timeRange: DEFAULT_TIME_RANGE,
  theme: "system",
  health: null,
});

// Theme: "system" removes the attribute so CSS follows prefers-color-scheme.
export function applyTheme(choice, root, storage) {
  const el = root || globalThis.document.documentElement;
  if (choice === "light" || choice === "dark") el.setAttribute("data-theme", choice);
  else el.removeAttribute("data-theme");
  try {
    const st = storage || globalThis.localStorage;
    if (choice === "light" || choice === "dark") st.setItem("trailgrep.theme", choice);
    else st.removeItem("trailgrep.theme");
  } catch (err) {
    // Storage may be unavailable; the choice then lasts for this page load only.
  }
}

export function storedTheme(storage) {
  try {
    const value = (storage || globalThis.localStorage).getItem("trailgrep.theme");
    return value === "light" || value === "dark" ? value : "system";
  } catch (err) {
    return "system";
  }
}

export function nextTheme(choice) {
  return choice === "system" ? "light" : choice === "light" ? "dark" : "system";
}
