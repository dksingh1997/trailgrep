// Boot: who is signed in, then the shell, then the router.

import { api } from "./lib/api.js";
import { h, clear } from "./lib/dom.js";
import { store, storedTheme } from "./lib/state.js";
import { can } from "./lib/perms.js";
import { createRouter, buildHash } from "./lib/router.js";
import { rangeFromQuery } from "./lib/time.js";
import { ROUTES } from "./routes.js";
import { createShell } from "./shell/shell.js";
import { notFoundPage, forbiddenPage, crashedPage } from "./shell/syspages.js";
import { errorPanel } from "./components/states.js";
import { closeOverlays } from "./components/overlay.js";
import { toast } from "./components/feedback.js";
import { forgetHistory } from "./lib/searchhistory.js";
import { REFRESH_MS } from "./lib/limits.js";

const appRoot = document.getElementById("app");
let shell = null;
let mounted = null; // {route, paramsKey, page: {el, update, destroy}}
let renderToken = 0;
let rendering = null; // {route, paramsKey, latest} while a page's render() is running

const router = createRouter({ routes: ROUTES, onRoute });

function context(match) {
  return {
    params: match.params,
    query: match.query,
    path: match.path,
    route: match.route,
    router,
    navigate: router.navigate,
    replace: router.replace,
    setQuery: router.setQuery,
    href: router.href,
    api,
    store,
    can,
    session: { signedIn, signOut },
  };
}

function normalise(out) {
  if (out && typeof out === "object" && typeof out.nodeType === "number") return { el: out };
  if (out && out.el) return out;
  throw new Error("A page's render(ctx) must return a DOM node or {el, update, destroy}.");
}

function unmount() {
  if (mounted && mounted.page.destroy) {
    try {
      mounted.page.destroy();
    } catch (err) {
      console.error(err);
    }
  }
  mounted = null;
}

function ensureLayout(layout) {
  if (layout === "bare") {
    if (shell) {
      shell.destroy();
      shell = null;
    }
    clear(appRoot);
    const bare = h("main", { class: "shell-bare", id: "main", tabindex: "-1" });
    appRoot.appendChild(bare);
    return bare;
  }
  if (!shell) {
    clear(appRoot);
    shell = createShell({ router, api, onSignOut: signOut, onSwitchRole: switchMockRole });
    appRoot.appendChild(shell.el);
  }
  return shell.main;
}

function show(target, page, title, navId) {
  clear(target).appendChild(page.el);
  document.title = (title ? title + " \u00b7 " : "") + "Trailgrep";
  if (shell) shell.setCurrent(navId || "");
  appRoot.removeAttribute("aria-busy");
}

async function onRoute(match) {
  const route = match.route;
  const paramsKey = JSON.stringify(match.params);
  // A dialog or a drawer belongs to the page it was opened on. A change of the query
  // string alone is the same page (a drawer may write its own state there).
  if (match.previous && match.previous.path !== match.path) closeOverlays();
  // A page may set its own query string while it renders (Search writes its defaults to
  // the URL). That is the page talking, not a navigation: keep the newest match and hand
  // it to the page once it is mounted, instead of rendering the page a second time.
  if (rendering && rendering.route === route && rendering.paramsKey === paramsKey) {
    rendering.latest = match;
    return;
  }
  const token = (renderToken += 1);
  const me = store.get("me");

  if (route && !route.public && !me) {
    const next = match.path === "/" ? undefined : buildHash(match.path, match.query);
    router.replace("/login", { next });
    return;
  }
  if (route && route.layout === "bare" && me) {
    router.replace("/"); // already signed in: the sign-in and setup pages have nothing to offer
    return;
  }

  // A link that carries a time range sets the global range (shared links).
  const applyRange = () => {
    if (match.query.start) store.set("timeRange", rangeFromQuery(match.query, store.get("timeRange")));
  };

  // Same page, only the query string changed: let the page update in place so typing,
  // scroll position and loaded results survive. The page sees the new URL first and the
  // global range second, so a URL that changes both the query and the range (Back)
  // causes one search, not two.
  if (mounted && mounted.route === route && mounted.paramsKey === paramsKey && mounted.page.update) {
    mounted.page.update(context(match));
    applyRange();
    return;
  }
  applyRange();

  if (!route) {
    unmount();
    show(ensureLayout(me ? "app" : "bare"), normalise(notFoundPage(match.path, router)), "Not found");
    return;
  }

  if (route.permissions && route.permissions.length && !can(route.permissions)) {
    unmount();
    show(ensureLayout("app"), normalise(forbiddenPage(route, router)), route.title, route.nav);
    return;
  }

  const target = ensureLayout(route.layout || "app");
  const pathChanged = !match.previous || match.previous.path !== match.path;
  const progress = h("div", { class: "route-progress", role: "progressbar", "aria-label": "Loading page" });
  target.appendChild(progress);
  try {
    const mod = await route.load();
    if (token !== renderToken) return;
    unmount();
    rendering = { route, paramsKey, latest: null };
    let page;
    let latest;
    try {
      page = normalise(mod.render(context(match)));
    } finally {
      latest = rendering.latest;
      rendering = null;
    }
    mounted = { route, paramsKey, page };
    show(target, page, route.title, route.nav);
    if (latest && page.update) page.update(context(latest));
    if (pathChanged && match.previous) {
      target.scrollTop = 0;
      target.focus({ preventScroll: true });
    }
  } catch (err) {
    if (token !== renderToken) return;
    console.error(err);
    unmount();
    show(target, normalise(crashedPage(route, err)), route.title, route.nav);
  }
}

async function loadMe() {
  const me = await api.getMe(undefined, { quiet401: true });
  if (me && me.csrf_token) api.setCsrfToken(me.csrf_token);
  store.set("me", me);
  return me;
}

// The health mark of the shell is read again once a minute. The timer belongs to this
// page and to the session on it: it is started when someone is signed in, and stopped
// when the session ends (a sign-out here, a request that was told the session is over,
// whoever else clears `me`) and when the page is put away. A page that is gone, or one
// that nobody is signed in on, has no timer and asks for nothing.
let healthTimer = null;

function startHealthTimer() {
  if (healthTimer === null) healthTimer = setInterval(refreshHealth, REFRESH_MS);
}

function stopHealthTimer() {
  if (healthTimer === null) return;
  clearInterval(healthTimer);
  healthTimer = null;
}

async function refreshHealth() {
  if (!store.get("me")) {
    stopHealthTimer();
    return;
  }
  // GET /v1/health needs health:read; a role without it has no health mark to show.
  if (!can("health:read")) {
    store.set("health", null);
    return;
  }
  try {
    store.set("health", await api.getHealth(undefined, { quiet401: true }));
  } catch (err) {
    if (!err.cancelled) store.set("health", { status: "unknown", summary: "Could not read system health: " + err.message });
  }
}

async function signOut() {
  // Whose queries this browser keeps, read before the server is asked. While its answer
  // is on the way, another request of the page can be told that the session is over
  // (onUnauthenticated in boot), and `me` names nobody by the time this goes on.
  const user = ((store.get("me") || {}).user || {}).id;
  try {
    await api.logout({}, { quiet401: true });
  } catch (err) {
    // A session is over when the server says so. After a sign-out that failed it is
    // still good there, and the sign-in page would only look like signed out: whoever
    // loads this browser next would be signed in as this user. A session the server no
    // longer knows (401) is over all the same.
    if (err.status !== 401) {
      toast("Could not sign out, so you are still signed in. " + err.message + " Try again before you leave this browser.", { kind: "error" });
      return;
    }
  }
  // The queries they ran are not the next person's. The user is named, so that the list
  // goes also from a storage that cannot be listed.
  forgetHistory(globalThis.localStorage || null, user);
  store.set("me", null);
  store.set("health", null);
  router.navigate("/login");
}

// Demo mode only: the mock server reads this cookie and answers as that role.
function switchMockRole(role) {
  document.cookie = "trailgrep_mock_role=" + encodeURIComponent(role) + "; path=/; SameSite=Lax";
  window.location.reload();
}

// Pages call ctx.session.signedIn(next) after a successful sign-in or first-run setup.
async function signedIn(nextHash) {
  await loadMe();
  refreshHealth();
  startHealthTimer();
  if (nextHash && nextHash.startsWith("#/")) window.location.hash = nextHash;
  else router.navigate("/");
}

// "Skip to content" must not change the hash: the hash is the route.
function wireSkipLink() {
  document.addEventListener("click", (event) => {
    const link = event.target && event.target.closest ? event.target.closest(".skip-link") : null;
    if (!link) return;
    event.preventDefault();
    const main = document.getElementById("main");
    if (main) main.focus();
  });
}

async function boot() {
  wireSkipLink();
  store.set("theme", storedTheme());
  api.configure({
    onUnauthenticated: () => {
      if (!store.get("me")) return;
      store.set("me", null);
      router.navigate("/login", { next: window.location.hash });
    },
  });
  try {
    await loadMe();
  } catch (err) {
    if (err.status === 401) {
      // Signed out. A fresh install goes to first-run setup instead of sign-in.
      let status = null;
      try {
        status = await api.getAuthStatus();
      } catch (statusErr) {
        status = null;
      }
      if (status && status.setup_required && !window.location.hash.startsWith("#/setup")) {
        window.location.hash = "#/setup";
      }
    } else {
      clear(appRoot).appendChild(
        h("main", { class: "shell-bare", id: "main" }, h("div", { class: "auth-card" }, errorPanel({ what: "Could not start Trailgrep", error: err, onRetry: () => window.location.reload() }))),
      );
      appRoot.removeAttribute("aria-busy");
      return;
    }
  }
  // A session ends in several places; the timer goes with it wherever it ends.
  store.subscribe("me", (me) => {
    if (!me) stopHealthTimer();
  });
  // A page that is put away asks no more. One that the browser brings back from its
  // back/forward cache reads the health at once and from then on.
  window.addEventListener("pagehide", stopHealthTimer);
  window.addEventListener("pageshow", (event) => {
    if (!event || !event.persisted || !store.get("me")) return;
    refreshHealth();
    startHealthTimer();
  });
  router.start();
  refreshHealth();
  if (store.get("me")) startHealthTimer();
}

boot();
