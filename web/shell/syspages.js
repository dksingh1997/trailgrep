// Pages the shell shows by itself: not found, no access, and a page that failed to load.

import { h } from "../lib/dom.js";
import { roleNames } from "../lib/perms.js";
import { store } from "../lib/state.js";
import { emptyState, errorPanel } from "../components/states.js";

export function notFoundPage(path, router) {
  return h(
    "div",
    { class: "page" },
    emptyState({
      icon: "search",
      title: "There is no page at " + path,
      body: "The link may be old, or the page may have moved.",
      action: { label: "Go to Home", href: router.href("/") },
      secondary: { label: "Search events", href: router.href("/search") },
    }),
  );
}

export function forbiddenPage(route, router) {
  const roles = roleNames(store.get("me"));
  return h(
    "div",
    { class: "page" },
    h("div", { class: "page-head" }, h("h1", null, route.title)),
    errorPanel({
      what: "Your role cannot open " + route.title,
      why: "This page needs one of: " + route.permissions.join(", ") + ". Your roles (" + roles + ") include none of them.",
      fix: "Ask an administrator to add a role with that permission under Settings, Users and roles.",
      action: { label: "Go to Home", href: router.href("/") },
    }),
  );
}

export function crashedPage(route, error) {
  const offline = error && /Failed to fetch dynamically imported module|Importing a module script failed/i.test(String(error.message));
  return h(
    "div",
    { class: "page" },
    h("div", { class: "page-head" }, h("h1", null, route.title)),
    errorPanel({
      what: "Could not open " + route.title,
      why: offline ? "The page's code could not be downloaded." : String((error && error.message) || error),
      fix: offline ? "Check your connection to the Trailgrep server, then reload." : "Reload the page. If it happens again, report it with the text above.",
      onRetry: () => globalThis.window.location.reload(),
    }),
  );
}
