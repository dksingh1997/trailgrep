// The source catalog (docs/spec/product.md section 5.1): every source type the server
// lists, searchable, grouped by category, each card saying how it connects and whether
// it is connected already.

import { h, replace } from "../../lib/dom.js";
import { badge, button, emptyState, input, segmented } from "../../components/index.js";
import { METHODS, defaultMethod, groupSources, methodDetail, searchSources, sourceConnections, sourceMethods, noun } from "./model.js";
import { methodBadge, statusOf } from "./ui.js";

const METHOD_FILTERS = [{ value: "", label: "All" }].concat(Object.keys(METHODS).map((id) => ({ value: id, label: METHODS[id].label })));

function minutes(source) {
  const detail = methodDetail(source, defaultMethod(source));
  const n = (detail && detail.setup_minutes) || source.setup_minutes;
  return n ? "About " + n + " " + noun(n, "minute", "minutes") : null;
}

export function sourceCard(source, ctx) {
  const connections = sourceConnections(source);
  const canWrite = ctx.can("connections:write");
  const methods = sourceMethods(source);
  return h(
    "li",
    { class: "conn-card card" + (connections.length ? " is-connected" : ""), "data-source": source.id },
    h(
      "div",
      { class: "conn-card-head" },
      h("h3", { class: "conn-card-name" }, source.name),
      source.beta ? badge("Beta", { tone: "info", title: "Works, and may still change" }) : null,
    ),
    h("p", { class: "conn-card-vendor muted small" }, source.vendor || ""),
    h("div", { class: "conn-card-methods row-wrap" }, methods.map(methodBadge), minutes(source) ? h("span", { class: "muted xsmall" }, minutes(source)) : null),
    connections.length
      ? h(
          "ul",
          { class: "conn-card-connected", "aria-label": "Connected as" },
          connections.slice(0, 3).map((c) => h("li", { class: "row" }, statusOf(c.state === "paused" ? "paused" : c.status), h("a", { href: ctx.href("/connections/" + encodeURIComponent(c.id)), class: "truncate" }, c.name))),
          connections.length > 3 ? h("li", { class: "muted xsmall" }, "and " + (connections.length - 3) + " more") : null,
        )
      : h("p", { class: "conn-card-none muted xsmall" }, "Not connected"),
    canWrite
      ? h(
          "div",
          { class: "conn-card-actions" },
          button({
            label: connections.length ? "Connect another" : "Connect",
            ariaLabel: (connections.length ? "Connect another " : "Connect ") + source.name,
            size: "sm",
            variant: connections.length ? "secondary" : "primary",
            href: ctx.href("/connections/new", { source: source.id, step: "choose" }),
          }),
        )
      : null,
  );
}

// catalog({items, ctx, query: {q, method}, onQuery(patch)}) -> element with update(query)
export function catalog(opts) {
  const { ctx } = opts;
  let query = { q: opts.query.q || "", method: opts.query.method || "" };
  const count = h("p", { class: "conn-catalog-count muted small", role: "status" });
  const groups = h("div", { class: "conn-catalog-groups" });
  const search = input({
    label: "Search sources",
    name: "q",
    type: "search",
    value: query.q,
    placeholder: "CloudTrail, Okta, firewall, bucket\u2026",
    autocomplete: "off",
    onInput: (value) => {
      query.q = value;
      draw();
      opts.onQuery({ q: value || null });
    },
  });
  const how = segmented({
    label: "How it connects",
    value: query.method,
    options: METHOD_FILTERS,
    onChange: (value) => {
      query.method = value;
      draw();
      opts.onQuery({ method: value || null });
    },
  });

  function draw() {
    const found = searchSources(opts.items, query.q);
    const grouped = groupSources(found, query.method || null);
    const shown = grouped.reduce((n, g) => n + g.items.length, 0);
    const connected = (opts.items || []).filter((item) => sourceConnections(item).length).length;
    count.textContent = shown + " of " + opts.items.length + " " + noun(opts.items.length, "source", "sources") + ", " + connected + " connected";
    if (!shown) {
      replace(
        groups,
        emptyState({
          title: "No source matches " + (query.q ? "\u201c" + query.q + "\u201d" : "this filter"),
          body: "Any JSON, CSV, syslog, CEF or key=value log can be connected as a custom source, from a bucket or pushed over HTTP.",
          action: ctx.can("connections:write") ? { label: "Connect a custom source", href: ctx.href("/connections/new", { source: "custom:json", step: "choose" }) } : null,
          secondary: { label: "Clear the search", onClick: () => reset() },
          note: ctx.can("connections:write") ? null : "Your role can view connections and cannot add one.",
        }),
      );
      return;
    }
    replace(
      groups,
      grouped.map((group) =>
        h(
          "section",
          { class: "conn-group", "data-category": group.id, "aria-labelledby": "conn-group-" + group.id },
          h("h2", { class: "conn-group-title", id: "conn-group-" + group.id }, group.label, h("span", { class: "muted small" }, " " + group.items.length)),
          h("ul", { class: "conn-cards" }, group.items.map((item) => sourceCard(item, ctx))),
        ),
      ),
    );
  }

  function reset() {
    query = { q: "", method: "" };
    search.setValue("");
    how.setValue("");
    draw();
    opts.onQuery({ q: null, method: null });
    search.control.focus();
  }

  const el = h("div", { class: "conn-catalog" }, h("div", { class: "conn-catalog-bar row-wrap" }, h("div", { class: "conn-catalog-search grow" }, search), how), count, groups);
  el.update = (next) => {
    const q = next.q || "";
    const method = next.method || "";
    if (q === query.q && method === query.method) return;
    query = { q, method };
    if (search.getValue() !== q) search.setValue(q);
    how.setValue(method);
    draw();
  };
  draw();
  return el;
}
