// The setup flow (docs/spec/product.md section 5.2): choose a source, give access,
// discover, preview, choose the index and profile, optional backfill, review and create.
// A push source is done in four steps: choose it, say how it will be sent, choose the
// index, create; the endpoint, its token and the first event come right after.
// The step and the source are in the URL (#/connections/new?source=..&method=..&step=..),
// so Back, a reload and a shared link all land on the same step. What was typed lives
// in this page and, without its secrets, in sessionStorage.

import { h, replace } from "../../lib/dom.js";
import { badge, button, emptyState, input, notice, skeleton, stepper } from "../../components/index.js";
import { METHODS, defaultMethod, methodDetail, newDraft, persistableDraft, searchSources, sourceConnections, sourceMethods, stepsFor, noun } from "./model.js";
import { loader, methodBadge, pageHead } from "./ui.js";
import { accessStep } from "./setup_access.js";
import { discoverStep, previewStep } from "./setup_data.js";
import { backfillStep, indexStep, reviewStep } from "./setup_finish.js";
import { createdPanel, sendStep } from "./setup_send.js";
import { recipesSection } from "./recipes.js";
import { pageHost } from "./intake_model.js";

const STORE_KEY = "trailgrep.connections.setup";

function readStored() {
  try {
    const raw = globalThis.sessionStorage ? globalThis.sessionStorage.getItem(STORE_KEY) : null;
    const value = raw ? JSON.parse(raw) : null;
    return value && typeof value === "object" && value.draft ? value : null;
  } catch (err) {
    return null;
  }
}

function writeStored(value) {
  try {
    if (!globalThis.sessionStorage) return;
    if (value) globalThis.sessionStorage.setItem(STORE_KEY, JSON.stringify(value));
    else globalThis.sessionStorage.removeItem(STORE_KEY);
  } catch (err) {
    // Storage can be full or switched off; the flow still works for this page view.
  }
}

// The Choose step without a source yet: a search box and the matching sources.
function picker(flow) {
  const list = h("ul", { class: "conn-pick-list", "aria-label": "Sources" });
  const count = h("p", { class: "muted small", role: "status" });
  function draw(text) {
    const found = searchSources(flow.sources, text);
    count.textContent = found.length + " " + noun(found.length, "source", "sources");
    replace(
      list,
      found.length
        ? found.map((source) =>
            h(
              "li",
              null,
              h(
                "a",
                { class: "conn-pick", href: flow.ctx.href("/connections/new", { source: source.id, step: "choose" }), "data-source": source.id },
                h("span", { class: "strong" }, source.name),
                h("span", { class: "muted small" }, " " + (source.vendor || "")),
                h("span", { class: "conn-pick-methods" }, sourceMethods(source).map(methodBadge), sourceConnections(source).length ? badge("Connected", { tone: "ok" }) : null),
              ),
            ),
          )
        : h("li", null, emptyState({ compact: true, title: "No source matches", body: "Any JSON, CSV or text log can be connected as a custom source.", action: { label: "Use a custom JSON source", href: flow.ctx.href("/connections/new", { source: "custom:json", step: "choose" }) } })),
    );
  }
  const search = input({ label: "Which source do you want to connect?", name: "q", type: "search", placeholder: "CloudTrail, Okta, GitHub, a bucket of JSON\u2026", autocomplete: "off", onInput: draw });
  draw("");
  return h("div", { class: "conn-step-body stack" }, search, count, list);
}

// The Choose step with a source: what it is, the ways to connect it, what is needed.
function chooseStep(flow) {
  if (!flow.source) return picker(flow);
  const { source, draft } = flow;
  const methods = sourceMethods(source);
  const group = h("div", { class: "conn-methods", role: "radiogroup", "aria-label": "How to connect " + source.name });
  const facts = h("div", { class: "conn-method-facts" });
  function drawFacts() {
    const detail = methodDetail(source, draft.method) || {};
    const needs = detail.permissions || source.permissions || [];
    replace(
      facts,
      detail.available === false ? notice(detail.unavailable_reason || "This way of connecting is not available on this deployment.", { tone: "warn" }) : null,
      h("h3", null, "What you will need"),
      needs.length ? h("ul", { class: "conn-needs" }, needs.map((line) => h("li", null, line))) : h("p", { class: "muted" }, "Nothing on the sender's side until the connection exists."),
      detail.cost ? h("p", { class: "muted small" }, h("strong", null, "What it costs you: "), detail.cost) : null,
      detail.setup_minutes ? h("p", { class: "muted small" }, "Takes about " + detail.setup_minutes + " " + noun(detail.setup_minutes, "minute", "minutes") + ".") : null,
    );
  }
  function drawMethods() {
    replace(
      group,
      methods.map((id) => {
        const detail = methodDetail(source, id) || {};
        const info = METHODS[id] || { label: id, long: "" };
        const radio = h("input", {
          type: "radio",
          name: "method",
          id: "conn-method-" + id,
          value: id,
          disabled: detail.available === false,
          onChange: () => {
            flow.setMethod(id);
            drawFacts();
          },
        });
        radio.checked = draft.method === id;
        return h("label", { class: "conn-method" + (detail.available === false ? " is-off" : ""), for: "conn-method-" + id }, radio, h("span", { class: "conn-method-text" }, h("span", { class: "strong" }, info.label), h("span", { class: "muted small" }, info.long)));
      }),
    );
  }
  drawMethods();
  drawFacts();
  const connected = sourceConnections(source);
  return h(
    "div",
    { class: "conn-step-body stack" },
    h("div", { class: "row-wrap conn-source-head" }, h("h2", null, source.name), source.beta ? badge("Beta", { tone: "info" }) : null, source.vendor && source.vendor !== source.name ? h("span", { class: "muted" }, source.vendor) : null, h("a", { class: "small conn-source-change", href: flow.ctx.href("/connections/new", { step: "choose" }) }, "Choose a different source")),
    connected.length ? notice(source.name + " is already connected as " + connected.map((c) => c.name).join(", ") + ". You can connect it again, for another account or bucket.", { tone: "info" }) : null,
    h("h3", { id: "conn-how" }, "How do you want to connect it?"),
    group,
    facts,
    collectorRecipes(flow),
  );
}

// The collector recipes of the chosen source: asked for once, kept while the source stays.
function collectorRecipes(flow) {
  if (!flow.recipes || flow.recipes.id !== flow.source.id) flow.recipes = { id: flow.source.id, el: recipesSection(flow.ctx, flow.source, { known: { host: pageHost() } }) };
  return flow.recipes.el;
}

// A push source has nothing to give access to: its second step is how it is sent.
const giveAccess = (flow) => (flow.draft.method === "push" ? sendStep(flow) : accessStep(flow));

const STEPS = { choose: chooseStep, access: giveAccess, discover: discoverStep, preview: previewStep, index: indexStep, backfill: backfillStep, review: reviewStep };

export function render(ctx) {
  const stored = readStored();
  // Everything the steps share. `results` holds what the server answered for each step,
  // so going back and forward does not ask again unless the input changed.
  // `at` is the step being shown; the URL follows it (and leads it on Back or a link).
  const flow = { ctx, sources: [], source: null, draft: newDraft(null, null), results: {}, created: null, at: "choose" };
  const rail = h("div", { class: "conn-rail" });
  const body = h("div", { class: "conn-step card card-pad" });
  const foot = h("div", { class: "conn-step-foot form-actions" });
  let drawnKey = null;

  flow.save = () => {
    const secret = ((methodDetail(flow.source, flow.draft.method) || {}).fields || []).filter((f) => f.secret).map((f) => f.name);
    writeStored(flow.source ? { source: flow.source.id, draft: persistableDraft(flow.draft, secret) } : null);
  };
  flow.forget = () => writeStored(null);
  // Leaving what Create showed: the wait for the first event stops and the token, which
  // was shown once, is taken out of the page.
  flow.leaveCreated = () => {
    if (flow.cleanup) flow.cleanup();
    flow.cleanup = null;
    flow.created = null;
  };
  flow.step = () => {
    const ids = stepsFor(flow.draft.method).map((s) => s.id);
    return flow.source && ids.includes(flow.at) ? flow.at : "choose";
  };
  flow.go = (step) => {
    flow.at = step;
    flow.save();
    flow.ctx.setQuery({ step, method: flow.draft.method }, { push: true });
    draw();
  };
  flow.next = () => {
    const ids = stepsFor(flow.draft.method).map((s) => s.id);
    const at = ids.indexOf(flow.step());
    if (at < ids.length - 1) flow.go(ids[at + 1]);
  };
  flow.back = () => {
    const ids = stepsFor(flow.draft.method).map((s) => s.id);
    const at = ids.indexOf(flow.step());
    if (at > 0) flow.go(ids[at - 1]);
  };
  flow.setMethod = (method) => {
    if (flow.draft.method === method) return;
    flow.draft.method = method;
    flow.results = {};
    flow.ctx.setQuery({ method });
    drawnKey = flow.step() + "|" + flow.source.id + "|" + method + "|";
    drawRail();
  };
  // A step sets what its Continue button does: {label, onClick, hidden}.
  flow.setContinue = (opts) => drawFoot(opts);
  flow.redraw = () => draw(true);

  // Read the URL into the flow: at the first draw and whenever the URL changes.
  function sync() {
    const query = flow.ctx.query;
    const id = query.source || null;
    const source = id ? flow.sources.find((s) => s.id === id) || null : null;
    const wanted = source && sourceMethods(source).includes(query.method) ? query.method : null;
    flow.at = query.step || "choose";
    if ((source && source.id) === (flow.source && flow.source.id)) {
      if (wanted && wanted !== flow.draft.method) {
        flow.draft.method = wanted;
        flow.results = {};
      }
      return;
    }
    flow.source = source;
    flow.results = {};
    flow.leaveCreated();
    const method = wanted || defaultMethod(source);
    if (source && stored && stored.source === source.id) flow.draft = Object.assign(newDraft(source, method), stored.draft, { method: wanted || stored.draft.method || method });
    else flow.draft = newDraft(source, method);
  }

  function drawRail() {
    const steps = stepsFor(flow.draft.method);
    replace(rail, stepper({ label: "Setup steps", steps, current: flow.step(), onSelect: (id) => flow.go(id) }));
  }

  function drawFoot(opts) {
    const o = opts || {};
    const step = flow.step();
    const first = step === "choose";
    // As in every form here: the step's own action first, the way out after it.
    replace(
      foot,
      o.hidden || (first && !flow.source) ? null : button({ label: o.label || "Continue", variant: "primary", onClick: o.onClick || (() => flow.next()), disabled: Boolean(o.disabled) }),
      first ? button({ label: "Cancel", href: flow.ctx.href("/connections", { tab: "catalog" }) }) : button({ label: "Back", onClick: () => flow.back() }),
    );
  }

  function draw(force) {
    const key = flow.step() + "|" + (flow.source ? flow.source.id : "") + "|" + flow.draft.method + "|" + (flow.created ? "created" : "");
    if (!force && key === drawnKey) return;
    const moved = drawnKey !== null && key !== drawnKey;
    drawnKey = key;
    if (flow.created) {
      replace(rail);
      replace(foot);
      replace(body, createdPanel(flow));
      return;
    }
    const step = flow.step();
    drawRail();
    drawFoot();
    body.dataset.step = step;
    replace(body, h("h2", { class: "sr-only", tabindex: "-1", id: "conn-step-title" }, "Step: " + stepsFor(flow.draft.method).find((s) => s.id === step).label), STEPS[step](flow));
    if (moved) {
      const title = body.querySelector("#conn-step-title");
      if (title) title.focus();
    }
  }

  const main = ctx.can("connections:write")
    ? loader({
        what: "Could not load the source catalog",
        noun: "the source catalog",
        skeleton: () => skeleton({ lines: 6 }),
        load: () => ctx.api.listSources(),
        draw: (data) => {
          flow.sources = (data && data.items) || [];
          sync();
          draw(true);
          return h("div", { class: "conn-setup" }, rail, body, foot);
        },
      })
    : h(
        "div",
        { "data-state": "forbidden" },
        emptyState({ icon: "key", title: "Your role cannot connect a source", body: "Connecting a source needs the permission connections:write.", action: { label: "See what is connected", href: ctx.href("/connections") } }),
      );

  const el = h("div", { class: "page connections-setup" }, pageHead("Connect a source", "A few steps. Nothing is saved until you choose Create on the last one."), main);
  return {
    el,
    update(next) {
      flow.ctx = next;
      if (!flow.sources.length) return;
      sync();
      draw();
    },
    destroy() {
      if (!flow.created) flow.save();
      flow.leaveCreated();
    },
  };
}
