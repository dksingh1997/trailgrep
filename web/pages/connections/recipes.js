// "Bring it with an open-source collector": for the chosen source type, the ways to
// bring it in without an integration of Trailgrep's own. The vendor's own delivery and
// open-source collectors come first, the built-in collector is the listed fallback. The
// recipes and their configurations are the server's (GET /v1/sources/{id}/recipes);
// nothing here knows a tool's configuration.

import { h, replace } from "../../lib/dom.js";
import { badge, codeBlock, notice, skeleton } from "../../components/index.js";
import { METHODS } from "./model.js";
import { fillSnippet, leftToFill } from "./intake_model.js";

export const HEADING = "Bring it with an open-source collector";

const KIND_WORDS = Object.freeze({ collector: "Open source", vendor: "Nothing to run", built_in: "Built in" });

// Text of the server without the code marks a page does not render.
export function plain(text) {
  return String(text === null || text === undefined ? "" : text).replace(/`/g, "");
}

// The recommended recipe first, then the ones that work today, then the ones that wait
// for the source type. Within a group the server's order stays.
export function orderRecipes(items) {
  const rank = (recipe) => (recipe.recommended ? 0 : recipe.available === false ? 2 : 1);
  return (items || [])
    .map((recipe, index) => ({ recipe, index }))
    .sort((a, b) => rank(a.recipe) - rank(b.recipe) || a.index - b.index)
    .map((entry) => entry.recipe);
}

// What this wizard does for the person: the connection in Trailgrep.
function connectStep(recipe, sourceName) {
  const way = METHODS[recipe.lands_on] ? METHODS[recipe.lands_on].label : String(recipe.lands_on || "");
  if (recipe.lands_on === "push") return "Connect " + sourceName + " here by " + way + ". The token is shown once, when the connection is made; it goes where the configuration says <token>.";
  if (recipe.lands_on === "s3") return "Connect " + sourceName + " here as a " + way.toLowerCase() + ", with the bucket and the prefix the files are written to.";
  return "Connect " + sourceName + " here by " + way + ".";
}

// The steps of a recipe as a person follows them on this page: what to do outside
// Trailgrep, and the connection this wizard makes. The server's steps that are API
// calls are left out; the wizard makes those calls.
export function recipeSteps(recipe, sourceName) {
  const outside = (recipe.steps || []).filter((step) => !/\/v1\//.test(step)).map(plain);
  const ours = connectStep(recipe, sourceName || "this source");
  return recipe.lands_on === "push" ? [ours].concat(outside) : outside.concat([ours]);
}

// Only a collector's configuration is something to paste. A vendor's delivery and the
// built-in collector are set up with the fields of this wizard.
export function hasConfiguration(recipe) {
  return recipe.kind === "collector" && Boolean(recipe.text);
}

function docsLink(recipe) {
  const url = String(recipe.docs_url || "");
  if (!/^https:\/\//.test(url)) return null;
  return h("a", { class: "small", href: url, target: "_blank", rel: "noopener noreferrer" }, (recipe.tool_name || "The tool") + " documentation");
}

// recipeCard(recipe, {sourceName, known: {host, receiverId, token}})
export function recipeCard(recipe, opts) {
  const o = opts || {};
  const text = fillSnippet(recipe.text, o.known);
  const left = hasConfiguration(recipe) ? leftToFill(text) : [];
  const waits = recipe.available === false;
  return h(
    "section",
    { class: "conn-recipe stack" + (recipe.recommended ? " is-recommended" : ""), "data-recipe": recipe.id, "data-tool": recipe.tool, "aria-label": plain(recipe.title) },
    h(
      "div",
      { class: "row-wrap conn-recipe-head" },
      h("h4", null, plain(recipe.title)),
      recipe.recommended ? badge("Recommended", { tone: "ok" }) : null,
      badge(KIND_WORDS[recipe.kind] || recipe.kind, { tone: recipe.kind === "built_in" ? "neutral" : "info" }),
      waits ? badge("Not yet", { tone: "warn" }) : null,
    ),
    h("p", { class: "muted small" }, [recipe.tool_name, "Licence: " + recipe.licence, "Arrives as: " + plain(recipe.route)].filter(Boolean).join(" \u00b7 ")),
    waits ? notice(plain(recipe.unavailable_reason) || "This source type does not accept this way of connecting yet.", { tone: "warn" }) : null,
    h("ol", { class: "conn-needs conn-recipe-steps" }, recipeSteps(recipe, o.sourceName).map((step) => h("li", null, step))),
    hasConfiguration(recipe) ? codeBlock(text, { label: (recipe.tool_name || "Configuration") + " configuration", wrap: false, maxHeight: 360 }) : null,
    left.length ? h("div", { class: "conn-left" }, h("p", { class: "small strong" }, "Still to fill in"), left.map((line) => h("p", { class: "muted small" }, line))) : null,
    recipe.note ? h("p", { class: "muted small" }, plain(recipe.note)) : null,
    docsLink(recipe),
  );
}

// recipesSection(ctx, source, {known}) -> the section for one source type. It loads by
// itself; a failure says so in one quiet line and never blocks the step it sits in.
export function recipesSection(ctx, source, opts) {
  const o = opts || {};
  const body = h("div", { class: "conn-recipes-body stack", "aria-busy": "true" }, skeleton({ lines: 3 }));
  const el = h(
    "section",
    { class: "conn-recipes stack", "aria-labelledby": "conn-recipes-title" },
    h("h3", { id: "conn-recipes-title" }, HEADING),
    h("p", { class: "muted small" }, "Trailgrep takes the protocols open-source collectors already speak, and reads buckets. The recommended way is first; the built-in collector, where there is one, is the fallback."),
    body,
  );
  Promise.resolve()
    .then(() => ctx.api.listSourceRecipes(source.id))
    .then((reply) => {
      const items = orderRecipes((reply && reply.items) || []);
      body.setAttribute("aria-busy", "false");
      if (!items.length) {
        replace(body, h("p", { class: "muted" }, "No recipe is known for " + source.name + " yet."));
        return;
      }
      const card = (recipe) => recipeCard(recipe, { sourceName: source.name, known: o.known });
      const others = items.slice(1);
      replace(
        body,
        card(items[0]),
        others.length ? h("details", { class: "conn-recipes-more" }, h("summary", null, others.length === 1 ? "1 other way" : others.length + " other ways"), h("div", { class: "stack" }, others.map(card))) : null,
      );
    })
    .catch((err) => {
      if (err && err.cancelled) return;
      body.setAttribute("aria-busy", "false");
      replace(body, h("p", { class: "muted small", "data-state": "failed" }, "The collector recipes could not be loaded" + (err && err.message && err.code !== "no_fake" ? ": " + err.message : ".") + " The ways to connect above still work."));
    });
  return el;
}
