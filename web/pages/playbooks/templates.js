// Playbooks that ship as starting points (GET /v1/playbooks/templates): "Contain a
// compromised host", "Block an attacking address". A template is not a playbook: nothing
// runs until someone creates a playbook from it.
//
// "Use this template" opens the editor filled in with the template's `playbook`. The
// person changes the settings the template lists under `fill_in` to their own and
// chooses Create, which sends POST /v1/playbooks. The template's playbook says
// `enabled: false`, so what is created is a draft: it cannot run until it is enabled.
//
// Reading templates needs settings:read or alerts:write, like the playbooks themselves;
// creating a playbook from one needs settings:write.

import { h } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { badge, button, emptyState, kvList, notice } from "../../components/index.js";
import { listWords, loadFailure, section, stateSlot } from "../alerts/kit.js";
import { riskBadge } from "./parts.js";

const WORDS = (name) => String(name || "").replace(/_/g, " ");
const stepsOf = (template) => (template && template.playbook && template.playbook.steps) || [];

export function templateHref(ctx, id) {
  return ctx.href("/alerts/playbooks/new", { template: id });
}

// "3 settings: cloud, client id and client secret", or "" when there is nothing to fill in.
function fillInText(template) {
  const names = ((template && template.fill_in) || []).map((item) => WORDS(item && item.setting)).filter(Boolean);
  return names.length ? plural(names.length, "setting", "settings") + ": " + listWords(names) : "";
}

// What the template says beside its steps, as a list; null when it says nothing.
function facts(template, more) {
  const items = [template.for_alerts ? { key: "Made for", value: template.for_alerts } : null, template.undo ? { key: "To undo it", value: template.undo } : null].concat(more || []).filter(Boolean);
  return items.length ? kvList(items, { compact: true }) : null;
}

function card(ctx, template, canWrite) {
  const steps = stepsOf(template);
  const high = steps.some((step) => step.risk === "high");
  return h(
    "li",
    { class: "playbooks-template" },
    h(
      "div",
      { class: "playbooks-step-head" },
      h("h3", { class: "playbooks-step-title" }, template.name),
      badge(plural(steps.length, "step", "steps")),
      high ? riskBadge("high") : null,
      template.requires_approval ? badge("Needs approval", { tone: "warn" }) : null,
    ),
    template.description ? h("p", null, template.description) : null,
    steps.length
      ? h(
          "ol",
          { class: "playbooks-template-steps" },
          steps.map((step) => h("li", null, step.name || step.label || step.action, step.name && step.label ? h("span", { class: "muted" }, " \u00b7 " + step.label) : null)),
        )
      : null,
    facts(template, [fillInText(template) ? { key: "You fill in", value: fillInText(template) } : null]),
    canWrite ? h("div", { class: "playbooks-template-actions" }, button({ label: "Use this template", size: "sm", ariaLabel: "Use the template " + template.name, href: templateHref(ctx, template.id) })) : null,
  );
}

// templateGallery(ctx) -> the block of the Playbooks page. It reads the templates by
// itself and fails by itself: the list of playbooks does not wait for it.
export function templateGallery(ctx) {
  const canWrite = ctx.can("settings:write");
  const slot = stateSlot({ class: "playbooks-templates-slot", skeleton: { kind: "text", lines: 3 } });
  const el = section("Templates", slot, { class: "playbooks-templates", meta: "Starting points that ship with Trailgrep" });

  async function load() {
    slot.loading();
    try {
      const page = await ctx.api.listPlaybookTemplates(undefined, { cancelKey: "playbook-templates" });
      const items = (page && page.items) || [];
      if (!items.length) {
        slot.show(
          emptyState({
            compact: true,
            title: "No templates",
            body: "A template is a playbook that ships with Trailgrep as a starting point. This server has none.",
            action: canWrite ? { label: "New playbook", href: ctx.href("/alerts/playbooks/new") } : null,
            note: canWrite ? null : "Creating playbooks needs the permission settings:write.",
          }),
        );
        return;
      }
      slot.show(
        h("p", { class: "muted" }, canWrite ? "A template opens in the editor, filled in. Nothing is saved or run until you create the playbook, and it is created disabled." : "Creating a playbook from a template needs the permission settings:write. Your role does not include it."),
        h("ul", { class: "playbooks-template-list" }, items.map((template) => card(ctx, template, canWrite))),
      );
    } catch (err) {
      if (err.cancelled) return;
      slot.fail(loadFailure(ctx, { error: err, what: "Could not load the templates", forbidden: "see playbook templates", needs: ["settings:read", "alerts:write"], onRetry: load }));
    }
  }

  load();
  el.destroy = () => ctx.api.cancel("playbook-templates");
  return el;
}

// What the editor says above a playbook that was filled in from a template: where it
// came from, what is still to change (by step and setting, as the template lists it),
// which alerts it is made for and how its change is taken back.
export function templateNotice(template) {
  const steps = stepsOf(template);
  const numberOf = (id) => steps.findIndex((step) => step.id === id) + 1;
  const todo = ((template && template.fill_in) || []).filter((item) => item && item.setting);
  return section(
    "From the template " + template.name,
    [
      notice("Nothing is saved until you choose Create playbook. It is created disabled, so nothing runs until you enable it; a dry run works before that.", { tone: "info" }),
      todo.length
        ? h(
            "div",
            { class: "playbooks-template-todo" },
            h("p", null, "Change these settings to your own. Each is marked in its step below."),
            h(
              "ul",
              null,
              todo.map((item) => h("li", null, h("strong", null, (numberOf(item.step) ? "Step " + numberOf(item.step) + ", " : "") + WORDS(item.setting)), item.why ? ": " + item.why : "")),
            ),
          )
        : null,
      facts(template),
    ],
    { class: "playbooks-template-from" },
  );
}
