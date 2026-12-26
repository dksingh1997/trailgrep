// #/settings: the sections this caller may open, grouped by what they are about, each
// with one line about it. A caller with exactly one goes straight there.

import { h } from "../../lib/dom.js";
import { emptyState } from "../../components/index.js";
import { GROUPS, visibleSections } from "./layout.js";

export function render(ctx) {
  const shown = visibleSections(ctx.can);
  if (shown.length === 1) ctx.replace(shown[0].path);
  const card = (section) => h("li", null, h("a", { class: "card card-pad settings-card", href: ctx.href(section.path), "data-section": section.id }, h("span", { class: "strong" }, section.label), h("span", { class: "muted small" }, section.about)));
  const groups = GROUPS.map((group) => ({ group, sections: shown.filter((section) => section.group === group.id) })).filter((entry) => entry.sections.length);
  return h(
    "div",
    { class: "page settings-home" },
    h("header", { class: "page-head" }, h("div", { class: "grow" }, h("h1", null, "Settings"), h("p", { class: "muted" }, "Access, data, alert destinations and the health of the system."))),
    shown.length
      ? groups.map((entry) =>
          h(
            "section",
            { class: "settings-group", "aria-labelledby": "settings-group-" + entry.group.id, "data-group": entry.group.id },
            h("h2", { class: "settings-group-title", id: "settings-group-" + entry.group.id }, entry.group.label),
            h("ul", { class: "settings-cards" }, entry.sections.map(card)),
          ),
        )
      : h("div", { "data-state": "forbidden" }, emptyState({ icon: "key", title: "Your role cannot open any settings", note: "An administrator can change what your role allows under Settings, Roles." })),
  );
}
