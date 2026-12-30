// Settings, one index: its retention, its legal hold, deleting matching events and
// deleting the index. #/settings/indexes/<name>. Reading needs indexes:read; each
// change names its own permission (docs/site/admin/data-lifecycle.md, "Permissions").

import { h } from "../../lib/dom.js";
import { formatBytes, formatNumber } from "../../lib/format.js";
import { badge, button, confirmByTyping, kvList, notice, toast } from "../../components/index.js";
import { profileInfo } from "../connections/model.js";
import { deletionsBlock } from "./deletions.js";
import { HOLD_ABOUT, holdBadge, holdFacts, placeHoldDialog, releaseHoldDialog, showingHold } from "./hold.js";
import { loader, sectionTitle, settingsPage } from "./layout.js";
import { holdOf, when } from "./lifecycle_model.js";
import { notesOf, retentionDialog, retentionFacts } from "./retention.js";

const lacks = (permission, what) => h("p", { class: "muted small" }, what + " needs the permission " + permission + ".");

export function render(ctx) {
  const name = ctx.params.name;
  const write = ctx.can("settings:write");
  const hold = ctx.can("indexes:hold");
  let view = null;
  // What the server said about the last change here, until the page is left.
  let notes = [];

  const changed = (answer) => {
    notes = notesOf(answer);
    view.reload();
  };

  function remove(index) {
    confirmByTyping({
      title: "Delete the index " + index.name,
      body: "This deletes its " + formatNumber(index.events || 0) + " events for good. Connections that write to it will fail until they are pointed elsewhere. Type the index name to confirm.",
      expected: index.name,
      actionLabel: "Delete",
      onConfirm: async () => {
        await showingHold(ctx.api.deleteIndex(index.name));
        toast("Deleted the index " + index.name);
        ctx.navigate("/settings/indexes");
      },
    });
  }

  function draw(index) {
    const held = holdOf(index);
    const span = index.earliest_at ? when(index.earliest_at) + " to " + when(index.latest_at) : "Empty";
    return h(
      "div",
      { class: "stack-lg stack", "data-index": index.name },
      h("div", { class: "row-wrap" }, index.builtin ? badge("System", { tone: "neutral" }) : null, holdBadge(index), badge(profileInfo(index.profile).label, { tone: index.profile === "full" ? "neutral" : "info", title: profileInfo(index.profile).gives_up })),
      notes.length ? notice("Saved, and not in force yet. " + notes.join(" "), { tone: "warn" }) : null,
      kvList([
        { key: "Events", value: formatNumber(index.events || 0) },
        { key: "Size", value: index.size_bytes === null || index.size_bytes === undefined ? "Not reported" : formatBytes(index.size_bytes) },
        { key: "Covers", value: span },
        { key: "Sources", value: (index.sources || []).join(", ") },
        { key: "Description", value: index.description },
      ]),
      h(
        "section",
        { class: "stack", "data-part": "retention" },
        sectionTitle("Retention"),
        h("p", { class: "muted" }, "The search engine removes events older than the period, once a day. An event can stay somewhat longer than the period, and never shorter."),
        retentionFacts(index),
        index.builtin ? null : write ? h("div", null, button({ label: "Change retention", onClick: () => retentionDialog(ctx, index, changed) })) : lacks("settings:write", "Changing retention"),
      ),
      h(
        "section",
        { class: "stack", "data-part": "hold" },
        sectionTitle("Legal hold"),
        held.on ? notice("On legal hold. " + HOLD_ABOUT, { tone: "warn" }) : h("p", { class: "muted" }, "Not on legal hold. Place one when a litigation notice, a regulator or an investigation requires data to be kept. " + HOLD_ABOUT),
        held.on ? holdFacts(held) : null,
        hold
          ? h("div", null, held.on ? button({ label: "Release the hold", variant: "danger", onClick: () => releaseHoldDialog(ctx, index, changed) }) : button({ label: "Place a legal hold", onClick: () => placeHoldDialog(ctx, index, changed) }))
          : lacks("indexes:hold", held.on ? "Releasing the hold" : "Placing a legal hold"),
      ),
      deletionsBlock(ctx, index),
      index.builtin
        ? null
        : h(
            "section",
            { class: "stack", "data-part": "delete" },
            sectionTitle("Delete the index"),
            h("p", { class: "muted" }, held.on ? "The index cannot be deleted while it is on legal hold." : "Removes the index and every event in it. This cannot be undone."),
            held.on ? null : write ? h("div", null, button({ label: "Delete the index", variant: "danger", onClick: () => remove(index) })) : lacks("settings:write", "Deleting an index"),
          ),
    );
  }

  const actions = [button({ label: "All indexes", icon: "chevron-left", href: ctx.href("/settings/indexes") })];
  if (ctx.can("query:run")) actions.push(button({ label: "Search this index", icon: "search", href: ctx.href("/search", { q: "_index=" + name }) }));
  return settingsPage(ctx, "indexes", { title: name, lead: "Retention, legal hold and deleting events of this index.", actions }, () => {
    view = loader({ what: "Could not load the index " + name, noun: "this index", load: () => ctx.api.getIndex(name), draw });
    return view;
  });
}
