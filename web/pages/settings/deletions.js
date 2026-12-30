// Delete the events of one index that match a filter, and the deletions made so far.
// Two steps: a preview (`dry_run`) that counts and shows, then the deletion, which
// repeats that count. POST /v1/indexes/{name}/deletions: a preview needs settings:write
// or events:delete, a deletion events:delete. GET the same path needs indexes:read.

import { h, replace } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, codeBlock, emptyState, errorPanel, form, input, kvList, notice, textarea, toast } from "../../components/index.js";
import { listWords } from "../alerts/kit.js";
import { holdRefusal } from "./hold.js";
import { loader, sectionTitle } from "./layout.js";
import { deletionBody, deletionField, deletionState, holdOf, rangeWords, when } from "./lifecycle_model.js";

export const DELETION_ABOUT = "Matching events are hidden from searches at once. The search engine removes the data later, once the index files that hold them have settled, which can take up to two days.";

// Copies in alerts, detection records and cases are counted, never removed.
export function copiesWords(copies) {
  const c = copies || {};
  const found = [[c.alerts, "alert"], [c.detections, "detection record"], [c.cases, "case"]].filter(([n]) => Number(n) > 0);
  const total = found.reduce((sum, [n]) => sum + Number(n), 0);
  const said = found.length
    ? listWords(found.map(([n, word]) => plural(n, word))) + (total === 1 ? " holds" : " hold") + " a copy of one of these events. A deletion does not remove those copies: open them and decide what to do."
    : "No alert, detection record or case holds a copy of these events.";
  return said + (c.complete === false ? " Only " + plural(c.events_checked || 0, "event was", "events were") + " compared, so there may be more." : "");
}

function pastItem(item) {
  const state = deletionState(item);
  const progress = item.state === "pending" && item.progress ? " " + formatNumber(item.progress.splits_done) + " of " + formatNumber(item.progress.splits) + " index files done." : "";
  return h(
    "li",
    { class: "card card-pad stack", "data-deletion": item.id, "data-state": item.state },
    h("div", { class: "row-wrap" }, badge(state.label, { tone: state.tone }), h("span", { class: "mono lifecycle-query" }, item.query), h("span", { class: "muted small" }, plural(item.count || 0, "event"))),
    h("p", { class: "muted small" }, state.about + progress),
    kvList(
      [
        { key: "Asked by", value: item.created_by },
        { key: "When", value: when(item.created_at) },
        { key: "Reason", value: item.reason },
        { key: "Time range", value: rangeWords(item) },
        item.applied_at ? { key: "Removed on", value: when(item.applied_at) } : null,
        item.note ? { key: "Note", value: item.note } : null,
      ],
      { compact: true },
    ),
  );
}

// deletionsBlock(ctx, index) -> a section for the index's page.
export function deletionsBlock(ctx, index) {
  const name = index.name;
  const canPreview = ctx.can(["settings:write", "events:delete"]);
  const canDelete = ctx.can("events:delete");
  const held = holdOf(index).on;
  const result = h("div", { class: "stack lifecycle-preview", "aria-live": "polite" });
  let past = null;
  let ask = null;

  const query = textarea({ label: "Filter", name: "query", rows: 2, mono: true, required: true, hint: 'Which events to delete, in the query language: field=value terms, words or quoted phrases, joined with and, or and not. For example user.email="dana@example.com". No _index and no stages.' });
  const start = input({ label: "From (optional)", name: "start", mono: true, placeholder: "-30d", hint: "A time as in a search: -30d or 2026-12-01T00:00:00Z." });
  const end = input({ label: "To (optional)", name: "end", mono: true, placeholder: "now", hint: "Left empty: up to now. Events that arrive later are never deleted." });

  // A refusal goes next to the field it is about; a legal hold is shown with the hold.
  function refuse(err, fields) {
    const hold = holdRefusal(err);
    if (hold) {
      replace(result, hold);
      return true;
    }
    const field = deletionField(err);
    if (field && fields.includes(field)) err.details = Object.assign({}, err.details, { field });
    else if (field && err.details) delete err.details.field;
    return false;
  }

  function confirmStep(preview) {
    const count = Number(preview.count) || 0;
    if (!count) return notice("No event matches, so there is nothing to delete.", { tone: "info" });
    if (!canDelete) return h("p", { class: "muted small" }, "Your role can preview a deletion. Making one needs the permission events:delete.");
    const again = h("div", null);
    const reason = textarea({ label: "Reason", name: "reason", rows: 2, required: true, hint: "Why these events are deleted, in a sentence. It is written to the audit log." });
    reason.control.setAttribute("maxlength", "500");
    const confirm = input({ label: "Type the index name to confirm", name: "confirm", mono: true, required: true, hint: "The name is " + name + "." });
    return form({
      fields: [h("p", { class: "strong" }, "This deletes " + plural(count, "event") + " of " + name + " for good. It cannot be undone."), reason, confirm, again],
      submitLabel: "Delete " + plural(count, "event"),
      danger: true,
      failLabel: "Could not delete the events",
      validate: (values) => {
        if (!values.reason.trim()) return { reason: "Say why these events are deleted." };
        if (values.confirm !== name) return { confirm: "Type the name of the index, " + name + ", to go ahead." };
        return null;
      },
      onSubmit: async (values) => {
        replace(again);
        let made;
        try {
          made = await ctx.api.createIndexDeletion(name, deletionBody(preview, values.reason));
        } catch (err) {
          if (refuse(err, ["reason", "confirm"])) return;
          if (err.code === "confirm_mismatch") replace(again, button({ label: "Preview again", size: "sm", onClick: previewAgain }));
          // About the filter or its time range: the preview no longer holds.
          const field = deletionField(err);
          if (["query", "start", "end"].includes(field)) {
            replace(result);
            ask.setErrors({ [field]: err.message });
            return;
          }
          throw err;
        }
        replace(result);
        query.setValue("");
        toast(plural(made.count === undefined ? count : made.count, "event") + " of " + name + (count === 1 ? " is" : " are") + " hidden from searches now. The search engine removes the data later.");
        past.reload();
      },
    });
  }

  function showPreview(preview) {
    const count = Number(preview.count) || 0;
    const samples = (preview.samples || []).slice(0, 5);
    replace(
      result,
      h("h3", { class: "lifecycle-count" }, plural(count, "event matches", "events match")),
      kvList(
        [
          { key: "Filter", value: preview.query, mono: true },
          { key: "Time range", value: rangeWords(preview) },
          Number(preview.already_pending) > 0 ? { key: "Already hidden", value: plural(preview.already_pending, "more matching event is", "more matching events are") + " hidden by an earlier deletion and not counted again." } : null,
          count ? { key: "Copies elsewhere", value: copiesWords(preview.copies) } : null,
          preview.engine_query ? { key: "Sent to the search engine as", value: preview.engine_query, mono: true } : null,
        ],
        { compact: true },
      ),
      samples.length ? h("div", { class: "stack" }, h("p", { class: "muted small" }, samples.length === count ? "All of them, newest first:" : "The newest " + samples.length + " of them:"), samples.map((event, i) => codeBlock(JSON.stringify(event, null, 1), { label: "Event " + (i + 1) + (event && event._time ? ", " + when(event._time) : ""), copy: false, maxHeight: 132 }))) : null,
      confirmStep(preview),
    );
  }

  async function preview(values) {
    replace(result);
    const body = { query: values.query.trim(), dry_run: true };
    if (values.start.trim()) body.start = values.start.trim();
    if (values.end.trim()) body.end = values.end.trim();
    try {
      showPreview(await ctx.api.createIndexDeletion(name, body));
    } catch (err) {
      if (!refuse(err, ["query", "start", "end"])) throw err;
    }
  }

  // After the count changed between the preview and the deletion: count again.
  async function previewAgain() {
    try {
      await preview(ask.getValues());
    } catch (err) {
      const field = err && err.details && err.details.field;
      if (!field || !ask.setErrors({ [field]: err.message })) replace(result, errorPanel({ what: "Could not preview the deletion", error: err, compact: true }));
    }
  }

  ask = form({
    fields: [query, start, end],
    submitLabel: "Preview",
    failLabel: "Could not preview the deletion",
    validate: (values) => (values.query.trim() ? null : { query: "Write the filter of the events to delete." }),
    onSubmit: preview,
  });

  past = loader({
    what: "Could not load the deletions of " + name,
    noun: "the deletions of this index",
    skeleton: () => h("p", { class: "muted" }, "Reading the deletions\u2026"),
    rows: ["deletion", "deletions"],
    load: (from) => everyPage((...query) => ctx.api.listIndexDeletions(name, ...query), { limit: null, from }),
    draw: (data) => {
      const items = (data && data.items) || [];
      if (!items.length) {
        const can = canPreview && !held && !index.builtin;
        return emptyState({ compact: true, title: "No deletion yet", body: "Use this for a privacy erasure request, or to remove a secret that was logged by mistake. Each deletion is listed here with who asked for it, when and why.", action: can ? { label: "Write a filter", onClick: () => query.control.focus() } : null, note: can ? null : "Nothing was deleted from this index." });
      }
      return h("ul", { class: "settings-list", "aria-label": "Deletions of " + name }, items.map(pastItem));
    },
  });

  let top;
  if (index.builtin) top = notice("Events cannot be deleted from the built-in indexes: they are the record of what happened here.", { tone: "info" });
  else if (held) top = notice("This index is on legal hold, so no event in it can be deleted. Release the hold first if it no longer applies.", { tone: "warn" });
  else if (!canPreview) top = h("p", { class: "muted small" }, "Deleting events needs the permission events:delete.");
  else top = h("div", { class: "stack" }, ask, result);

  const el = h("section", { class: "stack lifecycle-deletions" }, sectionTitle("Delete matching events"), h("p", { class: "muted" }, DELETION_ABOUT), top, index.builtin ? null : h("h3", null, "Deletions so far"), index.builtin ? null : past);
  el.reload = () => past.reload();
  return el;
}
