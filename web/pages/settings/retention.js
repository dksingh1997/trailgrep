// Changing how long an index keeps events. PATCH /v1/indexes/{name} needs
// settings:write. A shorter period, or any period where everything was kept, removes
// events for good: the dialog then says what goes and asks for the index name, which
// the server wants as `confirm` (400 `confirm_required` without it).

import { h, replace } from "../../lib/dom.js";
import { badge, form, input, kvList, modal, notice, select, toast } from "../../components/index.js";
import { RETENTION_CHOICES, profileInfo, retentionLabel } from "../connections/model.js";
import { withField } from "./layout.js";
import { engineWords, holdOf, needsConfirm, removalWords, retentionState } from "./lifecycle_model.js";

const KEEP = RETENTION_CHOICES.map((c) => ({ value: String(c.value), label: c.label })).concat([{ value: "", label: "For ever" }]);

// The value of the select: a number of days, or "" for ever.
const picked = (text) => (/^\d+$/.test(String(text)) ? String(text) : "");
const daysOf = (text) => (picked(text) === "" ? null : Number(text));

// What the server said about a change that the engine has not taken: `notes`.
export function notesOf(answer) {
  return ((answer && answer.notes) || []).map(String).filter(Boolean);
}

// The retention facts of an index: what was asked for, what the engine holds, whether
// the two agree.
export function retentionFacts(index) {
  const state = retentionState(index);
  return kvList([
    { key: "Keep events for", value: index.retention_days === null || index.retention_days === undefined ? "For ever" : retentionLabel(index.retention_days) },
    { key: "The search engine", value: index.retention_engine_days === undefined ? null : engineWords(index) },
    { key: "Applied", value: h("span", { class: "row-wrap", "data-retention": state.id }, badge(state.label, { tone: state.tone }), h("span", { class: "muted small" }, state.detail)) },
  ]);
}

// A badge for a list row when the period asked for is not the one in force.
export function retentionMark(index) {
  const state = retentionState(index);
  return state.id === "pending" || state.id === "held" ? badge(state.id === "held" ? "Suspended" : "Not applied yet", { tone: "warn", title: state.detail }) : null;
}

export function retentionDialog(ctx, index, done) {
  const held = holdOf(index).on;
  const now = index.retention_days === null || index.retention_days === undefined ? "" : String(index.retention_days);
  const choices = KEEP.some((k) => k.value === now) ? KEEP : KEEP.concat([{ value: now, label: retentionLabel(index.retention_days) }]);
  let asking = false;
  const warning = h("div", { class: "stack lifecycle-warning", hidden: true, "aria-live": "polite" });
  const confirm = input({ label: "Type the index name to confirm", name: "confirm", mono: true, hint: "The name is " + index.name + "." });
  confirm.hidden = true;

  // Show or hide the warning and the name box for the period chosen. A period that is
  // left as it is removes nothing new and is not sent.
  function ask(value, forced) {
    const days = daysOf(value);
    asking = Boolean(forced) || (picked(value) !== now && needsConfirm(index, days));
    warning.hidden = !asking;
    confirm.hidden = !asking;
    if (!asking) return confirm.setValue("");
    replace(warning, notice("This removes events for good.", { tone: "warn" }), h("ul", { class: "lifecycle-lines" }, removalWords(index, days).map((line) => h("li", null, line))));
  }

  const keep = select({ label: "Keep events for", name: "retention_days", value: now, options: choices, onChange: (value) => ask(value) });
  const dialog = modal({
    title: "Change " + index.name,
    body: form({
      fields: [
        h("p", { class: "muted" }, "An index keeps its name and its " + profileInfo(index.profile).label.toLowerCase() + " profile for life. Retention and the description can change."),
        held ? notice("This index is on legal hold. A new period is saved, and applied only when the hold is released.", { tone: "warn" }) : null,
        keep,
        warning,
        confirm,
        input({ label: "Description", name: "description", value: index.description || "" }),
      ],
      submitLabel: "Save",
      failLabel: "Could not change the index",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      validate: (values) => (asking && values.confirm !== index.name ? { confirm: "Type the name of the index, " + index.name + ", to go ahead." } : null),
      onSubmit: async (values) => {
        const days = daysOf(values.retention_days);
        const description = values.description.trim() || null;
        const body = {};
        if (picked(values.retention_days) !== now) body.retention_days = days;
        if (description !== (index.description || null)) body.description = description;
        if (!Object.keys(body).length) return dialog.close();
        if (asking && "retention_days" in body) body.confirm = index.name;
        let saved;
        try {
          saved = await withField(ctx.api.updateIndex(index.name, body));
        } catch (err) {
          // The server knows what the engine holds; when it asks for the name and this
          // dialog did not, show the box. Its message lands under it.
          if (err && err.code === "confirm_required") ask(values.retention_days, true);
          throw err;
        }
        dialog.close();
        const notes = notesOf(saved);
        const period = "retention_days" in body ? (days === null ? " It keeps events for ever." : " It keeps events for " + retentionLabel(days) + ".") : "";
        toast(notes.length || saved.applied === false ? "Saved " + index.name + ", but the new period is not applied yet. " + notes.join(" ") : "Saved " + index.name + "." + (saved.applied === true ? period : ""));
        done(saved);
      },
    }),
  });
  return dialog;
}
