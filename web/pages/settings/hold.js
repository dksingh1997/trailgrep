// Legal hold on an index: the badge, the facts of a hold, placing and releasing one, and
// the hold shown in the 409 `legal_hold` a delete answers while it is on.
// POST and DELETE /v1/indexes/{name}/legal-hold need the permission indexes:hold.

import { h } from "../../lib/dom.js";
import { badge, form, input, kvList, modal, notice, textarea, toast } from "../../components/index.js";
import { retentionLabel } from "../connections/model.js";
import { withField } from "./layout.js";
import { holdOf, holdOfError, holdWords, when } from "./lifecycle_model.js";

export const HOLD_ABOUT = "Nothing in the index is removed until someone releases the hold: the search engine keeps every event, the index and its events cannot be deleted, and a new retention period is saved but not applied.";

export function holdBadge(index) {
  const hold = holdOf(index);
  return hold.on ? badge("On legal hold", { tone: "warn", title: "Nothing is deleted while the hold is on. " + holdWords(hold) }) : null;
}

export function holdFacts(hold) {
  return kvList(
    [
      { key: "Reason", value: hold.reason },
      { key: "Reference", value: hold.reference },
      { key: "Placed by", value: hold.by },
      { key: "Since", value: hold.at ? when(hold.at) : null },
      { key: "To be reviewed on", value: hold.until ? when(hold.until) : "No review date" },
    ],
    { compact: true },
  );
}

// A refusal because of a hold, with the hold: who placed it, when and why.
export function holdRefusal(err) {
  const hold = holdOfError(err);
  if (!hold) return null;
  return h("div", { class: "stack lifecycle-refusal", "data-refusal": "legal_hold" }, notice(err.message, { tone: "danger" }), holdFacts(hold));
}

// For a dialog that prints an error itself: the hold goes where the fix is printed.
export async function showingHold(promise) {
  try {
    return await promise;
  } catch (err) {
    const hold = holdOfError(err);
    if (hold) err.details = Object.assign({}, err.details, { fix: holdWords(hold) + " Release the hold first if it no longer applies." });
    throw err;
  }
}

// A date from a date box, as the start of that day in UTC.
function reviewDate(text) {
  return /^\d{4}-\d{2}-\d{2}$/.test(text) ? text + "T00:00:00Z" : null;
}

export function placeHoldDialog(ctx, index, done) {
  const reason = textarea({ label: "Reason", name: "reason", rows: 2, required: true, hint: "Why the data must be kept, in a sentence. It is written to the audit log and shown to everyone who can see the index." });
  reason.control.setAttribute("maxlength", "500");
  const reference = input({ label: "Reference (optional)", name: "reference", hint: "A case or matter number.", maxLength: 200 });
  const until = input({ label: "Review on (optional)", name: "until", type: "date", hint: "A reminder only. The hold does not end on that date: it stays until someone releases it." });
  const dialog = modal({
    title: "Place a legal hold on " + index.name,
    initialFocus: reason.control,
    body: form({
      fields: [h("p", { class: "muted" }, HOLD_ABOUT), reason, reference, until],
      submitLabel: "Place legal hold",
      failLabel: "Could not place the legal hold",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      validate: (values) => {
        if (!values.reason.trim()) return { reason: "Say why the data must be kept." };
        if (values.until && !(Date.parse(reviewDate(values.until)) > Date.now())) return { until: "Choose a date in the future, or leave it empty." };
        return null;
      },
      onSubmit: async (values) => {
        const body = { reason: values.reason.trim() };
        if (values.reference.trim()) body.reference = values.reference.trim();
        if (values.until) body.until = reviewDate(values.until);
        const answer = await withField(ctx.api.placeIndexHold(index.name, body));
        dialog.close();
        toast(index.name + " is on legal hold");
        done(answer);
      },
    }),
  });
  return dialog;
}

export function releaseHoldDialog(ctx, index, done) {
  const hold = holdOf(index);
  const days = index.retention_days;
  const after = days === null || days === undefined ? "The index has no retention period, so every event stays." : "The retention period of the index, " + retentionLabel(days) + ", goes back to the search engine, which then removes what is older. That cannot be undone.";
  const reason = textarea({ label: "Reason", name: "reason", rows: 2, required: true, hint: "Why the hold no longer applies. It is written to the audit log." });
  reason.control.setAttribute("maxlength", "500");
  const dialog = modal({
    title: "Release the legal hold on " + index.name,
    initialFocus: reason.control,
    body: form({
      fields: [h("p", null, "From then on the index and its events can be deleted again. " + after), holdFacts(hold), reason],
      submitLabel: "Release the hold",
      danger: true,
      failLabel: "Could not release the legal hold",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      validate: (values) => (values.reason.trim() ? null : { reason: "Say why the hold no longer applies." }),
      onSubmit: async (values) => {
        const answer = await withField(ctx.api.releaseIndexHold(index.name, { reason: values.reason.trim() }));
        dialog.close();
        toast("Released the legal hold on " + index.name);
        done(answer);
      },
    }),
  });
  return dialog;
}
