// Changes to one alert or to a selection: assign, close with a resolution, add to a
// case. The queue sends PATCH /v1/alerts {ids, ...}; the alert page passes its own
// `send` so the same dialogs change one alert through PATCH /v1/alerts/{id}.

import { h } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { form, input, listCut, modal, select, skeleton, textarea, toast } from "../../components/index.js";
import { act, fieldError, loadFailure, words } from "./kit.js";
import { ALERT_SEVERITIES, RESOLUTIONS, myName } from "./model.js";

function nAlerts(n) {
  return plural(n, "alert", "alerts");
}

// Say what a bulk change did. Alerts the server refused are named with its reason.
export function reportBulk(result, doneWord) {
  const failed = (result && result.failed) || [];
  const updated = result && typeof result.updated === "number" ? result.updated : ((result && result.items) || []).length;
  if (failed.length === 0) {
    toast(doneWord + " " + nAlerts(updated) + ".", { kind: "success" });
    return;
  }
  const first = failed[0];
  toast(doneWord + " " + nAlerts(updated) + ". " + failed.length + " could not be changed: " + (first.error || "the server refused") + (failed.length > 1 ? " (and " + (failed.length - 1) + " more)" : ""), { kind: "error" });
}

// One request for the whole selection, from a button of the bulk bar.
export function bulkChange(ctx, buttonEl, what, ids, change, doneWord) {
  return act(buttonEl, what + " the selected alerts", async () => {
    const result = await ctx.api.updateAlerts(Object.assign({ ids }, change));
    reportBulk(result, doneWord);
    return result;
  });
}

function sender(ctx, o) {
  if (o.send) return o.send;
  return async (change) => {
    const result = await ctx.api.updateAlerts(Object.assign({ ids: o.ids }, change));
    return result;
  };
}

// Assign to a user name, or to nobody.
export function assignDialog(ctx, opts) {
  const o = opts || {};
  const send = sender(ctx, o);
  const n = (o.ids || []).length || 1;
  const who = input({ label: "Assignee", name: "assignee", value: o.current || myName(ctx.store.get("me")), hint: "A user name. Leave it empty to unassign.", autocomplete: "off" });
  const dialog = modal({
    title: n === 1 ? "Assign alert" : "Assign " + nAlerts(n),
    size: "sm",
    body: form({
      fields: [who],
      submitLabel: "Assign",
      failLabel: "Could not assign",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      async onSubmit(values) {
        const name = String(values.assignee || "").trim();
        try {
          const result = await send({ assignee: name || null });
          dialog.close();
          if (o.send) toast(name ? "Assigned to " + name + "." : "Unassigned.", { kind: "success" });
          else reportBulk(result, name ? "Assigned" : "Unassigned");
          if (o.onDone) o.onDone(result);
        } catch (err) {
          throw fieldError(err);
        }
      },
    }),
    initialFocus: who.control,
  });
  return dialog;
}

// Closing asks for the resolution: it is what the rule's false-positive rate is made of.
export function closeDialog(ctx, opts) {
  const o = opts || {};
  const send = sender(ctx, o);
  const n = (o.ids || []).length || 1;
  const hint = h("p", { class: "field-hint alerts-resolution-hint" }, RESOLUTIONS[0].hint);
  const resolution = select({
    label: "Resolution",
    name: "verdict",
    value: RESOLUTIONS[0].value,
    options: RESOLUTIONS.map((r) => ({ value: r.value, label: r.label })),
    onChange: (value) => {
      hint.textContent = (RESOLUTIONS.find((r) => r.value === value) || RESOLUTIONS[0]).hint;
    },
  });
  const note = textarea({ label: "Note", name: "note", rows: 3, hint: "Optional. What you found, for whoever reads this later." });
  const dialog = modal({
    title: n === 1 ? "Close alert" : "Close " + nAlerts(n),
    size: "sm",
    body: form({
      fields: [resolution, hint, note],
      submitLabel: n === 1 ? "Close alert" : "Close " + nAlerts(n),
      failLabel: "Could not close",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      async onSubmit(values) {
        const change = { status: "closed", verdict: values.verdict };
        if (String(values.note || "").trim()) change.note = String(values.note).trim();
        try {
          const result = await send(change);
          dialog.close();
          if (o.send) toast("Closed as " + words(values.verdict).toLowerCase() + ".", { kind: "success" });
          else reportBulk(result, "Closed");
          if (o.onDone) o.onDone(result);
        } catch (err) {
          throw fieldError(err, { resolution: "verdict", status: "verdict" });
        }
      },
    }),
    initialFocus: resolution.control,
  });
  return dialog;
}

function highestSeverity(alerts) {
  let best = ALERT_SEVERITIES.length - 1;
  for (const alert of alerts || []) {
    const at = ALERT_SEVERITIES.indexOf(alert.severity);
    if (at !== -1 && at < best) best = at;
  }
  return (alerts || []).length ? ALERT_SEVERITIES[best] : "medium";
}

// Add alerts to an open case, or open a new case around them.
export function addToCaseDialog(ctx, opts) {
  const o = opts || {};
  const ids = o.ids || [];
  const body = h("div", { class: "alerts-case-dialog" }, skeleton({ lines: 3 }));
  const dialog = modal({ title: ids.length === 1 ? "Add alert to a case" : "Add " + nAlerts(ids.length) + " to a case", size: "md", body });

  // `read` is what everyPage read of the cases: a list that is not all of them says so,
  // or the case somebody looks for is missing from the choices without a word.
  function draw(cases, read) {
    const open = cases.filter((c) => c.status !== "resolved" && !c.merged_into);
    const first = (o.alerts || [])[0];
    const title = input({ label: "Title of the new case", name: "title", value: first ? first.title || first.rule_name || "" : "" });
    const severity = select({ label: "Severity", name: "severity", value: highestSeverity(o.alerts), options: ALERT_SEVERITIES.map((s) => ({ value: s, label: words(s) })) });
    const which = select({
      label: "Case",
      name: "case",
      value: "new",
      options: [{ value: "new", label: "A new case" }].concat(open.map((c) => ({ value: c.id, label: c.title + " (" + words(c.status).toLowerCase() + ")" }))),
      onChange: (value) => {
        title.hidden = value !== "new";
        severity.hidden = value !== "new";
      },
    });
    const formEl = form({
      fields: [which, title, severity],
      submitLabel: "Add to case",
      failLabel: "Could not add to the case",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      validate(values) {
        return values.case === "new" && !String(values.title || "").trim() ? { title: "Give the new case a title." } : null;
      },
      async onSubmit(values) {
        try {
          const found = values.case !== "new" ? await ctx.api.addCaseAlerts(values.case, { alerts: ids }) : await ctx.api.createCase({ title: String(values.title).trim(), severity: values.severity, alerts: ids });
          dialog.close();
          toast((values.case !== "new" ? "Added " + nAlerts(ids.length) + " to " : "Opened ") + '"' + found.title + '".', { kind: "success", action: { label: "Open case", onClick: () => ctx.navigate("/alerts/cases/" + encodeURIComponent(found.id)) } });
          if (o.onDone) o.onDone(found);
        } catch (err) {
          throw fieldError(err);
        }
      },
    });
    const cut = read ? listCut(read, "case", "cases", { onMore: () => load(read) }) : null;
    body.replaceChildren(...(cut ? [cut, formEl] : [formEl]));
    which.control.focus();
  }

  function load(from) {
    everyPage((query) => ctx.api.listCases(query), { limit: 100, from })
      .then((read) => draw(read.items, read))
      .catch((err) => {
        if (err.cancelled) return;
        // Without the list a new case can still be opened.
        if (err.status === 403) body.replaceChildren(loadFailure(ctx, { error: err, forbidden: "list cases", needs: "cases:read" }));
        else draw(from ? from.items : [], from || null);
      });
  }
  load();
  return dialog;
}
