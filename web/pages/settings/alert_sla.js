// Settings, Alert response times: how fast an alert of each severity should be
// acknowledged and resolved (the setting `alert_sla`). GET /v1/alerts/sla needs
// alerts:read; PUT /v1/alerts/sla checks the value before it is stored and needs
// settings:write. GET gives the version of the stored setting and PUT takes it back:
// a save from a page that was open while someone else saved is refused, not stored
// over theirs. docs/site/detections/alert-response-times.md

import { h } from "../../lib/dom.js";
import { titleCase } from "../../lib/format.js";
import { button, confirmDialog, form, input, notice, table, toast } from "../../components/index.js";
import { errorExtra, loader, settingsPage } from "./layout.js";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const KINDS = [
  ["acknowledge", "acknowledge within"],
  ["resolve", "resolve within"],
];
const DURATION = /^\d+(\.\d+)?\s*[a-z]*$/i;

const targetOf = (data, part, severity, kind) => ((data && data[part] && data[part][severity]) || {})[kind] || null;
const shown = (value) => value || "No target";

// "Critical: acknowledge in 15m, resolve in 4h. High: ..." for the reset dialog.
export function targetsWords(targets) {
  return SEVERITIES.map((severity) => {
    const t = (targets || {})[severity] || {};
    const parts = [t.acknowledge ? "acknowledge within " + t.acknowledge : null, t.resolve ? "resolve within " + t.resolve : null].filter(Boolean);
    return titleCase(severity) + ": " + (parts.length ? parts.join(", ") : "no target") + ".";
  }).join(" ");
}

// The server names a bad target as `critical.acknowledge`: that is the field's name here.
async function placed(promise) {
  try {
    return await promise;
  } catch (err) {
    const field = errorExtra(err, "field");
    if (err && typeof field === "string" && field) err.details = Object.assign({}, err.details, { field: field.includes(".") ? field : field + ".acknowledge" });
    throw err;
  }
}

export function render(ctx) {
  const write = ctx.can("settings:write");
  let view = null;

  async function reset(data) {
    const yes = await confirmDialog({ title: "Reset the response times to the defaults?", body: "The times set here are removed and the defaults apply again. " + targetsWords(data.defaults) + " Open alerts are measured against the defaults from then on.", actionLabel: "Reset to defaults", danger: true });
    if (!yes) return;
    try {
      await ctx.api.deleteSetting("alert_sla");
    } catch (err) {
      if (err && err.cancelled) return;
      // Nothing stored means the defaults apply already.
      if (!(err && (err.status === 404 || err.code === "not_found"))) return toast("Could not reset the response times: " + err.message, { kind: "error" });
    }
    toast("The default response times apply again");
    view.reload();
  }

  function editor(data) {
    const fields = [];
    for (const severity of SEVERITIES) {
      for (const [kind, words] of KINDS) {
        const standard = targetOf(data, "defaults", severity, kind);
        fields.push(input({ label: titleCase(severity) + ": " + words, name: severity + "." + kind, mono: true, value: targetOf(data, "targets", severity, kind) || "", placeholder: standard || "No target", hint: standard ? "Default " + standard + "." : "No default." }));
      }
    }
    const el = form({
      fields: [h("p", { class: "muted" }, "Write a time such as 15m, 4h or 3d, at most 366 days. Leave a box empty for no target."), ...fields],
      submitLabel: "Save response times",
      failLabel: "Could not save the response times",
      secondary: { label: "Reset to defaults", onClick: () => reset(data) },
      validate: (values) => {
        const errors = {};
        for (const field of fields) if (values[field.name].trim() && !DURATION.test(values[field.name].trim())) errors[field.name] = "Write a time such as 15m, 4h or 3d, or leave it empty.";
        return errors;
      },
      onSubmit: async (values) => {
        const value = {};
        for (const severity of SEVERITIES) {
          value[severity] = {};
          for (const [kind] of KINDS) value[severity][kind] = values[severity + "." + kind].trim() || null;
        }
        // The version the times were read at goes back with them: the server stores
        // them only while nobody else has saved or reset the times since.
        const body = typeof data.version === "number" ? { value, version: data.version } : { value };
        try {
          await placed(ctx.api.putAlertSla(body));
        } catch (err) {
          if (!(err && err.code === "version_conflict")) throw err;
          toast("Someone else changed the response times while this page was open, so nothing was saved. These are the times as they are now. Make your change again if it is still wanted.", { kind: "error" });
          return view.reload();
        }
        toast("Saved the response times");
        view.reload();
      },
    });
    el.classList.add("targets-grid", "targets-pairs");
    return el;
  }

  function readOnly(data) {
    return table({
      label: "Response times",
      rows: SEVERITIES.map((severity) => ({ severity })),
      rowKey: (r) => r.severity,
      virtual: false,
      columns: [
        { key: "severity", label: "Severity", primary: true, minWidth: 120, render: (r) => titleCase(r.severity) },
        { key: "acknowledge", label: "Acknowledge within", width: 160, render: (r) => shown(targetOf(data, "targets", r.severity, "acknowledge")) },
        { key: "resolve", label: "Resolve within", width: 160, render: (r) => shown(targetOf(data, "targets", r.severity, "resolve")) },
      ],
    });
  }

  function draw(data) {
    const share = Number(data && data.at_risk_share);
    const problems = ((data && data.problems) || []).map(String);
    return h(
      "div",
      { class: "stack", "data-part": "alert-sla" },
      h("p", { class: "muted" }, "The clock of an alert starts when it is created. An alert that passes its time is shown in the alert list as having missed its target" + (share > 0 ? ", and as close to it once " + Math.round(share * 100) + "% of the time is used" : "") + ". The times change nothing else: no alert is closed or escalated by them."),
      problems.length ? notice(problems.join(" "), { tone: "warn" }) : null,
      write ? editor(data) : readOnly(data),
      write ? null : h("p", { class: "muted small" }, "Changing the response times needs the permission settings:write."),
      ctx.can("alerts:read") ? h("div", null, button({ label: "See the alerts that missed a target", variant: "ghost", href: ctx.href("/alerts", { sla: "breached" }) })) : null,
    );
  }

  return settingsPage(ctx, "alert-sla", {}, () => {
    view = loader({ what: "Could not load the response times", noun: "the alert response times", load: () => ctx.api.getAlertSla(), draw });
    return view;
  });
}
