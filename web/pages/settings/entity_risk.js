// Settings, Entity risk score: the numbers the risk score of a user, host or address
// is made from (the setting `entity_risk`). GET and PUT /v1/settings/entity_risk; a
// value the server cannot use answers 400 with the path of the faulty key
// (`value.severity.high`), which is shown at that field. Nothing stored means the
// defaults below, which mirror src/trailgrep/entities/risk.py DEFAULTS.
// docs/site/triage/entities.md, "The risk score".

import { h } from "../../lib/dom.js";
import { titleCase } from "../../lib/format.js";
import { confirmDialog, form, input, kvList, notice, toast } from "../../components/index.js";
import { errorExtra, loader, sectionTitle, settingsPage } from "./layout.js";

export const DEFAULTS = Object.freeze({
  window_days: 7,
  severity: Object.freeze({ critical: 40, high: 20, medium: 8, low: 2, info: 0 }),
  state: Object.freeze({ open: 1, acknowledged: 0.5, true_positive: 0.25, closed: 0.25, false_positive: 0, benign: 0, duplicate: 0 }),
  repeat: Object.freeze({ factor: 0.25, limit: 4 }),
  watchlist: 10,
  tactics: Object.freeze({ each: 10, max: 30 }),
});

const STATE_LABELS = { open: "Open", acknowledged: "Acknowledged", true_positive: "Closed as a true positive", closed: "Closed without a verdict", false_positive: "False positive", benign: "Benign", duplicate: "Duplicate" };

// Every number of the setting: its key path, its label, its limits and its group.
export const FIELDS = [
  { path: "window_days", group: "window", label: "Days of alerts that count", min: 1, max: 90, whole: true, hint: "A whole number from 1 to 90." },
  ...Object.keys(DEFAULTS.severity).map((s) => ({ path: "severity." + s, group: "severity", label: titleCase(s), min: 0, max: 100, hint: "From 0 to 100." })),
  ...Object.keys(DEFAULTS.state).map((s) => ({ path: "state." + s, group: "state", label: STATE_LABELS[s], min: 0, max: 1, hint: "From 0 to 1." })),
  { path: "repeat.factor", group: "repeat", label: "Share a further alert of the same rule counts for", min: 0, max: 1, hint: "From 0 to 1." },
  { path: "repeat.limit", group: "repeat", label: "How many further alerts of a rule count", min: 0, max: 50, whole: true, hint: "A whole number from 0 to 50." },
  { path: "tactics.each", group: "tactics", label: "Points for each ATT&CK tactic after the first", min: 0, max: 100, hint: "From 0 to 100." },
  { path: "tactics.max", group: "tactics", label: "Most points for tactics", min: 0, max: 100, hint: "From 0 to 100." },
  { path: "watchlist", group: "watchlist", label: "Points for being on the watchlist", min: 0, max: 100, hint: "From 0 to 100." },
];

const GROUPS = [
  ["window", "Time", "Alerts created in this many days count towards the score."],
  ["severity", "Weight of an alert, by severity", "What one alert is worth before its state is taken into account."],
  ["state", "Factor, by the state of the alert", "The weight is multiplied by this. 1 counts in full, 0 not at all."],
  ["repeat", "Repeats of one rule", "The alert of a rule that is worth most counts in full; further alerts of that rule count for a share."],
  ["tactics", "ATT&CK tactics", "Alerts in several tactics say more than alerts in one."],
  ["watchlist", "Watchlist", "Added when the entity is on the watchlist."],
];

const at = (value, path) => path.split(".").reduce((found, key) => (found && typeof found === "object" ? found[key] : undefined), value);

// The value in force for a key: what is stored, else the default.
export function inForce(stored, path) {
  const found = at(stored, path);
  return typeof found === "number" ? found : at(DEFAULTS, path);
}

// What to store: only the numbers that differ from the defaults, so a default that
// changes in a later version is picked up for everything left alone.
export function changedValue(numbers) {
  const value = {};
  for (const field of FIELDS) {
    const n = numbers[field.path];
    if (n === at(DEFAULTS, field.path)) continue;
    const keys = field.path.split(".");
    if (keys.length === 1) value[keys[0]] = n;
    else (value[keys[0]] = value[keys[0]] || {})[keys[1]] = n;
  }
  return value;
}

function problemOf(field, text) {
  const raw = String(text).trim();
  const n = Number(raw);
  if (raw === "" || !Number.isFinite(n)) return "Write a number. " + field.hint;
  if (n < field.min || n > field.max || (field.whole && !Number.isInteger(n))) return field.hint.replace(/^From/, "It must be from").replace(/^A whole number/, "It must be a whole number");
  return null;
}

// `value.severity.high` -> the field named `severity.high`; `value` alone is about the
// whole setting and is shown above the buttons.
async function placed(promise) {
  try {
    return await promise;
  } catch (err) {
    const field = errorExtra(err, "field");
    if (err && typeof field === "string") {
      const path = field.replace(/^value\.?/, "");
      const known = FIELDS.find((f) => f.path === path) || FIELDS.find((f) => f.path.startsWith(path + "."));
      err.details = Object.assign({}, err.details, { field: known ? known.path : path || "value" });
    }
    throw err;
  }
}

export function render(ctx) {
  const write = ctx.can("settings:write");
  let view = null;

  // Nothing stored is not a failure: the defaults apply. `version` is what the save
  // sends back, so that it is stored only while nobody else has saved since: the
  // version of the stored setting, and 0 for nothing stored.
  async function load() {
    try {
      const setting = await ctx.api.getSetting("entity_risk");
      return { stored: setting && setting.value && typeof setting.value === "object" ? setting.value : {}, set: true, updated_at: setting && setting.updated_at, version: setting && setting.version };
    } catch (err) {
      if (err && (err.status === 404 || err.code === "not_found")) return { stored: {}, set: false, version: 0 };
      throw err;
    }
  }

  async function reset() {
    const yes = await confirmDialog({ title: "Reset the risk score to the defaults?", body: "The numbers set here are removed and the defaults apply again. Every score is worked out anew the next time it is shown, so scores and their order in the entity list can change.", actionLabel: "Reset to defaults", danger: true });
    if (!yes) return;
    try {
      await ctx.api.deleteSetting("entity_risk");
    } catch (err) {
      if (err && err.cancelled) return;
      if (!(err && (err.status === 404 || err.code === "not_found"))) return toast("Could not reset the risk score: " + err.message, { kind: "error" });
    }
    toast("The default risk score applies again");
    view.reload();
  }

  function editor(data) {
    const fields = [];
    for (const [id, title, about] of GROUPS) {
      fields.push(h("div", { class: "targets-head" }, sectionTitle(title), h("p", { class: "muted small" }, about)));
      for (const field of FIELDS.filter((f) => f.group === id)) {
        const standard = at(DEFAULTS, field.path);
        const box = input({ label: field.label, name: field.path, mono: true, value: String(inForce(data.stored, field.path)), hint: field.hint + " Default " + standard + "." });
        box.control.setAttribute("inputmode", "decimal");
        fields.push(box);
      }
    }
    const el = form({
      fields,
      submitLabel: "Save risk score",
      failLabel: "Could not save the risk score",
      secondary: { label: "Reset to defaults", onClick: reset },
      validate: (values) => {
        const errors = {};
        for (const field of FIELDS) {
          const problem = problemOf(field, values[field.path]);
          if (problem) errors[field.path] = problem;
        }
        return errors;
      },
      onSubmit: async (values) => {
        const numbers = {};
        for (const field of FIELDS) numbers[field.path] = Number(String(values[field.path]).trim());
        const body = { value: changedValue(numbers) };
        if (typeof data.version === "number") body.version = data.version;
        try {
          await placed(ctx.api.putSetting("entity_risk", body));
        } catch (err) {
          if (!(err && err.code === "version_conflict")) throw err;
          toast("Someone else changed the risk score while this page was open, so nothing was saved. These are the numbers as they are now. Make your change again if it is still wanted.", { kind: "error" });
          return view.reload();
        }
        toast("Saved the risk score. Scores are worked out anew the next time they are shown.");
        view.reload();
      },
    });
    el.classList.add("targets-grid");
    return el;
  }

  function readOnly(data) {
    return h(
      "div",
      { class: "stack" },
      GROUPS.map(([id, title]) => h("section", { class: "stack" }, sectionTitle(title), kvList(FIELDS.filter((f) => f.group === id).map((f) => ({ key: f.label, value: String(inForce(data.stored, f.path)) })), { compact: true }))),
    );
  }

  function draw(data) {
    return h(
      "div",
      { class: "stack", "data-part": "entity-risk" },
      h("p", { class: "muted" }, "The risk score of an entity, from 0 to 100, is the sum of what its alerts are worth, plus points for ATT&CK tactics and for the watchlist. One alert is worth its severity weight multiplied by its state factor."),
      data.set ? null : notice("Nothing is set here, so the defaults apply.", { tone: "info" }),
      write ? editor(data) : readOnly(data),
      write ? null : h("p", { class: "muted small" }, "Changing the risk score needs the permission settings:write."),
    );
  }

  return settingsPage(ctx, "entity-risk", {}, () => {
    view = loader({ what: "Could not load the risk score settings", noun: "the risk score settings", load, draw });
    return view;
  });
}
