// The rule editor: one rule as a form and as YAML. The YAML text is what is saved
// ({"yaml": text}); the form edits the same document and writes the YAML from it
// (model.js toYaml). Going from YAML to the form asks the server to parse it
// (POST /v1/rules/validate returns the document), so the two views never disagree.
//
// Validation runs as you type and each message sits beside the field it names. Tests
// and a backtest run on the unsaved text. A new rule is saved in staging.

import { h, debounce, replace } from "../../lib/dom.js";
import { button, errorPanel, input, notice, queryEditor, segmented, select, textarea, toast } from "../../components/index.js";
import { errInfo, loadFailure, noAccess, pageHead, section, stateSlot, words } from "../alerts/kit.js";
import { RULE_SEVERITIES, applyForm, besideField, formValues, newRuleDoc, sortErrors, suggestId, toYaml } from "./model.js";
import { backtestPanel, testsPanel } from "./runs.js";

export function render(context) {
  let ctx = context;
  const id = ctx.params.id || null;
  const head = pageHead({
    title: id ? "Edit rule" : "New rule",
    crumbs: [{ label: "Detections", href: ctx.href("/detections") }, id ? { label: id, href: ctx.href("/detections/" + encodeURIComponent(id)) } : null, { label: id ? "Edit" : "New rule" }],
  });
  const slot = stateSlot({ class: "detections-editor", skeleton: { lines: 10 } });
  const el = h("div", { class: "page detections-page" }, head, slot);
  if (!ctx.can("rules:write")) {
    slot.fail(noAccess(ctx, { what: id ? "change detection rules" : "create detection rules", needs: "rules:write", action: { label: "Back to detections", href: ctx.href("/detections") } }));
    return el;
  }

  let doc = null;
  let yamlText = "";
  let view = ctx.query.view === "yaml" ? "yaml" : "form";
  let idTouched = Boolean(id);
  let seq = 0;

  // --- Controls ---------------------------------------------------------------
  const changedSoon = debounce(() => validate(), 400);
  const onForm = () => {
    doc = applyForm(doc, readForm());
    yamlText = toYaml(doc);
    changedSoon();
  };
  const f = {
    name: input({ label: "Name", name: "name", required: true, hint: "What the rule detects, as the alert queue will show it.", onInput: (value) => { if (!idTouched) f.id.setValue(suggestId(value)); onForm(); } }),
    id: input({ label: "Rule id", name: "id", mono: true, required: true, readOnly: Boolean(id), hint: id ? "The id of a saved rule does not change." : "Lower case words joined by dots and dashes, for example aws.iam.root-login.", onInput: () => { idTouched = true; onForm(); } }),
    severity: select({ label: "Severity", name: "severity", options: RULE_SEVERITIES.map((s) => ({ value: s, label: words(s) })), onChange: onForm }),
    description: textarea({ label: "Description", name: "description", rows: 2, hint: "Why this matters and what an analyst should check first.", onInput: onForm }),
    window: input({ label: "Window", name: "window", mono: true, hint: "How far back each evaluation looks: 5m, 1h.", onInput: onForm }),
    every: input({ label: "Every", name: "every", mono: true, hint: "How often the rule is evaluated: 1m, 5m.", onInput: onForm }),
    group_by: input({ label: "Group by", name: "group_by", mono: true, hint: "Fields, comma separated. One alert per distinct value.", onInput: onForm }),
    // A first-seen rule (type: new_value): what must be new, for whom, and for how long
    // a value stays known. Shown instead of "Group by" when that kind is chosen.
    kind: select({
      label: "Raises an alert when",
      name: "kind",
      options: [{ value: "query", label: "The query returns rows" }, { value: "new_value", label: "A value is seen for the first time" }],
      onChange: () => {
        onForm();
        fillForm();
      },
    }),
    fields: input({ label: "New value in", name: "fields", mono: true, required: true, hint: "The field whose value must be new. Several fields, comma separated, make a combination.", onInput: onForm }),
    scope: input({ label: "New for", name: "scope", mono: true, hint: "Optional. The value is judged for each value of this field: a country that is new for one user. Empty means new at all.", onInput: onForm }),
    baseline: input({ label: "Stays known for", name: "baseline", mono: true, hint: "How long after it was last seen a value still counts as known: 30d, at most 90d.", onInput: onForm }),
    learning: input({ label: "Learns for", name: "learning", mono: true, hint: "No alert until there is this much history to compare with: 7d. 0s turns it off.", onInput: onForm }),
    dedup: input({ label: "Dedup", name: "dedup", mono: true, hint: "No second alert for the same group within this time: 1h.", onInput: onForm }),
    tags: input({ label: "Tags", name: "tags", mono: true, hint: "Comma separated. ATT&CK tags look like attack.t1098.001.", onInput: onForm }),
    alert_title: input({ label: "Alert title", name: "alert_title", hint: "May use fields of the event: {{ userIdentity.arn }}.", onInput: onForm }),
    alert_runbook: input({ label: "Runbook link", name: "alert_runbook", hint: "Optional. Shown on every alert of this rule.", onInput: onForm }),
  };
  const query = queryEditor({ label: "Rule query", rows: 4, placeholder: "eventName=ConsoleLogin | where ...", onChange: onForm });
  const queryHint = h("p", { class: "field-hint" });
  const queryField = h("div", { class: "field detections-query-field" }, h("span", { class: "field-label" }, "Query", h("span", { class: "field-required", "aria-hidden": "true" }, " *")), query, queryHint);
  const firstSeenRow = h("div", { class: "detections-form-row detections-first-seen" }, f.fields, f.scope, f.baseline, f.learning);
  const formEl = h(
    "div",
    { class: "detections-form" },
    h("div", { class: "detections-form-row" }, f.name, f.id, f.severity),
    f.description,
    f.kind,
    queryField,
    firstSeenRow,
    h("div", { class: "detections-form-row" }, f.window, f.every, f.group_by, f.dedup),
    h("div", { class: "detections-form-row" }, f.tags, f.alert_title, f.alert_runbook),
  );
  const yamlBox = textarea({ label: "Rule as YAML", name: "yaml", rows: 26, mono: true, onInput: (value) => { yamlText = value; changedSoon(); } });
  const yamlEl = h("div", { class: "detections-yaml" }, yamlBox);
  const problems = h("div", { class: "detections-problems", "aria-live": "polite" });
  const plan = h("p", { class: "detections-plan muted" });
  const viewPick = segmented({ label: "Edit as", value: view, options: [{ value: "form", label: "Form" }, { value: "yaml", label: "YAML" }], onChange: (next) => setView(next) });
  const saveBtn = button({ label: id ? "Save changes" : "Save to staging", variant: "primary", onClick: save });

  function readForm() {
    const out = { query: query.getValue() };
    for (const name of Object.keys(f)) out[name] = f[name].getValue();
    return out;
  }

  function fillForm() {
    const values = formValues(doc);
    for (const name of Object.keys(f)) f[name].setValue(values[name]);
    query.setValue(values.query);
    // The fields of the kind that is not chosen are put away, not emptied.
    const firstSeen = values.kind === "new_value";
    firstSeenRow.hidden = !firstSeen;
    f.group_by.hidden = firstSeen;
    queryHint.textContent = firstSeen
      ? "Which events count, as a filter: no stages after a |. The rule groups the events itself."
      : "The same language as Search. An alert is raised when the query returns rows.";
  }

  function clearErrors() {
    for (const name of Object.keys(f)) f[name].setError(null);
    query.setError(null);
  }

  // Put each message beside its field; what has no field is listed above the editor.
  function showProblems(result) {
    const errors = (result && result.errors) || [];
    const warnings = (result && result.warnings) || [];
    clearErrors();
    let rest = errors;
    if (view === "form") {
      const sorted = sortErrors(errors);
      rest = sorted.other;
      for (const name of Object.keys(sorted.byField)) {
        const err = sorted.byField[name];
        if (name === "query") query.setError({ message: besideField(err.message), position: typeof err.position === "number" ? err.position : null });
        else if (f[name]) f[name].setError(besideField(err.message));
      }
    }
    replace(
      problems,
      rest.length ? h("div", { class: "detections-problem-list", role: "alert" }, h("strong", null, rest.length === 1 ? "1 problem" : rest.length + " problems"), h("ul", null, rest.map((e) => h("li", null, e.field ? h("code", { class: "mono" }, String(e.field)) : null, e.field ? ": " : "", e.message)))) : null,
      ...warnings.map((w) => notice((w.field ? w.field + ": " : "") + w.message, { tone: "warn" })),
    );
    const p = result && result.plan;
    plan.textContent = p ? (p.mode === "stream" ? "Valid. Evaluated as events arrive" : "Valid. Evaluated on its schedule") + (p.reason ? " (" + p.reason + ")." : ".") : "";
  }

  async function validate() {
    const mine = ++seq;
    try {
      const result = await ctx.api.validateRule({ yaml: yamlText }, { cancelKey: "rule-validate" });
      if (mine !== seq) return null;
      showProblems(result);
      return result;
    } catch (err) {
      if (err.cancelled || mine !== seq) return null;
      problems.replaceChildren(errorPanel({ what: "Could not check the rule", error: err, compact: true }));
      return null;
    }
  }

  async function setView(next) {
    if (next === view) return;
    if (next === "form") {
      // The form needs the parsed document, and only the server reads YAML.
      changedSoon.cancel();
      const result = await validate();
      if (!result || !result.rule) {
        viewPick.setValue("yaml");
        problems.insertBefore(notice("The form opens once the YAML is a valid rule. Fix the problems listed here first.", { tone: "warn" }), problems.firstChild);
        return;
      }
      doc = applyForm(result.rule, formValues(result.rule));
      view = "form";
      fillForm();
      showProblems(result);
    } else {
      view = "yaml";
      yamlBox.setValue(yamlText);
      clearErrors();
      changedSoon();
    }
    drawView();
    ctx.setQuery({ view: view === "yaml" ? "yaml" : null });
  }

  function drawView() {
    formEl.hidden = view !== "form";
    yamlEl.hidden = view !== "yaml";
    viewPick.setValue(view);
  }

  async function save() {
    changedSoon.cancel();
    saveBtn.setBusy(true);
    try {
      const saved = id ? await ctx.api.updateRule(id, { yaml: yamlText }) : await ctx.api.createRule({ yaml: yamlText });
      const notes = (saved && saved.notes) || [];
      toast((id ? "Saved." : "Saved in staging.") + (notes.length ? " " + notes.join(" ") : ""), { kind: "success" });
      ctx.navigate("/detections/" + encodeURIComponent(saved.id));
    } catch (err) {
      if (err.cancelled) return;
      const errors = errInfo(err, "errors");
      if (err.code === "invalid_rule" || Array.isArray(errors)) {
        showProblems({ errors: Array.isArray(errors) && errors.length ? errors : [{ field: errInfo(err, "field") || null, message: err.message }] });
        toast("Not saved: the rule has problems. They are marked in the editor.", { kind: "error" });
      } else {
        problems.replaceChildren(errorPanel({ what: "Could not save the rule", error: err, compact: true }));
      }
    } finally {
      saveBtn.setBusy(false);
    }
  }

  function draw() {
    head.setActions(button({ label: "Cancel", href: ctx.href(id ? "/detections/" + encodeURIComponent(id) : "/detections") }), saveBtn);
    if (view === "form") fillForm();
    else yamlBox.setValue(yamlText);
    drawView();
    slot.show(
      ctx.query.from === "search" && !id ? notice("Started from your search. Name the rule, choose what to group by, and save it to staging to see what it would raise.", { tone: "info" }) : null,
      h("div", { class: "detections-editor-bar" }, viewPick, plan),
      problems,
      formEl,
      yamlEl,
      section("Tests", testsPanel(ctx, { body: () => ({ yaml: yamlText }) }), { meta: "Runs the inline tests of the text above, saved or not" }),
      section("Backtest", backtestPanel(ctx, { ruleId: () => id || (doc && doc.id) || "new", rule: () => yamlText }), { meta: "Runs the text above over past events" }),
      id ? null : h("p", { class: "muted" }, "A new rule is saved in staging: it records what it would raise and alerts nobody until it is promoted."),
    );
  }

  async function load() {
    if (!id) {
      doc = newRuleDoc({ query: ctx.query.query || "" });
      yamlText = toYaml(doc);
      draw();
      if (doc.query) validate();
      return;
    }
    slot.loading();
    try {
      const rule = await ctx.api.getRule(id, undefined, { cancelKey: "rule" });
      head.setTitle("Edit " + (rule.name || id));
      yamlText = rule.yaml || "";
      const result = await ctx.api.validateRule({ yaml: yamlText }, { cancelKey: "rule-validate" });
      if (result && result.rule) doc = applyForm(result.rule, formValues(result.rule));
      else view = "yaml";
      draw();
      showProblems(result);
    } catch (err) {
      if (err.cancelled) return;
      slot.fail(
        loadFailure(ctx, {
          error: err,
          what: "Could not load the rule",
          forbidden: "change this rule",
          needs: "rules:write",
          onRetry: load,
          missing: { what: "There is no rule with this id", fix: "It may have been deleted. Go back to the list.", action: { label: "Back to detections", href: ctx.href("/detections") } },
        }),
      );
    }
  }

  load();
  return {
    el,
    update(next) {
      ctx = next;
    },
    destroy() {
      changedSoon.cancel();
      seq += 1;
      for (const key of ["rule", "rule-validate", "backtest"]) ctx.api.cancel(key);
    },
  };
}
