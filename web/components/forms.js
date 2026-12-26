// Form controls. Each returns a `.field` wrapper holding the label, the control, an
// optional hint and the validation message, wired together with for/id and
// aria-describedby so a screen reader reads the message with the field.

import { h, clear, uid } from "../lib/dom.js";
import { isSecretMarker, secretLabel } from "../lib/safe.js";
import { button } from "./button.js";
import { errorPanel } from "./states.js";
import { icon } from "./icons.js";

function wrapField(o, control, id) {
  const hintId = id + "-hint";
  const errorId = id + "-error";
  const error = h("p", { class: "field-error", id: errorId, role: "alert", hidden: true });
  const el = h(
    "div",
    { class: "field" + (o.class ? " " + o.class : "") },
    o.label ? h("label", { class: "field-label", for: id }, o.label, o.required ? h("span", { class: "field-required", "aria-hidden": "true" }, " *") : null) : null,
    control,
    o.hint ? h("p", { class: "field-hint", id: hintId }, o.hint) : null,
    error,
  );
  const describedBy = [o.hint ? hintId : null, errorId].filter(Boolean).join(" ");
  control.setAttribute("aria-describedby", describedBy);
  if (!o.label && o.ariaLabel) control.setAttribute("aria-label", o.ariaLabel);
  el.control = control;
  el.name = o.name;
  el.getValue = () => (control.type === "checkbox" ? control.checked : control.value);
  el.setValue = (value) => {
    if (control.type === "checkbox") control.checked = Boolean(value);
    else control.value = value === null || value === undefined ? "" : String(value);
  };
  el.setError = (message) => {
    if (message) {
      clear(error).append(icon("warning", { size: 12 }), globalThis.document.createTextNode(" " + message));
      error.hidden = false;
      el.classList.add("has-error");
      control.setAttribute("aria-invalid", "true");
    } else {
      error.hidden = true;
      clear(error);
      el.classList.remove("has-error");
      control.removeAttribute("aria-invalid");
    }
  };
  if (o.error) el.setError(o.error);
  return el;
}

// input({label, name, value, type: "text", placeholder, hint, required, autocomplete,
//        mono, onInput(value), onChange(value)})
export function input(opts) {
  const o = opts || {};
  // A stored secret arrives as a marker, not as text. Showing it in a text box and
  // sending the box back would overwrite the secret, so it becomes a secret field.
  if (isSecretMarker(o.value)) return secretInput(o);
  const id = o.id || uid("in");
  const control = h("input", {
    id,
    name: o.name,
    type: o.type || "text",
    placeholder: o.placeholder,
    autocomplete: o.autocomplete || "off",
    required: Boolean(o.required),
    spellcheck: o.spellcheck === undefined ? "false" : String(o.spellcheck),
    class: o.mono ? "is-mono" : null,
    min: o.min,
    max: o.max,
    maxlength: o.maxLength,
    disabled: Boolean(o.disabled),
    readonly: Boolean(o.readOnly),
  });
  if (o.value !== undefined && o.value !== null) control.value = String(o.value);
  if (o.onInput) control.addEventListener("input", () => o.onInput(control.value));
  if (o.onChange) control.addEventListener("change", () => o.onChange(control.value));
  return wrapField(o, control, id);
}

// secretInput({label, name, value, hint, required, placeholder, onChange(value)})
// A password, token or signing key. The API never returns a stored secret: it returns a
// marker ("********", or {redacted, has_secret, source, ref}; see lib/safe.js). While
// the user leaves the field alone it reads "Saved" and getValue() returns the marker
// exactly as it came, which tells the server to keep what it has. "Replace" swaps in
// an empty password box; "Keep the saved value" goes back. With no saved value it is a
// plain password box.
export function secretInput(opts) {
  const o = opts || {};
  const id = o.id || uid("sec");
  const control = h("input", { id, name: o.name, type: "password", placeholder: o.placeholder, autocomplete: o.autocomplete || "new-password", required: Boolean(o.required), spellcheck: "false", class: "is-mono", disabled: Boolean(o.disabled) });
  const el = wrapField(o, control, id);
  let saved = null; // the marker, kept as the server sent it
  let replacing = false;
  const text = h("span", { class: "field-saved-text" });
  const replace = button({ label: "Replace", size: "sm", onClick: () => show(true, true) });
  const keep = button({ label: "Keep the saved value", size: "sm", variant: "ghost", onClick: () => show(false, true) });
  const savedRow = h("div", { class: "row row-wrap field-saved", role: "group", "aria-label": (o.label || "Secret") + ": a value is saved" }, icon("check", { size: 14 }), text, o.disabled ? null : replace);
  const keepRow = h("div", { class: "row field-saved-keep" }, keep);
  el.insertBefore(savedRow, control);
  control.after(keepRow);

  function show(edit, focus) {
    replacing = Boolean(edit) || saved === null;
    control.hidden = !replacing;
    savedRow.hidden = replacing;
    keepRow.hidden = !(replacing && saved !== null);
    if (!replacing) control.value = "";
    // A hidden required box would block the form: the saved value satisfies it.
    control.required = Boolean(o.required) && replacing;
    if (focus) (replacing ? control : replace).focus();
    if (focus && o.onChange) o.onChange(el.getValue());
  }

  el.getValue = () => (replacing ? control.value : saved);
  el.setValue = (value) => {
    if (isSecretMarker(value)) {
      saved = value;
      text.textContent = secretLabel(value);
      control.value = "";
      show(false, false);
    } else {
      saved = null;
      control.value = value === null || value === undefined ? "" : String(value);
      show(true, false);
    }
  };
  el.isSaved = () => saved !== null && !replacing;
  if (o.onInput) control.addEventListener("input", () => o.onInput(control.value));
  if (o.onChange) control.addEventListener("change", () => o.onChange(control.value));
  el.setValue(o.value);
  return el;
}

export function textarea(opts) {
  const o = opts || {};
  const id = o.id || uid("ta");
  const control = h("textarea", { id, name: o.name, rows: o.rows || 4, placeholder: o.placeholder, required: Boolean(o.required), spellcheck: "false", class: o.mono ? "is-mono" : null });
  if (o.value !== undefined && o.value !== null) control.value = String(o.value);
  if (o.onInput) control.addEventListener("input", () => o.onInput(control.value));
  if (o.onChange) control.addEventListener("change", () => o.onChange(control.value));
  return wrapField(o, control, id);
}

// select({label, name, value, options: [{value, label}] or ["a", "b"], onChange(value)})
export function select(opts) {
  const o = opts || {};
  const id = o.id || uid("sel");
  const control = h("select", { id, name: o.name, required: Boolean(o.required), disabled: Boolean(o.disabled) });
  for (const item of o.options || []) {
    const option = typeof item === "string" ? { value: item, label: item } : item;
    const node = h("option", { value: option.value }, option.label);
    if (String(option.value) === String(o.value)) node.selected = true;
    control.appendChild(node);
  }
  if (o.onChange) control.addEventListener("change", () => o.onChange(control.value));
  return wrapField(o, control, id);
}

// checkbox({label, name, checked, hint, onChange(checked)})
export function checkbox(opts) {
  const o = opts || {};
  const id = o.id || uid("cb");
  const control = h("input", { id, name: o.name, type: "checkbox", disabled: Boolean(o.disabled) });
  control.checked = Boolean(o.checked);
  if (o.onChange) control.addEventListener("change", () => o.onChange(control.checked));
  const el = h("div", { class: "field" }, h("label", { class: "check", for: id }, control, h("span", null, o.label, o.hint ? h("span", { class: "field-hint" }, " " + o.hint) : null)));
  el.control = control;
  el.name = o.name;
  el.getValue = () => control.checked;
  el.setValue = (value) => {
    control.checked = Boolean(value);
  };
  el.setError = () => {};
  return el;
}

// form({fields, submitLabel, validate(values) -> {name: message} | null,
//       onSubmit: async (values) => {}, secondary: {label, onClick}, busyLabel})
// Runs validate first and puts each message under its field, focusing the first bad
// one. If onSubmit throws, the error is shown with what failed, why and the fix; when
// the server names fields (error.details.fields or error.details.field) the message goes
// under the field.
export function form(opts) {
  const o = opts || {};
  const fields = (o.fields || []).filter(Boolean);
  const named = fields.filter((f) => f.name && typeof f.getValue === "function");
  const errorSlot = h("div", { class: "form-error" });
  const submit = button({ label: o.submitLabel || "Save", variant: o.danger ? "danger" : "primary", type: "submit" });

  function values() {
    const out = {};
    for (const f of named) out[f.name] = f.getValue();
    return out;
  }

  function showFieldErrors(errors) {
    let first = null;
    for (const f of named) {
      const message = errors ? errors[f.name] : null;
      f.setError(message || null);
      if (message && !first) first = f;
    }
    if (first) first.control.focus();
    return Boolean(first);
  }

  const el = h(
    "form",
    {
      class: "form",
      novalidate: true,
      onSubmit: async (event) => {
        event.preventDefault();
        clear(errorSlot);
        const current = values();
        const errors = Object.assign({}, o.validate ? o.validate(current) : null);
        for (const f of named) {
          if (f.control.required && !errors[f.name] && (current[f.name] === "" || current[f.name] === false)) {
            errors[f.name] = "This is required.";
          }
        }
        if (showFieldErrors(errors)) return;
        submit.setBusy(true);
        try {
          await o.onSubmit(current);
        } catch (err) {
          // The server names the bad field as details.fields ({name: message}, or a list
          // of names that share the error's own message) or as details.field.
          const details = (err && err.details) || {};
          const listed = Array.isArray(details.fields)
            ? Object.fromEntries(details.fields.map((name) => [name, err.message]))
            : details.fields;
          const serverFields = listed || (details.field ? { [details.field]: err.message } : null);
          if (!serverFields || !showFieldErrors(serverFields)) {
            errorSlot.appendChild(errorPanel({ what: o.failLabel || "Could not save", error: err, compact: true }));
          }
        } finally {
          submit.setBusy(false);
        }
      },
    },
    fields,
    errorSlot,
    h("div", { class: "form-actions" }, submit, o.secondary ? button({ label: o.secondary.label, onClick: o.secondary.onClick, href: o.secondary.href }) : null),
  );
  el.getValues = values;
  el.setErrors = showFieldErrors;
  el.submitButton = submit;
  return el;
}
