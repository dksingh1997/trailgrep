// Library dialogs that create or replace a lookup table: upload a CSV, or add a feed (a
// table the server fetches from an https URL on a schedule).
//
//   POST /v1/lookup-tables         {name, csv, key_column, key_type, description}
//   POST /v1/lookup-tables         {name, refresh: {url, every, format}, ...}
//   PUT  /v1/lookup-tables/{name}  {csv}
//
// The server names the bad part of a refused table as `field`: name, body (the content),
// key_column, refresh.url, refresh.every, refresh.format.

import { h, uid } from "../../lib/dom.js";
import { form, input, modal, select, textarea, toast } from "../../components/index.js";
import { fieldError, readFileText } from "../alerts/kit.js";

export const KEY_TYPES = Object.freeze([
  { value: "exact", label: "Exactly, capitals matter" },
  { value: "ci", label: "Ignoring capitals" },
  { value: "cidr", label: "As addresses and ranges (CIDR)" },
]);
export const KEY_TYPE_WORDS = Object.freeze({ exact: "Exact match", ci: "Ignores capitals", cidr: "Addresses and ranges" });
export const FEED_FORMATS = Object.freeze([
  { value: "auto", label: "Work it out from the file" },
  { value: "csv", label: "CSV with a header row" },
  { value: "jsonl", label: "JSON lines" },
  { value: "json", label: "JSON array" },
  { value: "aws-ip-ranges", label: "AWS IP ranges" },
  { value: "gcp-ip-ranges", label: "Google Cloud IP ranges" },
  { value: "azure-service-tags", label: "Azure service tags" },
]);
export const NAME_PATTERN = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const NAME_HINT = "Starts with a letter; letters, digits, _ and - only. Queries use it: | lookup <name> ...";

// "My assets.csv" -> "My_assets"
export function nameFromFile(fileName) {
  const base = String(fileName || "").replace(/\.[A-Za-z0-9]+$/, "").replace(/[^A-Za-z0-9_-]+/g, "_").replace(/^[^A-Za-z]+/, "");
  return base.slice(0, 64);
}

// A file chooser as a field: label, control, hint and error wired like the others.
export function fileField(opts) {
  const o = opts || {};
  const id = uid("file");
  const control = h("input", { id, name: o.name, type: "file", accept: o.accept || ".csv,text/csv,text/plain", "aria-describedby": id + "-hint " + id + "-error" });
  const error = h("p", { class: "field-error", id: id + "-error", role: "alert", hidden: true });
  const el = h("div", { class: "field" }, h("label", { class: "field-label", for: id }, o.label), control, h("p", { class: "field-hint", id: id + "-hint" }, o.hint || ""), error);
  el.control = control;
  el.name = o.name;
  el.getValue = () => (control.files && control.files[0]) || null;
  el.setValue = () => {};
  el.setError = (message) => {
    error.textContent = message || "";
    error.hidden = !message;
    el.classList.toggle("has-error", Boolean(message));
    if (message) control.setAttribute("aria-invalid", "true");
    else control.removeAttribute("aria-invalid");
  };
  if (o.onChange) control.addEventListener("change", () => o.onChange(el.getValue()));
  return el;
}

function keyFields(table) {
  return {
    key_column: input({ label: "Key column", name: "key_column", mono: true, value: table ? table.key_column : "", hint: "The column a lookup matches on. Leave empty to use the first column." }),
    key_type: select({ label: "How the key matches", name: "key_type", value: table ? table.key_type : "exact", options: KEY_TYPES }),
  };
}

// The CSV text of a dialog: the chosen file, else what was pasted.
async function csvOf(values) {
  if (values.file) return readFileText(values.file);
  return values.csv || "";
}

// Upload a new table. onDone(table) gets what the server stored.
export function uploadDialog(ctx, onDone) {
  const name = input({ label: "Table name", name: "name", required: true, mono: true, maxLength: 64, hint: NAME_HINT });
  const file = fileField({ label: "CSV file", name: "file", hint: "The first row names the columns. At most 200 MB.", onChange: (chosen) => { if (chosen && !name.getValue()) name.setValue(nameFromFile(chosen.name)); } });
  const csv = textarea({ label: "Or paste the CSV", name: "csv", mono: true, rows: 5, placeholder: "ip,owner\n198.51.100.7,ana" });
  const keys = keyFields(null);
  const description = input({ label: "Description", name: "description", hint: "Optional. What the table holds and who keeps it." });
  const dialog = modal({
    title: "Upload a lookup table",
    size: "md",
    body: form({
      fields: [name, file, csv, keys.key_column, keys.key_type, description],
      submitLabel: "Upload",
      failLabel: "Could not upload the table",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      validate: (v) => {
        if (v.name && !NAME_PATTERN.test(v.name.trim())) return { name: "A table name starts with a letter and has only letters, digits, _ and -." };
        if (!v.file && !String(v.csv || "").trim()) return { file: "Choose a CSV file, or paste the CSV below." };
        return null;
      },
      onSubmit: async (v) => {
        const body = { name: v.name.trim(), csv: await csvOf(v), key_type: v.key_type };
        if (v.key_column.trim()) body.key_column = v.key_column.trim();
        if (v.description.trim()) body.description = v.description.trim();
        try {
          const made = await ctx.api.createLookupTable(body);
          dialog.close();
          toast("Uploaded " + made.name + ": " + made.rows + " rows.", { kind: "success" });
          onDone(made);
        } catch (err) {
          if (err && err.code === "duplicate") err.details = Object.assign({}, err.details, { field: "name" });
          throw fieldError(err, { body: v.file ? "file" : "csv", csv: v.file ? "file" : "csv", rows: v.file ? "file" : "csv" });
        }
      },
    }),
  });
  return dialog;
}

// Replace the content of a table; the server keeps the version before it for a rollback.
export function replaceDialog(ctx, table, onDone) {
  const file = fileField({ label: "New CSV file", name: "file", hint: "It replaces all " + table.rows + " rows. The columns may change; the key column " + table.key_column + " must still be there." });
  const csv = textarea({ label: "Or paste the CSV", name: "csv", mono: true, rows: 5 });
  const dialog = modal({
    title: "Replace the rows of " + table.name,
    size: "md",
    body: form({
      fields: [file, csv],
      submitLabel: "Replace the rows",
      failLabel: "Could not replace the rows",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      validate: (v) => (!v.file && !String(v.csv || "").trim() ? { file: "Choose a CSV file, or paste the CSV below." } : null),
      onSubmit: async (v) => {
        try {
          const saved = await ctx.api.updateLookupTable(table.name, { csv: await csvOf(v) });
          dialog.close();
          toast("Replaced " + saved.name + ": now " + saved.rows + " rows, version " + saved.version + ".", { kind: "success" });
          onDone(saved);
        } catch (err) {
          throw fieldError(err, { body: v.file ? "file" : "csv", csv: v.file ? "file" : "csv", key_column: v.file ? "file" : "csv" });
        }
      },
    }),
  });
  return dialog;
}

// Add a feed: the server fetches the URL now, and again on the schedule.
export function feedDialog(ctx, onDone) {
  const name = input({ label: "Table name", name: "name", required: true, mono: true, maxLength: 64, hint: NAME_HINT });
  const url = input({ label: "Feed URL", name: "url", required: true, mono: true, placeholder: "https://feeds.example.com/indicators.csv", hint: "An https address that needs no sign-in. The server fetches it; your browser does not." });
  const every = input({ label: "Fetch every", name: "every", required: true, mono: true, value: "24h", hint: "A number and a unit: 30m, 6h or 1d. At least 5m." });
  const format = select({ label: "Format", name: "format", value: "auto", options: FEED_FORMATS });
  const keys = keyFields(null);
  keys.key_column.querySelector(".field-hint").textContent = "The column holding the indicator. Entity pages check the columns indicator, ip, cidr, domain, hash and value.";
  const description = input({ label: "Description", name: "description", hint: "Optional. Who publishes the feed and what it lists." });
  const dialog = modal({
    title: "Add a feed",
    size: "md",
    body: form({
      fields: [name, url, every, format, keys.key_column, keys.key_type, description],
      submitLabel: "Add and fetch now",
      failLabel: "Could not add the feed",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      validate: (v) => {
        if (v.name && !NAME_PATTERN.test(v.name.trim())) return { name: "A table name starts with a letter and has only letters, digits, _ and -." };
        if (v.url && !/^https:\/\//i.test(v.url.trim())) return { url: "Only https:// addresses are fetched." };
        if (v.every && !/^[1-9][0-9]{0,5}[mhd]$/.test(v.every.trim())) return { every: "Give a number and a unit, such as 30m, 6h or 1d." };
        return null;
      },
      onSubmit: async (v) => {
        const refresh = { url: v.url.trim(), every: v.every.trim() };
        if (v.format !== "auto") refresh.format = v.format;
        const body = { name: v.name.trim(), refresh, key_type: v.key_type };
        if (v.key_column.trim()) body.key_column = v.key_column.trim();
        if (v.description.trim()) body.description = v.description.trim();
        try {
          const made = await ctx.api.createLookupTable(body);
          dialog.close();
          toast("Added the feed " + made.name + ": " + made.rows + " rows fetched.", { kind: "success" });
          onDone(made);
        } catch (err) {
          if (err && err.code === "duplicate") err.details = Object.assign({}, err.details, { field: "name" });
          throw fieldError(err, { "refresh.url": "url", "refresh.every": "every", "refresh.format": "format", refresh: "url" });
        }
      },
    }),
  });
  return dialog;
}
