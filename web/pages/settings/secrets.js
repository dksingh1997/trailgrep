// Settings, Secrets: which encryption key each stored secret is under, and re-encrypting
// them with the current key after the key was changed. GET /v1/admin/secrets and
// POST /v1/admin/secrets/rotate both need settings:write. No key and no secret is ever
// in an answer: a key id is a fingerprint. docs/site/admin/secrets.md

import { h, replace } from "../../lib/dom.js";
import { plural } from "../../lib/format.js";
import { badge, button, codeBlock, confirmDialog, errorPanel, kvList, notice, table, toast } from "../../components/index.js";
import { loader, sectionTitle, settingsPage } from "./layout.js";

const STATES = {
  current: { label: "Current key", tone: "ok" },
  old: { label: "Earlier key", tone: "warn" },
  unreadable: { label: "Key not given", tone: "danger" },
};
const stateOf = (id) => STATES[id] || { label: String(id || "Unknown"), tone: "neutral" };

// The server's three refusals of a rotation, in words: what it means and what to do.
export const ROTATE_REFUSALS = {
  secret_key_missing: {
    why: "The server was started without an encryption key, so no secret is stored encrypted and there is nothing to rotate.",
    fix: "Set TRAILGREP_SECRET_KEY in the environment of the server and restart it.",
  },
  old_key_missing: {
    why: "Some stored secrets are under a key this server was not started with. Nothing was changed.",
    fix: "Put that earlier key in TRAILGREP_SECRET_KEY_OLD (several keys are separated by commas), restart the server and rotate again. If the key is lost, those secrets cannot be recovered: enter them again where they are used.",
  },
  secret_unreadable: {
    why: "A stored secret could not be read with the keys the server has. Nothing was changed.",
    fix: "Check that TRAILGREP_SECRET_KEY_OLD holds the key the value was encrypted with, restart the server and rotate again.",
  },
};

// One line that says where things stand.
export function summaryOf(status) {
  if (!status.key_set) return { tone: "warn", text: "No encryption key is set (TRAILGREP_SECRET_KEY). Secrets can be kept as references to an environment variable or a file only; saving a secret as a value is refused." };
  if (status.unreadable) return { tone: "danger", text: plural(status.unreadable, "stored secret is", "stored secrets are") + " under a key this server was not started with, so " + (status.unreadable === 1 ? "it" : "they") + " cannot be read. What uses " + (status.unreadable === 1 ? "it" : "them") + " fails until the key is given again or the secret is entered again." };
  if (status.needs_rotation) return { tone: "warn", text: plural(status.old, "stored secret is", "stored secrets are") + " still under an earlier key. Rotate to re-encrypt " + (status.old === 1 ? "it" : "them") + " with the current key; the earlier key is needed until then." };
  if (status.old_key_ids && status.old_key_ids.length) return { tone: "info", text: "Every stored secret is under the current key. The earlier key in TRAILGREP_SECRET_KEY_OLD is no longer needed: remove it and restart the server." };
  return { tone: "ok", text: status.values ? "Every stored secret is under the current key." : "No secret is stored as an encrypted value." };
}

export function render(ctx) {
  let view = null;
  const outcome = h("div", { class: "stack", "aria-live": "polite" });

  async function rotate(status) {
    const count = status.old || 0;
    const yes = await confirmDialog({
      title: "Re-encrypt the stored secrets?",
      body: (count ? plural(count, "stored secret is", "stored secrets are") + " rewritten with the current key, " + status.key_id + "." : "Every stored secret is under the current key already, so nothing is rewritten.") + " No secret is shown or sent anywhere, and what uses them keeps working. It is safe to do this twice. The run is written to the audit log.",
      actionLabel: "Rotate",
    });
    if (!yes) return;
    replace(outcome);
    try {
      const done = await ctx.api.rotateSecrets({});
      const left = done && done.old_keys_still_needed;
      toast(done.rotated ? "Re-encrypted " + plural(done.rotated, "secret") + " with the current key" : "Nothing to re-encrypt: every secret was under the current key");
      replace(outcome, notice((done.rotated ? plural(done.rotated, "secret was", "secrets were") + " re-encrypted with the key " + done.key_id + ". " : "Every secret was under the current key already. ") + (left ? "An earlier key is still needed: keep TRAILGREP_SECRET_KEY_OLD for now." : (done.old_key_ids || []).length ? "No earlier key is needed any more: remove TRAILGREP_SECRET_KEY_OLD and restart the server." : ""), { tone: left ? "warn" : "ok" }));
      view.reload();
    } catch (err) {
      if (err && err.cancelled) return;
      const known = ROTATE_REFUSALS[err && err.code];
      const missing = (err && (err.missing_key_ids || (err.details && err.details.missing_key_ids))) || [];
      replace(outcome, h("div", { "data-refusal": (err && err.code) || "error" }, errorPanel({ what: "Could not rotate the secrets", why: known ? known.why + (missing.length ? " Key id: " + missing.join(", ") + "." : "") + " The server says: " + err.message : undefined, fix: known ? known.fix : undefined, error: known ? undefined : err, compact: true })));
    }
  }

  function draw(status) {
    const summary = summaryOf(status);
    const keys = status.keys || [];
    const items = status.items || [];
    return h(
      "div",
      { class: "stack-lg stack", "data-part": "secrets" },
      h("p", { class: "muted" }, "Webhook URLs, tokens and client secrets that are saved as values are encrypted with the key in TRAILGREP_SECRET_KEY before they reach the database. This page shows which key each is under. It never shows a key or a secret: a key id is a fingerprint of a key."),
      h("div", { "data-summary": summary.tone }, notice(summary.text, { tone: summary.tone })),
      kvList([
        { key: "Current key", value: status.key_set ? status.key_id : "Not set", mono: Boolean(status.key_set) },
        { key: "Earlier keys given", value: (status.old_key_ids || []).length ? status.old_key_ids.join(", ") : "None", mono: Boolean((status.old_key_ids || []).length) },
        { key: "Stored secrets", value: String(status.values || 0) },
        { key: "Under the current key", value: String(status.current || 0) },
        { key: "Under an earlier key", value: String(status.old || 0) },
        { key: "Unreadable", value: String(status.unreadable || 0) },
        { key: "Kept as references", value: String(status.references || 0) + " (never read here)" },
      ]),
      keys.length
        ? h(
            "section",
            { class: "stack" },
            sectionTitle("Keys in use"),
            table({
              label: "Keys in use",
              rows: keys,
              rowKey: (k) => k.key_id,
              virtual: false,
              rowHeight: 36,
              columns: [
                { key: "key_id", label: "Key id", primary: true, mono: true, minWidth: 120 },
                { key: "state", label: "This key is", width: 140, render: (k) => badge(stateOf(k.state).label, { tone: stateOf(k.state).tone }), value: (k) => k.state },
                { key: "values", label: "Secrets under it", align: "right", width: 130, render: (k) => String(k.values) },
              ],
            }),
          )
        : null,
      items.length
        ? h(
            "section",
            { class: "stack" },
            sectionTitle("Secrets that are not under the current key"),
            table({
              label: "Secrets that are not under the current key",
              rows: items,
              rowKey: (i) => i.kind + "/" + i.id + "/" + i.path,
              virtual: false,
              rowHeight: 36,
              columns: [
                { key: "name", label: "Where", primary: true, minWidth: 160, render: (i) => (i.name || i.id) + " (" + String(i.kind).replace(/_/g, " ") + ")" },
                { key: "path", label: "Field", mono: true, width: 160 },
                { key: "key_id", label: "Key id", mono: true, width: 110 },
                { key: "state", label: "State", width: 130, render: (i) => badge(stateOf(i.state).label, { tone: stateOf(i.state).tone }), value: (i) => i.state },
              ],
            }),
            status.truncated ? h("p", { class: "muted small" }, "There are more than the " + items.length + " shown.") : null,
          )
        : null,
      h(
        "section",
        { class: "stack", "data-part": "procedure" },
        sectionTitle("Rotate the encryption key"),
        h(
          "ol",
          { class: "settings-steps" },
          h("li", null, "On the server, move the current key to TRAILGREP_SECRET_KEY_OLD and set TRAILGREP_SECRET_KEY to the new key. Restart the server. Values encrypted with the old key can still be read."),
          h("li", null, "Re-encrypt everything with the new key: press Rotate below, or run the command on the machine that holds the data directory."),
          h("li", null, "When nothing is left under an earlier key, remove TRAILGREP_SECRET_KEY_OLD and restart."),
        ),
        codeBlock("trailgrep admin rotate-secrets\ntrailgrep admin rotate-secrets --status", { label: "The same from the command line" }),
        h("p", { class: "muted small" }, "A key is set on the server and never sent to the API, so it cannot be changed from this page. If a key is lost, the secrets under it cannot be recovered: enter them again. Secret references are unaffected."),
        h("div", { class: "row" }, button({ label: "Rotate", variant: status.needs_rotation ? "primary" : "secondary", disabled: !status.key_set, title: status.key_set ? "Re-encrypt the stored secrets with the current key" : "Set TRAILGREP_SECRET_KEY on the server first", onClick: () => rotate(status) }), status.key_set ? null : h("span", { class: "muted small" }, "Needs an encryption key: set TRAILGREP_SECRET_KEY on the server and restart it.")),
        outcome,
      ),
    );
  }

  return settingsPage(ctx, "secrets", {}, () => {
    view = loader({ what: "Could not load the state of the secrets", noun: "the secrets", load: () => ctx.api.getSecretsStatus(), draw });
    return view;
  });
}
