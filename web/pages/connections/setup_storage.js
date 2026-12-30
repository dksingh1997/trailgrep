// The Give access step for log files that are not on Amazon S3: a Google Cloud Storage
// bucket or an Azure Blob Storage container. Where the logs are, the commands that make
// a read-only credential (the server writes them, POST /v1/storage-accounts/link, and
// says that they were not run against a real account), the values to paste back, and
// "Test access". The fields of each type are the ones the server describes.

import { h, replace } from "../../lib/dom.js";
import { everyPage } from "../../lib/listing.js";
import { button, codeBlock, errorPanel, input, kvList, notice, segmented, select, skeleton, tabs } from "../../components/index.js";
import { STORAGE, accountLabel, storageInfo, storageType } from "./model.js";
import { catalogField, showFieldError } from "./ui.js";

// What a field is called when the server's description of it could not be loaded.
const LABELS = {
  bucket: "Bucket name",
  prefix: "Name prefix",
  access_key_id: "HMAC access ID",
  secret_access_key: "HMAC secret",
  account: "Storage account",
  container: "Container",
  sas_token: "SAS token",
  account_key: "Account key",
  endpoint: "Endpoint",
};
const SECRET = ["secret_access_key", "sas_token", "account_key"];

// What the commands need besides the account's own fields, by type.
const EXTRA = {
  gcs: { name: "project", label: "Project ID", hint: "The ID of the Google Cloud project that owns the bucket. It is written into the commands; Trailgrep does not keep it." },
  azure: { name: "resource_group", label: "Resource group", hint: "The resource group of the storage account. It is written into the commands; Trailgrep does not keep it." },
};

const WHERE = { gcs: ["bucket"], azure: ["account", "container"] };
const TOOL = { gcs: "gcloud", azure: "Azure CLI" };

// The types a source's bucket method can read from: [{type, label}], or [] for a
// server that reads Amazon S3 only.
export function storageChoices(detail) {
  return ((detail && detail.storage_types) || []).filter((item) => item && STORAGE[item.type]).map((item) => ({ type: item.type, label: item.label || storageInfo(item.type).label }));
}

const plain = (text) => String(text || "").replace(/`/g, "");

// "Send `bucket`: the bucket's name ..." is advice for a caller of the API; on a page
// the field is named by its label.
function missingLine(item, labelOf) {
  const fix = plain(item.fix).replace(/^Send \w+: /, "");
  return labelOf(item.field) + " is empty: " + fix;
}

// What the server prepared: the commands, what they allow, and what is not built.
function commandsPanel(link, labelOf) {
  const tool = TOOL[link.type] || "CLI";
  const facts = [
    { key: "Service account to create", value: link.service_account, mono: true, copy: true },
    { key: "Its role", value: link.role, mono: true },
    { key: "Access policy to create", value: link.policy, mono: true },
    { key: "The token works until", value: link.expiry, mono: true },
  ];
  const others = link.alternatives || [];
  return h(
    "div",
    { class: "conn-role stack", "data-storage": link.type },
    (link.missing || []).map((item) => notice(missingLine(item, labelOf), { tone: "warn" })),
    link.not_run ? notice(link.not_run, { tone: "warn" }) : null,
    kvList(facts),
    h("h4", null, "What the credential allows"),
    h("ul", { class: "conn-needs" }, (link.permissions || []).map((line) => h("li", null, plain(line)))),
    h("h4", null, "Create it one of two ways"),
    tabs({
      label: "Commands",
      tabs: [
        { id: "cli", label: tool, render: () => codeBlock((link.cli || []).join("\n\n"), { label: tool + " commands", wrap: true }) },
        { id: "terraform", label: "Terraform", render: () => codeBlock(link.terraform || "", { label: "Terraform" }) },
      ],
    }),
    link.next ? h("p", { class: "conn-role-next" }, plain(link.next).replace(/, so send "credential_expires_at": "[^"]*" when you create the connection and/, ", so give that date below and")) : null,
    others.length
      ? h(
          "details",
          { class: "conn-files" },
          h("summary", null, "Other ways to sign in"),
          others.map((item) => h("div", { class: "stack" }, h("p", { class: "strong" }, item.name), h("p", { class: "muted small" }, plain(item.note).replace(/Send it as account_key in place of sas_token\./, "Choose the storage account key below.")), codeBlock((item.cli || []).join("\n\n"), { label: item.name, wrap: true }))),
        )
      : null,
    (link.limits || []).length ? h("div", null, h("h4", null, "What is not built"), h("ul", { class: "conn-needs muted small" }, link.limits.map((line) => h("li", null, plain(line))))) : null,
    (link.revoke || []).length ? h("details", { class: "conn-files" }, h("summary", null, "Taking the access away later"), codeBlock(link.revoke.join("\n"), { label: "Commands that withdraw the access", wrap: true })) : null,
  );
}

// cloudAccess(flow, {typeSwitch, tester, stale}): `tester` and `stale` are the ones of
// the Amazon S3 step, so "Test access" and Continue behave the same for every type.
export function cloudAccess(flow, parts) {
  const { draft, ctx } = flow;
  const type = storageType(draft);
  const info = storageInfo(type);
  const account = draft.account;
  const extra = EXTRA[type];
  const body = h("div", { class: "stack", "aria-busy": "true" }, skeleton({ lines: 6 }));
  flow.cloudSpecs = flow.cloudSpecs || {};
  // Until the fields are drawn there is nothing to test, so nothing to continue with.
  flow.setContinue({ disabled: true });

  function draw(described) {
    const spec = {};
    for (const field of (described && described.fields) || []) spec[field.name] = field;
    const labelOf = (name) => (spec[name] && spec[name].label) || (extra && extra.name === name ? extra.label : LABELS[name] || name);
    const fields = {};
    const set = (name, keepLink) => (value) => {
      account[name] = value;
      parts.stale(flow, keepLink);
    };
    const field = (name, keepLink) => {
      fields[name] = catalogField(spec[name] || { name, label: LABELS[name] || name, secret: SECRET.includes(name) }, account[name], set(name, keepLink));
      return fields[name];
    };
    fields.prefix = catalogField(spec.prefix || { name: "prefix", label: LABELS.prefix }, draft.prefix, (value) => {
      draft.prefix = value;
      parts.stale(flow, true);
    });
    fields[extra.name] = input({ label: extra.label, name: extra.name, value: account[extra.name], mono: true, autocomplete: "off", hint: extra.hint, onInput: set(extra.name, true) });

    // Step 2: the commands.
    const roleSlot = h("div", { class: "conn-role-slot" });
    const expires = input({
      label: "The token stops working on",
      name: "credential_expires_at",
      type: "date",
      value: draft.credential_expires_at ? draft.credential_expires_at.slice(0, 10) : "",
      hint: "A token made from a stored access policy does not say when it ends. With this date Trailgrep warns before it does. Leave empty for a token that carries its own expiry.",
      onChange: (value) => {
        draft.credential_expires_at = value ? value + "T00:00:00Z" : "";
      },
    });
    const generate = button({
      label: "Show the commands",
      onClick: async () => {
        generate.setBusy(true);
        try {
          const sent = { type, prefix: (draft.prefix || "").trim() || undefined };
          for (const name of WHERE[type].concat(extra.name)) sent[name] = String(account[name] || "").trim() || undefined;
          const link = await ctx.api.linkStorageAccount(sent);
          flow.results.link = link;
          if (type === "azure" && link.credential_expires_at && !draft.credential_expires_at) {
            draft.credential_expires_at = link.credential_expires_at;
            expires.setValue(link.credential_expires_at.slice(0, 10));
          }
          replace(roleSlot, commandsPanel(link, labelOf));
          showFieldError(fields, null);
        } catch (err) {
          if (err && err.cancelled) return;
          if (!showFieldError(fields, err)) replace(roleSlot, errorPanel({ what: "Could not prepare the commands", error: err, compact: true }));
        } finally {
          generate.setBusy(false);
        }
      },
    });
    if (flow.results.link && flow.results.link.type === type) replace(roleSlot, commandsPanel(flow.results.link, labelOf));

    // Step 3: what the commands printed. Azure signs in with one secret, not both.
    const paste = h("div", { class: "stack" });
    function drawPaste() {
      if (type === "gcs") {
        replace(paste, field("access_key_id", true), field("secret_access_key", true), field("endpoint", true));
        return;
      }
      const which = draft.azure_secret === "account_key" ? "account_key" : "sas_token";
      const secret = field(which, true);
      // The server names the missing secret as sas_token whichever was chosen.
      fields.sas_token = secret;
      fields.account_key = secret;
      replace(
        paste,
        segmented({
          label: "Sign in with",
          value: which,
          options: [
            { value: "sas_token", label: "A SAS token" },
            { value: "account_key", label: "The storage account key" },
          ],
          onChange: (value) => {
            draft.azure_secret = value;
            parts.stale(flow, true);
            drawPaste();
          },
        }),
        secret,
        which === "sas_token" ? expires : h("p", { class: "muted small" }, "The account key can read and write the whole storage account. Use it only where a SAS token is not possible."),
        field("endpoint", true),
      );
    }
    drawPaste();

    const fresh = h(
      "div",
      { class: "stack" },
      h("h3", null, "1. Where the logs are"),
      WHERE[type].map((name) => field(name)),
      fields[extra.name],
      fields.prefix,
      type === "azure" ? h("p", { class: "muted small conn-azure-late" }, "Azure Monitor adds to each hourly blob until its hour is over, so Trailgrep reads a blob ten minutes after its hour: these events can be searched 10 to 70 minutes after Azure wrote them.") : null,
      h("h3", null, "2. Create a read-only credential"),
      h("p", { class: "muted" }, "Trailgrep writes the commands with your names filled in. You run them in your own account; Trailgrep never signs in there to create anything."),
      h("div", null, generate),
      roleSlot,
      h("h3", null, "3. Paste what the commands printed"),
      paste,
    );

    // A bucket or container that is already linked needs no new credential.
    const existing = h("div", { class: "stack" });
    const mode = h("div", { class: "conn-account-mode" });
    const shown = h("div", null, fresh);
    function drawExisting(items) {
      if (!items.some((item) => item.id === draft.storage_account_id)) draft.storage_account_id = items[0].id;
      replace(
        existing,
        select({
          label: "Linked " + info.place,
          name: "storage_account_id",
          value: draft.storage_account_id,
          options: items.map((item) => ({ value: item.id, label: accountLabel(item) })),
          onChange: (value) => {
            draft.storage_account_id = value;
            parts.stale(flow);
          },
        }),
        catalogField(spec.prefix || { name: "prefix", label: LABELS.prefix }, draft.prefix, (value) => {
          draft.prefix = value;
          fields.prefix.setValue(value);
          parts.stale(flow, true);
        }),
      );
    }
    everyPage((...query) => ctx.api.listStorageAccounts(...query), { limit: null }).then(
      (data) => {
        const items = ((data && data.items) || []).filter((item) => item.type === type);
        if (!items.length) {
          draft.account_mode = "new";
          return;
        }
        drawExisting(items);
        replace(
          mode,
          segmented({
            label: "Which " + info.place,
            value: draft.account_mode,
            options: [
              { value: "new", label: "Link a new " + info.place },
              { value: "existing", label: "Use a linked " + info.place },
            ],
            onChange: (value) => {
              draft.account_mode = value;
              parts.stale(flow);
              replace(shown, value === "existing" ? existing : fresh);
            },
          }),
        );
        if (draft.account_mode === "existing") replace(shown, existing);
      },
      () => {
        draft.account_mode = "new"; // without the list there is nothing to choose from
      },
    );

    body.setAttribute("aria-busy", "false");
    replace(body, mode, shown, h("h3", null, "4. Test access"), parts.tester(flow, fields));
  }

  // The server describes the fields of the type: asked once, with nothing filled in.
  const known = flow.cloudSpecs[type];
  if (known) draw(known);
  else {
    ctx.api.linkStorageAccount({ type }).then(
      (described) => {
        flow.cloudSpecs[type] = described;
        draw(described);
      },
      (err) => {
        if (err && err.cancelled) return;
        draw(null); // the fields still work under their plain names
      },
    );
  }
  return h("div", { class: "conn-step-body stack" }, h("h2", null, "Give Trailgrep read access to the " + info.place), parts.typeSwitch, body);
}
