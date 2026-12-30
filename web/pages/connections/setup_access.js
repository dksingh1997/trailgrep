// The Give access step. For a bucket: where the logs are, the role and policy to create
// (a launch link, CLI commands or Terraform, all filled in), the outputs to paste back,
// and "Test access" with each check's exact failure and its fix. A bucket on Google
// Cloud Storage or a container on Azure Blob Storage is in setup_storage.js. For an API
// pull or a stream: the fields the catalog lists. For HTTP push see setup_send.js.

import { h, replace } from "../../lib/dom.js";
import { everyPage } from "../../lib/listing.js";
import { button, codeBlock, errorPanel, input, kvList, notice, segmented, select, tabs } from "../../components/index.js";
import { accountLabel, draftBody, errorExtra, methodDetail, storageType } from "./model.js";
import { catalogField, checkList, networkChoices, showFieldError } from "./ui.js";
import { cloudAccess, storageChoices } from "./setup_storage.js";

// "Test access" and its answer. Continue runs the test when it has not passed yet and
// moves on only when every check passes.
function tester(flow, fields) {
  const slot = h("div", { class: "conn-test-result", role: "status" });
  const run = async () => {
    go.setBusy(true);
    try {
      const result = await flow.ctx.api.testConnection(draftBody(flow.draft));
      flow.results.test = result;
      show(result);
      return Boolean(result.ok);
    } catch (err) {
      if (err && err.cancelled) return false;
      flow.results.test = null;
      const checks = errorExtra(err, "checks");
      if (showFieldError(fields, err)) replace(slot, notice("Access was not tested: " + err.message, { tone: "danger" }));
      else if (Array.isArray(checks)) replace(slot, notice(err.message, { tone: "danger" }), checkList(checks));
      else replace(slot, errorPanel({ what: "Could not test access", error: err, compact: true, onRetry: run }));
      return false;
    } finally {
      go.setBusy(false);
    }
  };
  const go = button({ label: "Test access", icon: "play", onClick: run });
  function show(result) {
    replace(
      slot,
      result.ok ? notice("Access works: every check passed.", { tone: "ok" }) : notice("Access does not work yet. The first failed check says exactly what to fix.", { tone: "danger" }),
      checkList(result.checks),
    );
  }
  if (flow.results.test) show(flow.results.test);
  if (flow.pendingError) {
    // Create failed on something this step holds: say it here, under its field.
    const err = flow.pendingError;
    const checks = errorExtra(err, "checks");
    flow.pendingError = null;
    if (!showFieldError(fields, err)) replace(slot, notice(err.message, { tone: "danger" }), Array.isArray(checks) ? checkList(checks) : null);
  }
  flow.setContinue({
    onClick: async () => {
      if ((flow.results.test && flow.results.test.ok) || (await run())) flow.next();
    },
  });
  return h("div", { class: "conn-test stack" }, h("div", null, go), slot);
}

// Something the later steps depend on changed: their answers no longer hold.
function stale(flow, keepLink) {
  flow.results = keepLink && flow.results.link ? { link: flow.results.link } : {};
}

// What Trailgrep generated for the bucket: the role, the commands and the template.
function rolePanel(link, permissions) {
  const cf = link.cloudformation || {};
  return h(
    "div",
    { class: "conn-role stack", "data-role": link.role_name },
    (link.missing || []).map((item) => notice(item.setting + " is not set on the server. " + item.fix, { tone: "warn" })),
    kvList([
      { key: "Role to create", value: link.role_name, mono: true, copy: true },
      { key: "Its ARN will be", value: link.role_arn, mono: true, copy: true },
      { key: "External ID", value: link.external_id, mono: true, copy: true },
      { key: "Stack name", value: link.stack_name, mono: true },
      { key: "Region", value: link.region, mono: true },
    ]),
    h("h4", null, "What the role's policy allows"),
    h("ul", { class: "conn-needs" }, (permissions || []).map((line) => h("li", null, line))),
    h("p", { class: "muted small" }, "The role trusts only Trailgrep's service role, and only with this external ID. It can read; it cannot write or delete."),
    h("h4", null, "Create it one of three ways"),
    cf.url ? h("div", { class: "row-wrap" }, button({ label: "Open the template in the AWS console", icon: "external", href: cf.url, external: true, variant: "primary" }), h("span", { class: "muted small" }, cf.note || "")) : notice(cf.note || "A launch link is not available. Use the commands below.", { tone: "info" }),
    tabs({
      label: "Commands",
      tabs: [
        { id: "cli", label: "AWS CLI", render: () => codeBlock((link.cli || []).join("\n\n"), { label: "AWS CLI commands", wrap: true }) },
        { id: "terraform", label: "Terraform", render: () => codeBlock(link.terraform || "", { label: "Terraform" }) },
      ],
    }),
    link.next ? h("p", { class: "conn-role-next" }, link.next) : null,
  );
}

function s3Access(flow) {
  const { draft, source } = flow;
  const detail = methodDetail(source, "s3") || {};
  // Where the files are. Empty takes the source's usual place: Cloud Storage for
  // Google's own logs, Blob Storage for Azure's, Amazon S3 for the rest.
  const types = storageChoices(detail);
  if (types.length && !draft.storage_type) draft.storage_type = detail.default_storage_type || "s3";
  const typeSwitch =
    types.length > 1
      ? segmented({
          label: "Where the log files are",
          value: storageType(draft),
          options: types.map((item) => ({ value: item.type, label: item.label })),
          onChange: (value) => {
            draft.storage_type = value;
            draft.account_mode = "new";
            draft.storage_account_id = "";
            stale(flow);
            flow.redraw();
          },
        })
      : null;
  if (storageType(draft) !== "s3") return cloudAccess(flow, { typeSwitch, tester, stale });
  const spec = {};
  for (const field of detail.fields || []) spec[field.name] = field;
  const account = draft.account;
  const fields = {};
  const set = (name, keepLink) => (value) => {
    account[name] = value;
    stale(flow, keepLink);
  };
  const field = (name, fallbackLabel, keepLink) => {
    fields[name] = catalogField(spec[name] || { name, label: fallbackLabel }, account[name], set(name, keepLink));
    return fields[name];
  };
  fields.account_id = input({ label: "AWS account ID of the bucket", name: "account_id", value: account.account_id, mono: true, hint: "12 digits. Optional: it makes the role's ARN exact before the stack exists.", autocomplete: "off", onInput: set("account_id") });
  fields.prefix = catalogField(spec.prefix || { name: "prefix", label: "Key prefix" }, draft.prefix, (value) => {
    draft.prefix = value;
    stale(flow, true);
  });

  const roleSlot = h("div", { class: "conn-role-slot" });
  const paste = h("div", { class: "stack" });
  function drawPaste() {
    replace(paste, field("role_arn", "Role ARN", true), field("queue_url", "Notification queue URL", true));
  }
  const generate = button({
    label: "Show the role to create",
    onClick: async () => {
      generate.setBusy(true);
      try {
        const body = { bucket: account.bucket.trim(), prefix: (draft.prefix || "").trim() || undefined, region: account.region.trim() || undefined, account_id: account.account_id.trim() || undefined, external_id: account.external_id || undefined };
        const link = await flow.ctx.api.linkStorageAccount(body);
        flow.results.link = link;
        account.external_id = link.external_id;
        if (!account.region && link.region) fields.region.setValue((account.region = link.region));
        if (!account.role_arn && link.role_arn && account.account_id) account.role_arn = link.role_arn;
        replace(roleSlot, rolePanel(link, detail.permissions || source.permissions));
        drawPaste();
        showFieldError(fields, null);
      } catch (err) {
        if (err && err.cancelled) return;
        if (!showFieldError(fields, err)) replace(roleSlot, errorPanel({ what: "Could not prepare the role", error: err, compact: true }));
      } finally {
        generate.setBusy(false);
      }
    },
  });
  if (flow.results.link) replace(roleSlot, rolePanel(flow.results.link, detail.permissions || source.permissions));
  drawPaste();

  const fresh = h(
    "div",
    { class: "stack" },
    h("h3", null, "1. Where the logs are"),
    field("bucket", "Bucket name"),
    field("region", "Bucket region"),
    fields.account_id,
    fields.prefix,
    h("h3", null, "2. Create a read-only role in that AWS account"),
    h("p", { class: "muted" }, "Trailgrep fills in the role, its policy and the external ID. You run one command or open one link."),
    h("div", null, generate),
    roleSlot,
    h("h3", null, "3. Paste what the stack made"),
    paste,
  );

  // A bucket that is already linked needs no new role.
  const existing = h("div", { class: "stack" });
  const mode = h("div", { class: "conn-account-mode" });
  const shown = h("div", null, draft.account_mode === "existing" ? existing : fresh);
  function drawExisting(items) {
    if (!draft.storage_account_id && items.length) draft.storage_account_id = items[0].id;
    replace(
      existing,
      select({
        label: "Linked bucket",
        name: "storage_account_id",
        value: draft.storage_account_id,
        options: items.map((item) => ({ value: item.id, label: accountLabel(item) })),
        onChange: (value) => {
          draft.storage_account_id = value;
          stale(flow);
        },
      }),
      catalogField(spec.prefix || { name: "prefix", label: "Key prefix" }, draft.prefix, (value) => {
        draft.prefix = value;
        fields.prefix.setValue(value);
        stale(flow, true);
      }),
    );
  }
  everyPage((...query) => flow.ctx.api.listStorageAccounts(...query), { limit: null }).then(
    (data) => {
      // A linked Cloud Storage bucket or Azure container is offered under its own type.
      const items = ((data && data.items) || []).filter((item) => (item.type || "s3") === "s3");
      if (!items.length) return;
      drawExisting(items);
      replace(
        mode,
        segmented({
          label: "Which bucket",
          value: draft.account_mode,
          options: [
            { value: "new", label: "Link a new bucket" },
            { value: "existing", label: "Use a linked bucket" },
          ],
          onChange: (value) => {
            draft.account_mode = value;
            stale(flow);
            if (value === "existing") drawExisting(items);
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

  return h("div", { class: "conn-step-body stack" }, h("h2", null, "Give Trailgrep read access to the bucket"), typeSwitch, mode, shown, h("h3", null, draft.account_mode === "existing" ? "Test access" : "4. Test access"), tester(flow, fields));
}

function fieldsAccess(flow) {
  const { draft, source } = flow;
  const detail = methodDetail(source, draft.method) || {};
  const fields = {};
  const controls = (detail.fields || []).map((field) => {
    const onInput = (value) => {
      draft.config[field.name] = value;
      stale(flow);
    };
    if (field.name === "kind" && draft.method === "stream") {
      if (!draft.config.kind) draft.config.kind = "kinesis";
      fields.kind = select({ label: field.label || "Stream type", name: "kind", value: draft.config.kind, options: [{ value: "kinesis", label: "Amazon Kinesis" }, { value: "kafka", label: "Kafka" }], onChange: onInput });
      return fields.kind;
    }
    fields[field.name] = catalogField(field, draft.config[field.name], onInput);
    return fields[field.name];
  });
  return h(
    "div",
    { class: "conn-step-body stack" },
    h("h2", null, draft.method === "pull" ? "Give Trailgrep a read-only credential" : "Point Trailgrep at the stream"),
    (detail.permissions || source.permissions || []).length ? h("div", null, h("h3", null, "The credential needs"), h("ul", { class: "conn-needs" }, (detail.permissions || source.permissions).map((line) => h("li", null, line)))) : null,
    controls.length ? controls : h("p", { class: "muted" }, "This source needs no settings."),
    h("p", { class: "muted small" }, "Secrets are encrypted when saved and never shown again. They are not kept in this browser."),
    // Off unless asked for, and only someone who may change the workspace's settings can ask.
    draft.method === "pull" && flow.ctx.can("settings:write")
      ? h(
          "section",
          { class: "stack conn-network", "aria-labelledby": "conn-network-title" },
          h("h3", { id: "conn-network-title" }, "A service on your own network"),
          h("p", { class: "muted small" }, "Trailgrep calls public https addresses only. Leave both off for a vendor's cloud service."),
          networkChoices(draft.config, (name, checked) => {
            // Left out when off, so a plain connection sends nothing extra.
            if (checked) draft.config[name] = true;
            else delete draft.config[name];
            stale(flow);
          }),
        )
      : null,
    h("h3", null, "Test access"),
    tester(flow, fields),
  );
}

export function accessStep(flow) {
  if (flow.draft.method === "s3") return s3Access(flow);
  return fieldsAccess(flow);
}
