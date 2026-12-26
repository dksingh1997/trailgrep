// One connection (docs/spec/product.md section 5.3): health now, how to send to it (a
// push connection), the events it skipped, settings, backfills, and the actions: pause,
// resume, rotate credentials, delete with a typed confirmation.

import { h, replace } from "../../lib/dom.js";
import { button, checkbox, confirmByTyping, confirmDialog, errorPanel, input, kvList, modal, notice, secretInput, segmented, skeleton, tabs, toast } from "../../components/index.js";
import { connectionStatus, errorExtra, methodLabel } from "./model.js";
import { checkList, loader, pageHead, showFieldError, statusOf } from "./ui.js";
import { backfillsPanel, healthPanel, settingsPanel } from "./detail_parts.js";
import { rulesOffer } from "./rules_offer.js";
import { sendingPanel } from "./detail_send.js";
import { firstEvent } from "./first_event.js";
import { rejectSummary } from "./intake_model.js";
import { rejectsPanel } from "./rejects.js";

const TABS = ["health", "sending", "skipped", "settings", "backfills"];

// Rotate credentials. Push: a new token, shown once. Pull, stream and bucket: the new
// credentials are checked before they replace the old ones, and a failed check changes
// nothing.
function rotateDialog(ctx, connection, done) {
  const method = connection.method;
  const account = connection.storage_account || {};
  const fields = {};
  const result = h("div", { class: "conn-rotate-result" });
  const controls = [];
  if (method === "push") {
    fields.revoke_old = checkbox({ label: "Stop accepting the old token now", name: "revoke_old", hint: "Use this when the token leaked. Otherwise both tokens work until the new one is first used, so no event is lost." });
    controls.push(h("p", null, "Trailgrep makes a new token and shows it once. Put it into the sender, then the old one stops working."), fields.revoke_old);
  } else if (method === "s3" && account.type === "gcs") {
    fields.access_key_id = input({ label: "New HMAC access ID", name: "access_key_id", mono: true, required: true, autocomplete: "off" });
    fields.secret_access_key = secretInput({ label: "New HMAC secret", name: "secret_access_key", required: true });
    fields.storage_account = fields.access_key_id;
    controls.push(h("p", null, "The new HMAC key is tested against the bucket before it replaces the old one. If the test fails the connection keeps using the old one."), fields.access_key_id, fields.secret_access_key);
  } else if (method === "s3" && account.type === "azure") {
    // One secret signs in: a SAS token or the storage account key.
    let which = (connection.credential || {}).kind === "account_key" ? "account_key" : "sas_token";
    const slot = h("div", { class: "stack" });
    const draw = () => {
      for (const name of ["sas_token", "account_key", "credential_expires_at", "storage_account"]) delete fields[name];
      fields[which] = secretInput({ label: which === "sas_token" ? "New SAS token" : "New storage account key", name: which, required: true });
      fields.storage_account = fields[which];
      if (which === "sas_token") fields.credential_expires_at = input({ label: "The token stops working on", name: "credential_expires_at", type: "date", hint: "For a token made from a stored access policy, which does not say when it ends. Leave empty for a token that carries its own expiry." });
      replace(slot, fields[which], fields.credential_expires_at || null);
    };
    draw();
    controls.push(
      h("p", null, "The new credential is tested against the container before it replaces the old one. If the test fails the connection keeps using the old one."),
      segmented({
        label: "Sign in with",
        value: which,
        options: [
          { value: "sas_token", label: "A SAS token" },
          { value: "account_key", label: "The storage account key" },
        ],
        onChange: (value) => {
          which = value;
          draw();
        },
      }),
      slot,
    );
  } else if (method === "s3") {
    fields.role_arn = input({ label: "New role ARN", name: "role_arn", mono: true, hint: "Leave empty to keep the role and change only the external ID." });
    fields.external_id = input({ label: "New external ID", name: "external_id", mono: true, hint: "Leave empty to keep the one in use." });
    controls.push(h("p", null, "The new role is tested against the bucket before it replaces the old one."), fields.role_arn, fields.external_id);
  } else {
    const names = (connection.config && connection.config.secret_fields) || [];
    for (const name of names.length ? names : ["api_token"]) {
      fields[name] = secretInput({ label: "New " + name.replace(/_/g, " "), name, required: true });
      controls.push(fields[name]);
    }
    controls.unshift(h("p", null, "The new credential is tested against the vendor before it replaces the old one. If the test fails the connection keeps using the old one."));
  }
  const act = button({
    label: "Rotate",
    variant: "primary",
    onClick: async () => {
      const body = {};
      if (method === "push") body.revoke_old = fields.revoke_old.getValue();
      else if (method === "s3" && (account.type === "gcs" || account.type === "azure")) {
        for (const name of ["access_key_id", "secret_access_key", "sas_token", "account_key"]) if (fields[name] && fields[name].getValue().trim()) body[name] = fields[name].getValue().trim();
        const until = fields.credential_expires_at ? fields.credential_expires_at.getValue() : "";
        if (until) body.credential_expires_at = until + "T00:00:00Z";
      } else if (method === "s3") {
        for (const name of ["role_arn", "external_id"]) if (fields[name].getValue().trim()) body[name] = fields[name].getValue().trim();
      } else {
        body.config = {};
        for (const name of Object.keys(fields)) if (fields[name].getValue()) body.config[name] = fields[name].getValue();
      }
      act.setBusy(true);
      try {
        const answer = await ctx.api.rotateConnection(connection.id, body);
        const token = answer.secret || (answer.receiver && answer.receiver.token);
        toast("Credentials rotated for " + connection.name);
        if (token) {
          replace(result, notice("Copy the new token now. It is shown only this once.", { tone: "warn" }), kvList([{ key: "New token", value: token, mono: true, copy: true }, { key: "Endpoint", value: answer.receiver && answer.receiver.url, mono: true, copy: true }]), answer.rotation ? h("p", { class: "small" }, answer.rotation.replace(/ Send "revoke_old".*$/, "")) : null);
          act.hidden = true;
          cancel.querySelector(".btn-label").textContent = "Done";
        } else {
          dialog.close();
        }
        done();
      } catch (err) {
        if (err && err.cancelled) return;
        const checks = errorExtra(err, "checks");
        const named = showFieldError(fields, err);
        if (Array.isArray(checks)) replace(result, notice(err.message, { tone: "danger" }), checkList(checks));
        else if (!named) replace(result, errorPanel({ what: "Could not rotate the credentials", error: err, compact: true }));
      } finally {
        act.setBusy(false);
      }
    },
  });
  const cancel = button({ label: "Cancel", onClick: () => dialog.close() });
  const dialog = modal({ title: "Rotate credentials of " + connection.name, body: h("div", { class: "stack" }, controls, result), footer: [cancel, act] });
  return dialog;
}

export function render(ctx) {
  const id = ctx.params.id;
  const state = { ctx, connection: null, strip: null, waiter: null };
  const stopWaiting = () => {
    if (state.waiter) state.waiter.stop();
    state.waiter = null;
  };
  const canWrite = ctx.can("connections:write");

  async function act(label, call, message) {
    try {
      const answer = await call();
      toast(message(answer));
      main.reload();
    } catch (err) {
      if (err && err.cancelled) return;
      toast("Could not " + label + ": " + ((err && err.message) || "the server did not say why"), { kind: "error" });
    }
  }

  function actions(connection) {
    if (!canWrite) return [];
    const paused = connection.state === "paused";
    return [
      paused
        ? button({ label: "Resume", icon: "play", onClick: () => act("resume", () => ctx.api.resumeConnection(id), () => "Resumed " + connection.name + ". It continues from where it stopped.") })
        : button({
            label: "Pause",
            onClick: async () => {
              const yes = await confirmDialog({ title: "Pause " + connection.name + "?", body: "Collection stops and pushed events are refused until you resume. Resuming continues from where it stopped, so nothing is skipped.", actionLabel: "Pause" });
              if (yes) act("pause", () => ctx.api.pauseConnection(id), () => "Paused " + connection.name);
            },
          }),
      button({ label: "Rotate credentials", icon: "key", onClick: () => rotateDialog(ctx, connection, () => main.reload()) }),
      button({
        label: "Delete",
        variant: "danger",
        onClick: () =>
          confirmByTyping({
            title: "Delete " + connection.name,
            body: h("div", { class: "stack" }, h("p", null, "This removes the connection, its backfills and its rules for where events go. Collection stops at once."), h("p", null, "The events already indexed stay in the index " + (connection.index || "") + ". Type the connection's name to confirm.")),
            expected: connection.name,
            actionLabel: "Delete",
            // The server wants the name in the request body, as a guard of its own.
            onConfirm: async () => {
              const answer = await ctx.api.deleteConnection(id, null, { body: { name: connection.name } });
              toast("Deleted " + connection.name + ". " + ((answer && answer.note) || "").replace(/ Delete them with.*$/, ""));
              ctx.navigate("/connections");
            },
          }),
      }),
    ];
  }

  const main = loader({
    what: "Could not load the connection",
    noun: "this connection",
    skeleton: () => h("div", { class: "stack" }, skeleton({ lines: 2 }), skeleton({ kind: "chart", height: 180 })),
    load: () => ctx.api.getConnection(id),
    draw: (connection) => {
      state.connection = connection;
      stopWaiting();
      const status = connectionStatus(connection);
      const wanted = TABS.includes(state.ctx.query.tab) ? state.ctx.query.tab : "health";
      const skipped = rejectSummary(connection).count;
      const list = [{ id: "health", label: "Health", render: () => healthPanel(state.ctx, connection) }];
      if (connection.method === "push" && connection.receiver) list.push({ id: "sending", label: "Sending", render: () => sendingPanel(state.ctx, connection) });
      list.push({ id: "skipped", label: "Skipped events", count: skipped || undefined, render: () => rejectsPanel(state.ctx, connection, { onCleared: () => main.reload() }) });
      list.push({ id: "settings", label: "Settings", render: () => settingsPanel(state.ctx, connection, () => main.reload()) });
      if (connection.method === "s3") list.push({ id: "backfills", label: "Backfills", render: () => backfillsPanel(state.ctx, connection) });
      state.strip = tabs({ label: connection.name, active: list.some((t) => t.id === wanted) ? wanted : "health", tabs: list, onChange: (tab) => state.ctx.setQuery({ tab: tab === "health" ? null : tab, reason: null }, { push: true }) });
      const statusLine = (c) => [statusOf(c), h("span", { class: "muted" }, c.reason || ""), c.index ? h("a", { href: state.ctx.href("/search", { q: "_index=" + c.index }) }, "Search its events") : null];
      const statusSlot = h("div", { class: "row-wrap conn-detail-status" }, statusLine(connection));
      // A push connection nothing has arrived for is watched: the first event shows here
      // as soon as it lands, without a reload.
      if (status === "waiting" && connection.method === "push") state.waiter = firstEvent(state.ctx, connection, { onArrived: (current) => replace(statusSlot, statusLine(current)) });
      return h(
        "div",
        { class: "stack-lg", "data-connection": connection.id },
        pageHead(connection.name, (connection.source_name || connection.source_type) + ", by " + methodLabel(connection.method).toLowerCase() + ", into the index " + (connection.index || "?"), actions(connection)),
        statusSlot,
        state.ctx.query.created ? notice("Connected. The first events usually show here within a few minutes.", { tone: "ok" }) : null,
        state.waiter
          ? h("div", { class: "stack" }, connection.receiver ? h("p", { class: "muted small" }, "Send a first event with the token you copied. ", h("a", { href: state.ctx.href("/connections/" + encodeURIComponent(connection.id), { tab: "sending" }) }, "Settings for the sender")) : null, state.waiter)
          : status === "waiting"
            ? notice("Nothing has arrived yet. This page updates when the first events land.", { tone: "info" })
            : null,
        rulesOffer(state.ctx, connection, { onDone: () => main.reload() }),
        state.strip,
      );
    },
  });

  const el = h("div", { class: "page connections-detail" }, h("p", { class: "small" }, h("a", { href: ctx.href("/connections") }, "All connections")), main);
  return {
    el,
    update(next) {
      state.ctx = next;
      if (state.strip) state.strip.select(TABS.includes(next.query.tab) ? next.query.tab : "health");
    },
    destroy() {
      stopWaiting();
    },
  };
}
