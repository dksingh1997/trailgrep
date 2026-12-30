// Settings, Single sign-on and SCIM: OpenID Connect connections (issuer, client, which
// domains may sign in, which groups map to which roles) and the tokens an identity
// provider uses to create and remove users. /v1/sso-connections and /v1/scim-tokens.
// Reading needs settings:read; changing needs settings:write. Roles come from the
// provider's groups (`group_role_map`) and from any other claim of the ID token
// (`role_mappings`: [{claim, value, roles}]); `require_verified_email` refuses a sign-in
// whose address the provider has not verified.

import { h, replace } from "../../lib/dom.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, checkbox, codeBlock, confirmDialog, emptyState, form, input, kvList, modal, notice, secretInput, textarea, toast } from "../../components/index.js";
import { loader, sectionTitle, settingsPage, withField } from "./layout.js";

const lines = (text) => String(text || "").split(/[\n,]/).map((part) => part.trim()).filter(Boolean);

// "security = analyst, reader" per line <-> {security: ["analyst", "reader"]}
export function mapFromText(text) {
  const out = {};
  for (const line of String(text || "").split("\n")) {
    const at = line.indexOf("=");
    if (at < 1) continue;
    const roles = lines(line.slice(at + 1));
    if (roles.length) out[line.slice(0, at).trim()] = roles;
  }
  return out;
}

export function mapToText(map) {
  return Object.keys(map || {}).map((group) => group + " = " + (map[group] || []).join(", ")).join("\n");
}

// "department is security: analyst" for the card.
export function mappingWords(mappings) {
  return (mappings || []).map((m) => m.claim + " is " + m.value + ": " + (m.roles || []).join(", ")).join("; ");
}

// The rows of `role_mappings` as one form field: a claim, the value it must have and
// the roles that follow. getValue() is the list the server takes; a value that came as
// a number goes back as a number unless it was changed.
export function mappingRows(mappings) {
  const rows = [];
  const body = h("div", { class: "stack mapping-rows" });
  const error = h("p", { class: "field-error", role: "alert", hidden: true });
  const add = button({ label: "Add a mapping", icon: "plus", size: "sm", onClick: () => (addRow({ claim: "", value: "", roles: [] }), draw(), rows[rows.length - 1].claim.control.focus()) });
  const group = h("fieldset", { class: "settings-roles-pick", "data-field": "role_mappings" }, h("legend", null, "Claims to roles"), h("p", { class: "field-hint" }, "Whoever's ID token has the claim with that value gets the roles, at every sign-in. A claim that is a list matches when it contains the value."), body, h("div", null, add), error);

  function addRow(m) {
    const row = { original: m.value };
    row.claim = input({ ariaLabel: "Claim", name: "mapping_claim", value: m.claim || "", mono: true, placeholder: "department" });
    row.value = input({ ariaLabel: "Value", name: "mapping_value", value: m.value === null || m.value === undefined ? "" : String(m.value), mono: true, placeholder: "security" });
    row.roles = input({ ariaLabel: "Roles", name: "mapping_roles", value: (m.roles || []).join(", "), placeholder: "analyst, reader" });
    row.remove = button({ label: "Remove", size: "sm", variant: "ghost", onClick: () => (rows.splice(rows.indexOf(row), 1), draw()) });
    rows.push(row);
  }

  function draw() {
    rows.forEach((row, i) => {
      for (const [part, word] of [["claim", "claim"], ["value", "value"], ["roles", "roles"]]) row[part].control.setAttribute("aria-label", "Mapping " + (i + 1) + ": " + word);
      row.remove.setAttribute("aria-label", "Remove mapping " + (i + 1));
    });
    replace(body, rows.length ? rows.map((row, i) => h("div", { class: "mapping-row", "data-mapping": String(i) }, row.claim, row.value, row.roles, row.remove)) : h("p", { class: "muted small" }, "No claim is mapped."));
  }

  (mappings || []).forEach(addRow);
  draw();
  group.name = "role_mappings";
  // A row that is left wholly empty is not sent.
  group.getValue = () =>
    rows
      .map((row) => {
        const text = row.value.getValue().trim();
        const value = typeof row.original === "number" && text === String(row.original) ? row.original : text;
        return { claim: row.claim.getValue().trim(), value, roles: lines(row.roles.getValue()) };
      })
      .filter((m) => m.claim || m.value !== "" || m.roles.length);
  group.setError = (message) => {
    error.hidden = !message;
    error.textContent = message || "";
    // "role_mappings[1].claim must be ..." names the row and the part.
    const at = /role_mappings\[(\d+)\](?:\.(claim|value|roles))?/.exec(message || "");
    rows.forEach((row, i) => ["claim", "value", "roles"].forEach((part) => (at && Number(at[1]) === i && (!at[2] || at[2] === part) ? row[part].control.setAttribute("aria-invalid", "true") : row[part].control.removeAttribute("aria-invalid"))));
  };
  group.control = add;
  return group;
}

function ssoDialog(ctx, existing, done) {
  const c = existing || { type: "oidc", scopes: ["openid", "email", "profile"], jit: true, enabled: true, default_roles: ["reader"] };
  const mappings = mappingRows(c.role_mappings);
  const dialog = modal({
    title: existing ? "Edit " + existing.name : "Add a single sign-on connection",
    size: "lg",
    body: form({
      fields: [
        input({ label: "Name", name: "name", value: c.name || "", required: true, hint: "Shown on the sign-in button, such as Okta." }),
        input({ label: "Issuer URL", name: "issuer", value: c.issuer || "", required: true, mono: true, hint: "The https address of your identity provider, such as https://example.okta.com." }),
        input({ label: "Client ID", name: "client_id", value: c.client_id || "", required: true, mono: true }),
        secretInput({ label: "Client secret", name: "client_secret", value: c.client_secret, required: !existing }),
        textarea({ label: "Email domains that may sign in", name: "allowed_domains", value: (c.allowed_domains || []).join("\n"), rows: 2, mono: true, hint: "One per line, such as example.com. Empty allows any address the provider vouches for." }),
        input({ label: "Roles for a new user", name: "default_roles", value: (c.default_roles || []).join(", "), hint: "Given when no group below matches. Separate with commas." }),
        input({ label: "Groups claim", name: "groups_claim", value: c.groups_claim || "", mono: true, hint: "The claim that lists the user's groups, usually groups." }),
        textarea({ label: "Group to roles", name: "group_role_map", value: mapToText(c.group_role_map), rows: 3, mono: true, hint: "One group per line: security = analyst, reader. Roles follow the groups at every sign-in." }),
        mappings,
        checkbox({ label: "Only accept an email address the provider has verified", name: "require_verified_email", checked: c.require_verified_email === true, hint: "When off, a sign-in is refused only when the provider says the address is not verified." }),
        checkbox({ label: "Create a user at their first sign-in", name: "jit", checked: c.jit !== false }),
        checkbox({ label: "Enabled", name: "enabled", checked: c.enabled !== false, hint: "When off, nobody can sign in through it." }),
      ],
      submitLabel: existing ? "Save" : "Add connection",
      failLabel: "Could not save the connection",
      secondary: { label: "Cancel", onClick: () => dialog.close() },
      validate: (values) => {
        const at = values.role_mappings.findIndex((m) => !m.claim || m.value === "" || !m.roles.length);
        return at === -1 ? null : { role_mappings: "role_mappings[" + at + "] needs a claim, a value and at least one role. Fill it in or remove it." };
      },
      onSubmit: async (values) => {
        // A save replaces the whole connection, so what this form does not show
        // (username_claim, link_local_users, the endpoints) is sent back as it came.
        const kept = {};
        for (const key of Object.keys(existing || {})) if (!["id", "version", "created_at", "updated_at"].includes(key)) kept[key] = existing[key];
        const body = Object.assign(kept, { name: values.name.trim(), type: "oidc", issuer: values.issuer.trim(), client_id: values.client_id.trim(), client_secret: values.client_secret, scopes: c.scopes, allowed_domains: lines(values.allowed_domains), default_roles: lines(values.default_roles), groups_claim: values.groups_claim.trim() || null, group_role_map: mapFromText(values.group_role_map), role_mappings: values.role_mappings, require_verified_email: values.require_verified_email, jit: values.jit, enabled: values.enabled });
        if (existing) body.version = existing.version;
        const saved = await withField(existing ? ctx.api.updateSsoConnection(existing.id, body) : ctx.api.createSsoConnection(body));
        dialog.close();
        toast("Saved the connection " + saved.name);
        done();
      },
    }),
  });
}

export function render(ctx) {
  const write = ctx.can("settings:write");
  let ssoList = null;
  let scimList = null;

  async function remove(what, name, call, reload) {
    const yes = await confirmDialog({ title: what + " " + name + "?", body: what === "Delete" ? "Nobody can sign in through it afterwards. Users it created stay, and can sign in another way if they have one." : "The identity provider can no longer create, change or remove users with this token.", actionLabel: what, danger: true });
    if (!yes) return;
    try {
      await call();
      toast((what === "Delete" ? "Deleted " : "Revoked ") + name);
      reload();
    } catch (err) {
      if (err && err.cancelled) return;
      toast("Could not " + what.toLowerCase() + " " + name + ": " + err.message, { kind: "error" });
    }
  }

  function scimDialog() {
    const dialog = modal({
      title: "Create a SCIM token",
      body: form({
        fields: [input({ label: "Name", name: "name", required: true, hint: "The identity provider that will use it, such as Okta provisioning." })],
        submitLabel: "Create token",
        failLabel: "Could not create the token",
        secondary: { label: "Cancel", onClick: () => dialog.close() },
        onSubmit: async (values) => {
          const made = await withField(ctx.api.createScimToken({ name: values.name.trim() }));
          dialog.close();
          const shown = modal({
            title: "Copy the token now",
            dismissable: false,
            body: h("div", { class: "stack", "data-token": made.id }, notice("This is the only time the token is shown.", { tone: "warn" }), codeBlock(made.token, { label: "SCIM token", wrap: true }), kvList([{ key: "SCIM base URL", value: made.base_url, mono: true, copy: true }, { key: "Expires", value: made.expires_at ? made.expires_at.slice(0, 10) : "Never" }]), h("p", { class: "muted small" }, "In the identity provider, choose SCIM 2.0 with a bearer token and paste both.")),
            footer: [button({ label: "I have copied it", variant: "primary", onClick: () => (shown.close(), scimList.reload()) })],
          });
        },
      }),
    });
  }

  return settingsPage(ctx, "sso", { title: "Single sign-on and SCIM" }, () => {
    ssoList = loader({
      what: "Could not load single sign-on connections",
      noun: "single sign-on",
      rows: ["connection", "connections"],
      load: (from) => everyPage((query) => ctx.api.listSsoConnections(query), { from }),
      draw: (data) => {
        const items = (data && data.items) || [];
        if (!items.length) return emptyState({ title: "Single sign-on is not set up", body: "People sign in with a password. Add an OpenID Connect connection to let them sign in through Okta, Entra ID, Google or another provider.", action: write ? { label: "Add a connection", onClick: () => ssoDialog(ctx, null, () => ssoList.reload()) } : null, note: write ? null : "Setting it up needs the permission settings:write." });
        return h(
          "ul",
          { class: "settings-list" },
          items.map((c) =>
            h(
              "li",
              { class: "card card-pad stack", "data-sso": c.id },
              h("div", { class: "row-between" }, h("div", { class: "row" }, h("h3", null, c.name), badge(c.enabled ? "Enabled" : "Off", { tone: c.enabled ? "ok" : "neutral" }), badge("OpenID Connect")), write ? h("div", { class: "row" }, button({ label: "Edit", ariaLabel: "Edit " + c.name, size: "sm", onClick: () => ssoDialog(ctx, c, () => ssoList.reload()) }), button({ label: "Delete", ariaLabel: "Delete " + c.name, size: "sm", variant: "danger", onClick: () => remove("Delete", c.name, () => ctx.api.deleteSsoConnection(c.id), () => ssoList.reload()) })) : null),
              kvList([
                { key: "Issuer", value: c.issuer, mono: true },
                { key: "Client ID", value: c.client_id, mono: true },
                { key: "Client secret", value: c.client_secret },
                { key: "Who may sign in", value: (c.allowed_domains || []).length ? "Addresses at " + c.allowed_domains.join(", ") : "Any address the provider vouches for" },
                { key: "New users", value: c.jit ? "Created at first sign-in with the roles " + ((c.default_roles || []).join(", ") || "none") : "Must be invited first" },
                { key: "Groups to roles", value: Object.keys(c.group_role_map || {}).length ? Object.keys(c.group_role_map).map((g) => g + " gets " + c.group_role_map[g].join(", ")).join("; ") : "No group mapping" },
                { key: "Claims to roles", value: (c.role_mappings || []).length ? mappingWords(c.role_mappings) : "No claim mapping" },
                { key: "Email address", value: c.require_verified_email === true ? "Must be verified by the provider" : "Refused only when the provider says it is not verified" },
              ]),
            ),
          ),
        );
      },
    });
    scimList = loader({
      what: "Could not load SCIM tokens",
      noun: "SCIM tokens",
      rows: ["SCIM token", "SCIM tokens"],
      load: (from) => everyPage((query) => ctx.api.listScimTokens(query), { from }),
      draw: (data) => {
        const items = (data && data.items) || [];
        if (!items.length) return emptyState({ compact: true, title: "No SCIM token", body: "With a token, your identity provider creates users when they join and deactivates them when they leave.", secondary: write ? { label: "Create a SCIM token", onClick: scimDialog } : null, note: write ? "Optional. Set up single sign-on first." : "Creating one needs the permission settings:write." });
        return h(
          "ul",
          { class: "settings-list" },
          items.map((t) => h("li", { class: "card card-pad row-between", "data-scim": t.id }, h("div", null, h("span", { class: "strong" }, t.name), h("span", { class: "muted small mono" }, " " + t.prefix + "\u2026"), h("span", { class: "muted small" }, t.expires_at ? " expires " + t.expires_at.slice(0, 10) : "")), write ? button({ label: "Revoke", ariaLabel: "Revoke " + t.name, size: "sm", variant: "danger", onClick: () => remove("Revoke", t.name, () => ctx.api.deleteScimToken(t.id), () => scimList.reload()) }) : null)),
        );
      },
    });
    return h(
      "div",
      { class: "stack-lg" },
      write ? null : notice("Your role can view these settings and cannot change them.", { tone: "info" }),
      h("section", { class: "stack" }, h("div", { class: "row-between" }, sectionTitle("Sign-in connections"), write ? button({ label: "Add a connection", icon: "plus", onClick: () => ssoDialog(ctx, null, () => ssoList.reload()) }) : null), ssoList),
      h("section", { class: "stack" }, h("div", { class: "row-between" }, sectionTitle("SCIM provisioning"), write ? button({ label: "Create a SCIM token", icon: "plus", onClick: scimDialog }) : null), scimList),
    );
  });
}
