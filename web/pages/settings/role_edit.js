// Settings, one role (#/settings/roles/<id>, or /new, or /new?from=<id> to copy): the
// permission matrix, the data scope (index patterns, a restriction filter, masked
// fields) and, beside them, what the role can and cannot see in plain words, updated as
// boxes are ticked. Built-in roles are shown read-only.

import { h, replace } from "../../lib/dom.js";
import { button, errorPanel, input, notice, textarea, toast } from "../../components/index.js";
import { errorExtra, loader, settingsPage } from "./layout.js";
import { actionLabel, describeRole, expand, matrix, roleBody, scopeOf } from "./role_model.js";

export function render(ctx) {
  const id = ctx.params.id;
  const isNew = id === "new";
  const from = isNew ? ctx.query.from : null;
  const manage = ctx.can("users:manage");

  function editor(role, catalog) {
    const locked = !manage || (!isNew && role.builtin);
    const table = matrix(catalog);
    const held = new Set(isNew && !from ? ["query:run"] : expand(role.permissions || [], catalog));
    const scope = isNew && !from ? { indexes: ["*"], restriction_filter: null, masked_fields: [] } : scopeOf(role);
    const words = h("div", { class: "settings-words card card-pad", role: "region", "aria-label": "In plain words", "aria-live": "polite" });
    const errorSlot = h("div", null);

    const name = input({ label: "Name", name: "name", value: isNew ? (from ? role.name + "-copy" : "") : role.name, required: true, mono: true, readOnly: !isNew, hint: isNew ? "Lower-case letters, digits, hyphens and underscores. It cannot be changed later." : "A role keeps its name for life." });
    const about = input({ label: "Description", name: "description", value: role.description || "", readOnly: locked, hint: "Who this role is for." });
    const indexes = textarea({ label: "Index patterns", name: "indexes", value: scope.indexes.join("\n"), rows: 3, mono: true, hint: "One per line. * is every index, aws-* is every index whose name starts with aws-. An index that matches nothing here is invisible to the role.", onInput: draw });
    const filter = input({ label: "Restriction filter", name: "restriction_filter", value: scope.restriction_filter || "", mono: true, hint: "A search filter added to everything the role runs, such as cloud.account.id=111122223333. Empty means no restriction.", onInput: draw });
    const masked = textarea({ label: "Masked fields", name: "masked_fields", value: scope.masked_fields.join("\n"), rows: 3, mono: true, hint: "One per line; *.email masks every field named email. Masked values are hidden and cannot be searched.", onInput: draw });
    const fields = { name, description: about, indexes, restriction_filter: filter, masked_fields: masked };
    if (locked) for (const f of [indexes, filter, masked]) f.control.readOnly = true;

    function current() {
      return roleBody({ name: name.getValue(), description: about.getValue(), permissions: Array.from(held), indexes: indexes.getValue(), restriction_filter: filter.getValue(), masked_fields: masked.getValue() });
    }

    function draw() {
      const d = describeRole(current(), catalog);
      const list = (title, items, empty, key) => h("section", { "data-words": key }, h("h3", null, title), items.length ? h("ul", null, items.map((line) => h("li", null, line))) : h("p", { class: "muted" }, empty));
      replace(words, h("h2", { class: "settings-h2" }, "In plain words"), list("What it sees", d.sees, "", "sees"), list("What it can do", d.can, "Nothing: no permission is ticked.", "can"), list("What it cannot do", d.cannot, "Nothing is withheld: this role can do everything.", "cannot"));
    }

    const grid = h(
      "table",
      { class: "settings-matrix", "aria-label": "Permissions" },
      h("thead", null, h("tr", null, h("th", { scope: "col" }, "Area"), table.actions.map((action) => h("th", { scope: "col" }, actionLabel(action))))),
      h(
        "tbody",
        null,
        table.rows.map((row) =>
          h(
            "tr",
            null,
            h("th", { scope: "row" }, row.label),
            table.actions.map((action) => {
              const cell = row.cells[action];
              if (!cell) return h("td", { class: "settings-matrix-none" }, h("span", { class: "sr-only" }, "Does not apply"));
              const box = h("input", { type: "checkbox", name: "perm:" + cell.name, "aria-label": row.label + ": " + actionLabel(action).toLowerCase(), title: cell.description, disabled: locked });
              box.checked = held.has(cell.name);
              box.addEventListener("change", () => {
                if (box.checked) held.add(cell.name);
                else held.delete(cell.name);
                draw();
              });
              return h("td", null, box);
            }),
          ),
        ),
      ),
    );

    const save = button({
      label: isNew ? "Create role" : "Save role",
      variant: "primary",
      onClick: async () => {
        for (const key of Object.keys(fields)) fields[key].setError(null);
        replace(errorSlot);
        const body = current();
        if (!body.name) {
          name.setError("Give the role a name.");
          name.control.focus();
          return;
        }
        save.setBusy(true);
        try {
          const saved = isNew ? await ctx.api.createRole(body) : await ctx.api.updateRole(id, Object.assign(body, { version: role.version }));
          toast((isNew ? "Created the role " : "Saved the role ") + saved.name);
          ctx.navigate("/settings/roles");
        } catch (err) {
          if (err && err.cancelled) return;
          const field = errorExtra(err, "field");
          const target = fields[field === "id" ? "name" : field];
          if (target) {
            target.setError(err.message);
            target.control.focus();
          } else {
            replace(errorSlot, errorPanel({ what: isNew ? "Could not create the role" : "Could not save the role", error: err, compact: true }), field ? h("p", { class: "small" }, "The field to fix: ", h("code", null, field)) : null);
          }
        } finally {
          save.setBusy(false);
        }
      },
    });

    draw();
    return h(
      "div",
      { class: "settings-role-edit" },
      h(
        "div",
        { class: "stack-lg" },
        locked ? notice(role.builtin ? "This is a built-in role and cannot be changed. Duplicate it to make your own version." : "Your role can view roles and cannot change them.", { tone: "info", action: role.builtin && manage ? { label: "Duplicate", href: ctx.href("/settings/roles/new", { from: role.id }) } : null }) : null,
        h("section", { class: "stack" }, name, about),
        h("section", { class: "stack" }, h("h2", { class: "settings-h2" }, "What it can do"), h("div", { class: "settings-matrix-wrap" }, grid)),
        h("section", { class: "stack" }, h("h2", { class: "settings-h2" }, "Which data it can see"), indexes, filter, masked),
        errorSlot,
        h("div", { class: "row" }, locked ? null : save, button({ label: locked ? "Back to roles" : "Cancel", href: ctx.href("/settings/roles") })),
      ),
      words,
    );
  }

  const title = isNew ? "New role" : "Role: " + id;
  return settingsPage(ctx, "roles", { title, lead: "A role is a set of permissions and a data scope. A user with several roles gets all of their permissions." }, () => {
    if (isNew && !manage) return notice("Your role cannot create roles.", { tone: "warn" });
    return loader({
      what: "Could not load the role",
      noun: "this role",
      load: () => Promise.all([isNew && !from ? Promise.resolve({ permissions: [] }) : ctx.api.getRole(isNew ? from : id), ctx.api.getPermissions()]),
      draw: ([role, permissions]) => editor(role, (permissions && permissions.items) || []),
    });
  });
}
