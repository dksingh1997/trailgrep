// Settings, Roles: every role with what it can do and see in one line, and the way to
// its editor. GET /v1/roles, GET /v1/permissions, DELETE /v1/roles/{id}.

import { h } from "../../lib/dom.js";
import { everyPage } from "../../lib/listing.js";
import { badge, button, confirmByTyping, toast } from "../../components/index.js";
import { loader, settingsPage } from "./layout.js";
import { roleSummary } from "./role_model.js";

export function render(ctx) {
  const manage = ctx.can("users:manage");
  let list = null;

  function remove(role) {
    confirmByTyping({
      title: "Delete the role " + role.name,
      body: role.user_count ? "It is held by " + role.user_count + " users; the server refuses to delete a role that is in use. Give them another role first." : "Nobody holds this role. Deleting it cannot be undone. Type its name to confirm.",
      expected: role.name,
      actionLabel: "Delete",
      onConfirm: async () => {
        await ctx.api.deleteRole(role.id);
        toast("Deleted the role " + role.name);
        list.reload();
      },
    });
  }

  return settingsPage(ctx, "roles", { actions: manage ? [button({ label: "New role", icon: "plus", variant: "primary", href: ctx.href("/settings/roles/new") })] : [] }, () => {
    list = loader({
      what: "Could not load roles",
      noun: "roles",
      rows: ["role", "roles"],
      read: ([roles]) => roles,
      load: (from) => Promise.all([everyPage((query) => ctx.api.listRoles(query), { limit: 200, from }), ctx.api.getPermissions()]),
      draw: ([roles, permissions]) => {
        const catalog = (permissions && permissions.items) || [];
        return h(
          "ul",
          { class: "settings-roles" },
          ((roles && roles.items) || []).map((role) =>
            h(
              "li",
              { class: "card card-pad settings-role", "data-role": role.id },
              h(
                "div",
                { class: "row-between" },
                h("div", { class: "row-wrap" }, h("h2", { class: "settings-role-name" }, h("a", { href: ctx.href("/settings/roles/" + encodeURIComponent(role.id)) }, role.name)), role.builtin ? badge("Built in", { tone: "neutral" }) : badge("Custom", { tone: "info" }), h("span", { class: "muted small" }, (role.user_count || 0) + (role.user_count === 1 ? " user" : " users"))),
                h(
                  "div",
                  { class: "row" },
                  button({ label: role.builtin || !manage ? "View" : "Edit", ariaLabel: (role.builtin || !manage ? "View the role " : "Edit the role ") + role.name, size: "sm", href: ctx.href("/settings/roles/" + encodeURIComponent(role.id)) }),
                  manage ? button({ label: "Duplicate", ariaLabel: "Duplicate the role " + role.name, size: "sm", href: ctx.href("/settings/roles/new", { from: role.id }) }) : null,
                  manage && !role.builtin ? button({ label: "Delete", ariaLabel: "Delete the role " + role.name, size: "sm", variant: "danger", onClick: () => remove(role) }) : null,
                ),
              ),
              role.description ? h("p", { class: "settings-role-about" }, role.description) : null,
              h("p", { class: "muted small settings-role-summary" }, roleSummary(role, catalog) + "."),
            ),
          ),
        );
      },
    });
    return list;
  });
}
