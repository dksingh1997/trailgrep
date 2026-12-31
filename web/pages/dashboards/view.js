// One dashboard: its panels run over the global time range
// (POST /v1/dashboards/{id}/run). Variables live in the URL as var.<name>=value, so a
// link opens the same view. Each panel opens its query in Search.
//
// Under the head the page says whose the dashboard is, who can see it and who can change
// it. Its owner changes that ("Change sharing", PATCH /v1/dashboards/{id}) and is the
// only one who deletes it; a role named as an editor changes the panels; anyone else who
// may write takes ownership first.

import { h, debounce } from "../../lib/dom.js";
import { formatNumber } from "../../lib/format.js";
import { apiRange, rangeLabel } from "../../lib/time.js";
import { dataOutside, jumpOffer } from "../search/jump.js";
import { badge, button, confirmByTyping, emptyState, form, input, modal, notice, select, toast, confirmDialog } from "../../components/index.js";
import { act, errInfo, fieldError, loadFailure, noAccess, pageHead, patchedQuery, stateSlot } from "../alerts/kit.js";
import { panelCard, panelIsEmpty } from "./panels.js";
import { ONLY_OWNER, sharingBar, sharingDialog } from "./share.js";

const VAR = "var.";

// What a variable says when its choices are a part of the values: the server listed
// the first of them (`truncated`, `total_options`), or the query that gives them was
// stopped by a limit (`partial`). Null for a list that is whole.
export function variableCutText(v) {
  if (!v) return null;
  const listed = (v.options || []).length;
  const parts = [];
  if (v.truncated) parts.push("The first " + formatNumber(listed) + (v.total_options ? " of " + formatNumber(v.total_options) : "") + " values are listed.");
  if (v.partial) parts.push("The query of this list was stopped by a limit, so values may be missing.");
  return parts.length ? parts.join(" ") : null;
}

// What a variable says when it has no list to choose from although it is one: the
// reason the server gives when its query failed (`error`), or that its query returned
// nothing. Null for a text variable and for a list that has choices. The box under it
// still takes a value that is typed.
export function variableProblemText(v) {
  if (!v) return null;
  if (v.error) {
    const err = v.error;
    return "The choices could not be listed. " + String(err.message || "The query of this variable failed.") + (typeof err.position === "number" ? " At character " + err.position + " of its query." : "") + " Type a value, or fix the query of the variable.";
  }
  if (v.type === "query" && (v.options || []).length === 0) return "The query of this list returned no values in this time range. Type a value, or widen the time range.";
  return null;
}

export function variablesFromQuery(query) {
  const out = {};
  for (const key of Object.keys(query || {})) if (key.startsWith(VAR) && query[key] !== "") out[key.slice(VAR.length)] = query[key];
  return out;
}

export function render(context) {
  let ctx = context;
  const id = ctx.params.id;
  const head = pageHead({ title: "Dashboard", crumbs: [{ label: "Dashboards", href: ctx.href("/dashboards") }, { label: "Dashboard" }] });
  const varBar = h("div", { class: "dashboards-vars", role: "group", "aria-label": "Variables", hidden: true });
  const status = h("p", { class: "dashboards-status muted", "aria-live": "polite" });
  const slot = stateSlot({ class: "dashboards-view", skeleton: { kind: "chart", height: 320 } });
  const shareSlot = h("div", { class: "dashboards-sharing", hidden: true });
  const el = h("div", { class: "page dashboards-page" }, head, shareSlot, varBar, status, slot);
  if (!ctx.can("dashboards:read")) {
    slot.fail(noAccess(ctx, { what: "see dashboards", needs: "dashboards:read" }));
    return el;
  }

  const canWrite = ctx.can("dashboards:write");
  const me = ((ctx.store && ctx.store.get("me")) || {}).user || {};
  let dash = null;

  // The server says whose it is (`is_owner`); the comparison is for an answer without it.
  function owns() {
    if (typeof dash.is_owner === "boolean") return dash.is_owner;
    return Boolean((me.id && dash.owner_id === me.id) || (dash.owner && [me.username, me.name].includes(dash.owner)));
  }

  function changeSharing(event) {
    return act(event.currentTarget, "open the sharing of the dashboard", () =>
      sharingDialog(ctx, {
        item: dash,
        save: (body) => ctx.api.patchDashboard(id, Object.assign(body, typeof dash.version === "number" ? { version: dash.version } : null)),
        onSaved: (saved) => {
          dash = Object.assign({}, dash, saved);
          drawHead();
        },
      }),
    );
  }

  function drawHead() {
    head.setTitle(dash.name);
    head.setSubtitle(dash.description || "");
    head.setActions(dash.builtin ? badge("Built-in") : null, ...actions());
    const mine = owns();
    shareSlot.replaceChildren(sharingBar(dash, { mine, admin: ctx.can("settings:write"), onChange: canWrite && mine ? changeSharing : null, reason: canWrite && !mine ? ONLY_OWNER + " Take ownership to change it." : null }));
    shareSlot.hidden = false;
  }
  let vars = variablesFromQuery(ctx.query);
  let range = ctx.store.get("timeRange") || { start: "-24h", end: "now" };
  let varsDrawn = "";

  function setVar(name, value) {
    const patch = { [VAR + name]: value === "" || value === "__all" ? null : value };
    const next = patchedQuery(ctx.query, patch);
    ctx.setQuery(patch, { push: false });
    vars = variablesFromQuery(next);
    run(false);
  }

  // The variables as the run reports them: options for lists, the value in use.
  function drawVars(list) {
    const shown = (list || []).filter((v) => v && v.name);
    const key = JSON.stringify(shown.map((v) => [v.name, v.type, (v.options || []).length, variableCutText(v), variableProblemText(v)]));
    varBar.hidden = shown.length === 0;
    if (key === varsDrawn) return;
    varsDrawn = key;
    varBar.replaceChildren(
      ...shown.map((v) => {
        const label = v.label || v.name;
        const current = vars[v.name] === undefined ? "" : vars[v.name];
        if ((v.options || []).length) {
          const options = (v.all ? [{ value: "__all", label: "All" }] : []).concat(v.options.map((o) => (typeof o === "object" ? { value: String(o.value), label: String(o.label || o.value) } : { value: String(o), label: String(o) })));
          const picker = select({ label, name: VAR + v.name, value: current || (v.all ? "__all" : options[0].value), options, onChange: (value) => setVar(v.name, value) });
          // Choices that are a part of the values say so beside the list.
          const cut = variableCutText(v);
          return cut ? h("div", { class: "dashboards-var" }, picker, h("p", { class: "muted small", role: "note", dataset: { cut: "true" } }, cut)) : picker;
        }
        const typed = input({ label, name: VAR + v.name, value: current, placeholder: v.all ? "All" : "", onInput: debounce((value) => setVar(v.name, value.trim()), 400) });
        // A list that could not be made is not drawn as if it were a text variable: the
        // reason stands beside the box.
        const problem = variableProblemText(v);
        return problem ? h("div", { class: "dashboards-var" }, typed, h("p", { class: "dashboards-var-problem small" + (v.error ? "" : " muted"), role: v.error ? "alert" : "note", dataset: { problem: v.error ? "error" : "empty" } }, problem)) : typed;
      }),
    );
  }

  function drawPanels(result) {
    const defs = new Map((dash.panels || []).map((p) => [p.id, p]));
    const panels = (result.panels || []).map((p) => Object.assign({}, defs.get(p.id) || {}, p));
    if (panels.length === 0) {
      slot.show(
        emptyState({
          icon: "dashboard",
          title: "This dashboard has no panels yet",
          body: "A panel is a query and a chart.",
          action: canWrite ? { label: "Add panels", href: ctx.href("/dashboards/" + encodeURIComponent(id) + "/edit") } : null,
          note: canWrite ? null : "Ask someone who can edit dashboards to add panels.",
        }),
      );
      return;
    }
    const failed = result.errors || 0;
    const offer = h("div", { class: "dashboards-jump" });
    slot.show(failed ? notice(failed + (failed === 1 ? " panel" : " panels") + " could not run. Each says why.", { tone: "warn" }) : null, offer, h("div", { class: "dashboards-grid" }, panels.map((p) => panelCard(ctx, p))));
    // Every panel ran and none has data: the events may lie outside this time range.
    const ran = panels.filter((p) => p.status !== "error" && !p.error);
    if (ran.length && ran.every((p) => panelIsEmpty(p.data))) {
      const asked = range;
      dataOutside(ctx, asked, "dashboard-jump").then((outside) => {
        if (!outside || asked !== range || !offer.isConnected) return;
        offer.replaceChildren(jumpOffer(asked, outside, { what: "No panel has data in ", onJump: (next) => ctx.store.set("timeRange", next) }));
      });
    }
  }

  async function run(refresh) {
    slot.loading();
    status.textContent = "Running the panels over " + rangeLabel(range) + ".";
    try {
      const body = { range: apiRange(range), variables: vars };
      if (refresh) body.refresh = true;
      const result = await ctx.api.runDashboard(id, body, { cancelKey: "dashboard-run" });
      drawVars(result.variables);
      drawPanels(result);
      status.textContent = "Showing " + rangeLabel(range) + ".";
    } catch (err) {
      if (err.cancelled) return;
      status.textContent = "";
      const field = errInfo(err, "field");
      slot.fail(loadFailure(ctx, { error: err, what: field ? "Could not run the dashboard: " + field : "Could not run the dashboard", forbidden: "run this dashboard", needs: "dashboards:read", onRetry: () => run(false) }));
    }
  }

  function cloneDialog() {
    const name = input({ label: "Name of the copy", name: "name", value: dash.name + " (copy)", required: true });
    const dialog = modal({
      title: "Clone dashboard",
      size: "sm",
      body: form({
        fields: [name],
        submitLabel: "Clone",
        failLabel: "Could not clone the dashboard",
        secondary: { label: "Cancel", onClick: () => dialog.close() },
        async onSubmit(values) {
          try {
            const copy = await ctx.api.cloneDashboard(id, { name: String(values.name).trim() });
            dialog.close();
            toast("Cloned as " + copy.name + ".", { kind: "success" });
            ctx.navigate("/dashboards/" + encodeURIComponent(copy.id));
          } catch (err) {
            throw fieldError(err);
          }
        },
      }),
      initialFocus: name.control,
    });
  }

  function takeOwnership() {
    return button({
      label: "Take ownership",
      size: "sm",
      onClick: async (event) => {
        const target = event.currentTarget;
        const yes = await confirmDialog({ title: "Take ownership of " + dash.name + "?", body: "You become its owner and can change it. " + (dash.owner ? dash.owner + " stops being the owner. " : "") + "The audit log records who took it and who owned it before.", actionLabel: "Take ownership" });
        if (!yes) return;
        await act(target, "take ownership of the dashboard", async () => {
          dash = Object.assign({}, dash, await ctx.api.takeDashboardOwnership(id));
          toast("You own " + dash.name + " now.", { kind: "success" });
          drawHead();
        });
      },
    });
  }

  function deleteButton() {
    return button({
      label: "Delete",
      size: "sm",
      variant: "danger",
      onClick: () =>
        confirmByTyping({
          title: "Delete dashboard",
          body: "The dashboard and its panels are removed for everyone. The data it shows is not touched.",
          expected: dash.name,
          actionLabel: "Delete",
          onConfirm: async () => {
            await ctx.api.deleteDashboard(id);
            toast("Dashboard deleted.", { kind: "success" });
            ctx.navigate("/dashboards");
          },
        }),
    });
  }

  // The owner and the roles it names as editors change a dashboard (`can_edit`, from the
  // server). Only the owner deletes it. Anyone else with dashboards:write takes ownership
  // first, or clones it.
  function actions() {
    const out = [button({ label: "Refresh", icon: "refresh", size: "sm", onClick: (event) => act(event.currentTarget, "refresh the dashboard", () => run(true)) })];
    if (!canWrite) return out;
    const mayEdit = dash.can_edit !== false;
    const notOwner = dash.is_owner === false || !mayEdit;
    if (mayEdit) out.push(button({ label: "Edit", size: "sm", href: ctx.href("/dashboards/" + encodeURIComponent(id) + "/edit") }));
    if (notOwner) out.push(takeOwnership());
    out.push(button({ label: "Clone", size: "sm", onClick: cloneDialog }));
    if (!notOwner) out.push(deleteButton());
    return out;
  }

  async function load() {
    slot.loading();
    try {
      dash = await ctx.api.getDashboard(id, undefined, { cancelKey: "dashboard" });
    } catch (err) {
      if (err.cancelled) return;
      head.setActions();
      shareSlot.hidden = true;
      slot.fail(
        loadFailure(ctx, {
          error: err,
          what: "Could not load the dashboard",
          forbidden: "see this dashboard",
          needs: "dashboards:read",
          onRetry: load,
          missing: { what: "There is no dashboard with this id", fix: "It may have been deleted. Go back to the list.", action: { label: "Back to dashboards", href: ctx.href("/dashboards") } },
        }),
      );
      return;
    }
    drawHead();
    await run(false);
  }

  const unsubscribe = ctx.store.subscribe("timeRange", (next) => {
    if (!next || (next.start === range.start && next.end === range.end)) return;
    range = next;
    if (dash) run(false);
  });

  load();
  return {
    el,
    update(next) {
      ctx = next;
      const now = variablesFromQuery(ctx.query);
      if (JSON.stringify(now) !== JSON.stringify(vars)) {
        vars = now;
        varsDrawn = "";
        if (dash) run(false);
      }
    },
    destroy() {
      unsubscribe();
      ctx.api.cancel("dashboard");
      ctx.api.cancel("dashboard-run");
      ctx.api.cancel("sharing-roles");
    },
  };
}
