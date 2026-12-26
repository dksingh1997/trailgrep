// One case: its alerts, pinned events and queries, notes, tasks and timeline, with the
// status changes (start work, resolve with a resolution, reopen), editing, export and
// delete. Changes to the case itself carry its version, so two people editing at once
// do not overwrite each other.

import { h } from "../../lib/dom.js";
import { button, confirmByTyping, confirmDialog, form, input, menuButton, modal, select, severityPill, textarea, toast } from "../../components/index.js";
import { act, caseStatus, fieldError, loadFailure, noAccess, pageHead, saveFile, stateSlot, timeAgo, words } from "../alerts/kit.js";
import { ALERT_SEVERITIES, myName } from "../alerts/model.js";
import { alertsSection, detailsSection, notesSection, pinsSection, summarySection, tasksSection, timelineSection } from "./parts.js";

export function render(context) {
  let ctx = context;
  const id = ctx.params.id;
  const head = pageHead({ title: "Case", crumbs: [ctx.can("alerts:read") ? { label: "Alerts", href: ctx.href("/alerts") } : null, { label: "Cases", href: ctx.href("/alerts/cases") }, { label: "Case" }] });
  const slot = stateSlot({ class: "cases-detail", skeleton: { lines: 8 } });
  const el = h("div", { class: "page cases-page" }, head, slot);
  if (!ctx.can("cases:read")) {
    slot.fail(noAccess(ctx, { what: "see cases", needs: "cases:read" }));
    return el;
  }

  const canWrite = ctx.can("cases:write");
  let c = null;

  // A change to the case itself. A version conflict reloads so the user sees what the
  // other person did before trying again.
  async function patch(changes) {
    try {
      c = await ctx.api.updateCase(id, Object.assign({}, changes, { version: c.version }));
      draw();
      return c;
    } catch (err) {
      if (err.code === "version_conflict") {
        toast("Someone else changed this case while you were looking at it. It was read again; make your change once more.", { kind: "error" });
        await load();
        return null;
      }
      throw err;
    }
  }

  // A change to a note, task, pin or linked alert, then the case is read again.
  function change(target, what, fn, doneWord) {
    return act(target, what, async () => {
      await fn();
      if (doneWord) toast(doneWord, { kind: "success" });
      await load();
    });
  }

  function quick(label, what, changes, doneWord, variant) {
    return button({
      label,
      size: "sm",
      variant: variant || "secondary",
      onClick: (event) =>
        act(event.currentTarget, what, async () => {
          if (await patch(changes)) toast(doneWord, { kind: "success" });
        }),
    });
  }

  function resolveDialog() {
    const text = textarea({ label: "Resolution", name: "resolution", rows: 3, required: true, hint: "In a sentence: what was found and what was done." });
    const dialog = modal({
      title: "Resolve case",
      size: "md",
      body: form({
        fields: [text],
        submitLabel: "Resolve case",
        failLabel: "Could not resolve the case",
        secondary: { label: "Cancel", onClick: () => dialog.close() },
        async onSubmit(values) {
          try {
            const done = await patch({ status: "resolved", resolution: String(values.resolution).trim() });
            dialog.close();
            if (done) toast("Case resolved.", { kind: "success" });
          } catch (err) {
            throw fieldError(err);
          }
        },
      }),
      initialFocus: text.control,
    });
  }

  function editDialog() {
    const title = input({ label: "Title", name: "title", value: c.title, required: true });
    const dialog = modal({
      title: "Edit case",
      size: "md",
      body: form({
        fields: [
          title,
          select({ label: "Severity", name: "severity", value: c.severity, options: ALERT_SEVERITIES.map((s) => ({ value: s, label: words(s) })) }),
          input({ label: "Owner", name: "owner", value: c.owner || "", hint: "A user name. Leave it empty for nobody." }),
          input({ label: "Tags", name: "tags", value: (c.tags || []).join(", "), hint: "Comma separated." }),
          textarea({ label: "Summary", name: "description", rows: 4, value: c.description || "" }),
        ],
        submitLabel: "Save",
        failLabel: "Could not save the case",
        secondary: { label: "Cancel", onClick: () => dialog.close() },
        async onSubmit(values) {
          const changes = { title: String(values.title).trim(), severity: values.severity, owner: String(values.owner || "").trim() || null, description: String(values.description || ""), tags: String(values.tags || "").split(",").map((t) => t.trim()).filter(Boolean) };
          try {
            const done = await patch(changes);
            dialog.close();
            if (done) toast("Case saved.", { kind: "success" });
          } catch (err) {
            throw fieldError(err);
          }
        },
      }),
      initialFocus: title.control,
    });
  }

  function noteDialog(note) {
    const text = textarea({ label: "Note", name: "text", rows: 5, value: note.text, required: true });
    const dialog = modal({
      title: "Edit note",
      size: "md",
      body: form({
        fields: [text],
        submitLabel: "Save note",
        failLabel: "Could not save the note",
        secondary: { label: "Cancel", onClick: () => dialog.close() },
        async onSubmit(values) {
          try {
            await ctx.api.updateCaseNote(id, note.id, { text: String(values.text).trim() });
          } catch (err) {
            throw fieldError(err);
          }
          dialog.close();
          toast("Note saved. The earlier text is kept in its history.", { kind: "success" });
          await load();
        },
      }),
      initialFocus: text.control,
    });
  }

  async function exportAs(format) {
    try {
      const out = await ctx.api.exportCase(id, { format });
      const content = typeof out.content === "string" ? out.content : JSON.stringify(out.content, null, 2);
      saveFile(out.filename || "case-" + id + (format === "json" ? ".json" : ".md"), content, format === "json" ? "application/json" : "text/markdown");
      toast("Exported " + (out.filename || "the case") + ".", { kind: "success" });
    } catch (err) {
      if (!err.cancelled) toast("Could not export the case: " + err.message, { kind: "error" });
    }
  }

  async function confirmed(title, body, label) {
    return confirmDialog({ title, body, actionLabel: label || "Remove", danger: true });
  }

  function actions() {
    const out = [];
    if (canWrite) {
      if (c.status === "open") out.push(quick("Start work", "change the status", { status: "in_progress" }, "Marked in progress.", "primary"));
      if (c.status !== "resolved") out.push(button({ label: "Resolve", size: "sm", onClick: resolveDialog }));
      if (c.status === "resolved") out.push(quick("Reopen", "reopen the case", { status: "open" }, "Reopened."));
      const mine = myName(ctx.store.get("me"));
      if (mine && c.owner !== mine) out.push(quick("Assign to me", "assign the case", { owner: mine }, "Assigned to you."));
      out.push(button({ label: "Edit", size: "sm", onClick: editDialog }));
    }
    out.push(
      menuButton(button({ label: "Export", icon: "download", size: "sm" }), () => [
        { label: "Markdown, for a report", onSelect: () => exportAs("markdown") },
        { label: "JSON, for another tool", onSelect: () => exportAs("json") },
      ]),
    );
    if (canWrite) {
      out.push(
        button({
          label: "Delete",
          size: "sm",
          variant: "danger",
          onClick: () =>
            confirmByTyping({
              title: "Delete case",
              body: "The case with its notes, tasks and pins is removed. Its alerts stay in the queue.",
              expected: c.title,
              actionLabel: "Delete",
              onConfirm: async () => {
                await ctx.api.deleteCase(id);
                toast("Case deleted.", { kind: "success" });
                ctx.navigate("/alerts/cases");
              },
            }),
        }),
      );
    }
    return out;
  }

  function handlers() {
    if (!canWrite) return {};
    return {
      unlink: async (alert, target) => {
        if (await confirmed("Remove this alert from the case?", "The alert stays in the queue; only the link to this case is removed.")) change(target, "remove the alert", () => ctx.api.removeCaseAlert(id, alert.id), "Alert removed from the case.");
      },
      unpin: async (pin, target) => {
        if (await confirmed("Remove this pin?", "The event itself is not deleted; it is only taken off the case.")) change(target, "remove the pin", () => ctx.api.deleteCasePin(id, pin.id), "Pin removed.");
      },
      addNote: async (text) => {
        try {
          await ctx.api.addCaseNote(id, { text });
        } catch (err) {
          throw fieldError(err);
        }
        toast("Note added.", { kind: "success" });
        await load();
      },
      editNote: noteDialog,
      deleteNote: async (note, target) => {
        if (await confirmed("Remove this note?", "The note is removed from the case for everyone.")) change(target, "remove the note", () => ctx.api.deleteCaseNote(id, note.id), "Note removed.");
      },
      addTask: async (text) => {
        try {
          await ctx.api.addCaseTask(id, { text });
        } catch (err) {
          throw fieldError(err);
        }
        toast("Task added.", { kind: "success" });
        await load();
      },
      toggleTask: (task, done) => change(null, "change the task", () => ctx.api.updateCaseTask(id, task.id, { done }), done ? "Task done." : "Task reopened."),
      deleteTask: async (task, target) => {
        if (await confirmed("Remove this task?", task.text)) change(target, "remove the task", () => ctx.api.deleteCaseTask(id, task.id), "Task removed.");
      },
    };
  }

  function draw() {
    head.setTitle(c.title || "Case");
    head.setActions(...actions());
    const on = handlers();
    slot.show(
      h("p", { class: "cases-state" }, caseStatus(c.status), " ", severityPill(c.severity), h("span", { class: "muted" }, " Opened "), timeAgo(c.opened_at || c.created_at), h("span", { class: "muted" }, " \u00b7 Owner: " + (c.owner || "nobody"))),
      h(
        "div",
        { class: "cases-columns" },
        h("div", { class: "cases-main" }, summarySection(c), alertsSection(ctx, c, on), pinsSection(ctx, c, on), tasksSection(ctx, c, on), notesSection(ctx, c, on), timelineSection(c)),
        h("div", { class: "cases-side" }, detailsSection(ctx, c)),
      ),
    );
  }

  async function load() {
    slot.loading();
    try {
      c = await ctx.api.getCase(id, undefined, { cancelKey: "case" });
      draw();
    } catch (err) {
      if (err.cancelled) return;
      head.setActions();
      slot.fail(
        loadFailure(ctx, {
          error: err,
          what: "Could not load the case",
          forbidden: "see this case",
          needs: "cases:read",
          onRetry: load,
          missing: { what: "This case was not found, or it is not visible to your role", fix: "It may have been deleted or merged into another case, or it may hold alerts or events your role's data scope does not include. Go back to the list to see the cases you can see.", action: { label: "Back to cases", href: ctx.href("/alerts/cases") } },
        }),
      );
    }
  }

  load();
  return {
    el,
    update(next) {
      ctx = next;
    },
    destroy() {
      ctx.api.cancel("case");
    },
  };
}
