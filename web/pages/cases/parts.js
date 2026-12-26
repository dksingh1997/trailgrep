// The blocks of the case page: alerts, pinned events and queries, notes, tasks, the
// timeline and the details. Each takes the case as GET /v1/cases/{id} returns it and an
// `on` object of callbacks; nothing here calls the API itself.

import { h } from "../../lib/dom.js";
import { badge, button, chip, form, input, jsonTree, kvList, severityPill, textarea } from "../../components/index.js";
import { alertStatus, caseStatus, exactTime, searchHref, section, timeAgo, words } from "../alerts/kit.js";

function removeButton(label, onClick) {
  return button({ label: "Remove", size: "sm", variant: "ghost", ariaLabel: label, onClick });
}

export function summarySection(c) {
  return section("Summary", c.description ? h("p", { class: "cases-description" }, c.description) : h("p", { class: "muted" }, "No summary yet. Use Edit to say what is being investigated."));
}

export function alertsSection(ctx, c, on) {
  const alerts = c.alerts || [];
  const body = alerts.length
    ? h(
        "ul",
        { class: "cases-alerts" },
        alerts.map((a) =>
          h(
            "li",
            { class: "cases-row" },
            severityPill(a.severity),
            " ",
            ctx.can("alerts:read") ? h("a", { class: "cases-row-main", href: ctx.href("/alerts/" + encodeURIComponent(a.id)) }, a.title || a.id) : h("span", { class: "cases-row-main" }, a.title || a.id),
            " ",
            alertStatus(a.status),
            " ",
            timeAgo(a.time || a.created_at),
            on.unlink ? removeButton("Remove the alert " + (a.title || a.id) + " from the case", (event) => on.unlink(a, event.currentTarget)) : null,
          ),
        ),
      )
    : h("p", { class: "muted" }, "No alerts yet. Add alerts from the alert queue with Add to case.");
  return section("Alerts", body, { meta: String(alerts.length) });
}

// Who pinned it and when: the last line of every pin.
function pinnedBy(pin) {
  return h("p", { class: "muted" }, "Pinned by " + (pin.pinned_by || "someone") + " ", timeAgo(pin.at));
}

// A pin the reader may not see (a saved query that is not shared with them, or that is
// gone): that it is there and who pinned it, in the server's words, and no link.
function hiddenPin(pin, on) {
  return h(
    "li",
    { class: "cases-pin cases-pin-hidden" },
    h(
      "div",
      { class: "cases-row" },
      badge("Hidden"),
      " ",
      h("span", { class: "cases-row-main muted" }, "A pinned item you do not have access to"),
      on.unpin ? removeButton("Remove the pinned item you do not have access to", (event) => on.unpin(pin, event.currentTarget)) : null,
    ),
    pin.hidden_note ? h("p", { class: "muted cases-pin-hidden-note" }, pin.hidden_note) : null,
    pinnedBy(pin),
  );
}

// A pinned saved query: its name (a link to it in the Library when the role may open
// saved queries), the query text as it was when pinned, and the way to run it.
function savedQueryPin(ctx, pin, on) {
  const name = pin.title || "Saved query";
  const head = ctx.can("dashboards:read") && pin.title
    ? h("a", { class: "cases-row-main cases-pin-name", href: ctx.href("/library", { tab: "queries", q: pin.title }) }, name)
    : h("span", { class: "cases-row-main cases-pin-name" }, name);
  return h(
    "li",
    { class: "cases-pin" },
    h(
      "div",
      { class: "cases-row" },
      badge("Saved query"),
      " ",
      head,
      pin.query && ctx.can("query:run") ? button({ label: "Open in Search", size: "sm", variant: "ghost", href: searchHref(ctx, pin.query, { start: pin.start, end: pin.end }) }) : null,
      on.unpin ? removeButton("Remove the pinned saved query " + name, (event) => on.unpin(pin, event.currentTarget)) : null,
    ),
    pin.query ? h("p", null, h("code", { class: "mono cases-pin-query" }, pin.query)) : null,
    pin.note ? h("p", { class: "cases-pin-note" }, pin.note) : null,
    pinnedBy(pin),
  );
}

function queryPin(ctx, pin, on) {
  return h(
    "li",
    { class: "cases-pin" },
    h(
      "div",
      { class: "cases-row" },
      badge("Query"),
      " ",
      h("code", { class: "mono cases-row-main" }, pin.query),
      ctx.can("query:run") ? button({ label: "Open in Search", size: "sm", variant: "ghost", href: searchHref(ctx, pin.query, { start: pin.start, end: pin.end }) }) : null,
      on.unpin ? removeButton("Remove the pinned query " + pin.query, (event) => on.unpin(pin, event.currentTarget)) : null,
    ),
    pin.note ? h("p", { class: "cases-pin-note" }, pin.note) : null,
    pinnedBy(pin),
  );
}

// A pinned event is a copy kept with the case; `sha256` is the digest of that copy,
// taken when it was pinned, so a later reader can tell the copy was not changed.
function eventPin(pin, on) {
  const event = pin.event && typeof pin.event === "object" ? pin.event : null;
  const what = (event && event._time ? exactTime(event._time) + " " : "") + ((event && (event._type || event.eventName)) || pin.event_id || "");
  return h(
    "li",
    { class: "cases-pin" },
    h(
      "div",
      { class: "cases-row" },
      badge("Event"),
      " ",
      h("span", { class: "cases-row-main mono" }, pin.title ? pin.title + (what ? " \u00b7 " + what : "") : what),
      on.unpin ? removeButton("Remove the pinned event " + (pin.event_id || pin.id), (event2) => on.unpin(pin, event2.currentTarget)) : null,
    ),
    pin.note ? h("p", { class: "cases-pin-note" }, pin.note) : null,
    pinnedBy(pin),
    pin.sha256 ? h("p", { class: "muted small cases-pin-digest" }, "SHA-256 of the kept copy: ", h("code", { class: "mono" }, pin.sha256)) : null,
    event ? h("details", null, h("summary", null, "Event"), jsonTree(event, { expandDepth: 1 })) : null,
  );
}

// One pin as a list item. The kinds are the server's: `event`, `query`, `saved_query`;
// a pin it withholds from this reader says `hidden`.
export function pinItem(ctx, pin, on) {
  const handlers = on || {};
  if (pin.hidden === true) return hiddenPin(pin, handlers);
  if (pin.kind === "saved_query") return savedQueryPin(ctx, pin, handlers);
  if (pin.kind === "query") return queryPin(ctx, pin, handlers);
  return eventPin(pin, handlers);
}

export function pinsSection(ctx, c, on) {
  const pins = c.pins || [];
  const body = pins.length
    ? h("ul", { class: "cases-pins" }, pins.map((pin) => pinItem(ctx, pin, on)))
    : h("p", { class: "muted" }, "Nothing pinned. Pin an event or a query from Search to keep the evidence with the case.");
  return section("Pinned events and queries", body, { meta: String(pins.length) });
}

export function notesSection(ctx, c, on) {
  const notes = c.notes || [];
  const list = notes.length
    ? h(
        "ul",
        { class: "cases-notes" },
        notes.map((note) =>
          h(
            "li",
            { class: "cases-note" },
            h("p", { class: "cases-note-head" }, h("strong", null, note.author || "Someone"), " ", timeAgo(note.at), note.edited_at ? h("span", { class: "muted" }, " (edited)") : null),
            h("p", { class: "cases-note-text" }, note.text),
            on.editNote ? h("div", { class: "cases-note-actions" }, button({ label: "Edit", size: "sm", variant: "ghost", ariaLabel: "Edit the note of " + (note.author || "someone") + " from " + exactTime(note.at), onClick: () => on.editNote(note) }), removeButton("Remove the note of " + (note.author || "someone") + " from " + exactTime(note.at), (event) => on.deleteNote(note, event.currentTarget))) : null,
          ),
        ),
      )
    : h("p", { class: "muted" }, "No notes yet.");
  const add = on.addNote
    ? form({
        fields: [textarea({ label: "Add a note", name: "text", rows: 3, required: true })],
        submitLabel: "Add note",
        failLabel: "Could not add the note",
        onSubmit: (values) => on.addNote(String(values.text).trim()),
      })
    : null;
  return section("Notes", [list, add], { meta: String(notes.length) });
}

export function tasksSection(ctx, c, on) {
  const tasks = c.tasks || [];
  const list = tasks.length
    ? h(
        "ul",
        { class: "cases-tasks" },
        tasks.map((task) => {
          const id = "cases-task-" + task.id;
          const box = h("input", { type: "checkbox", id, disabled: !on.toggleTask });
          box.checked = Boolean(task.done);
          if (on.toggleTask) box.addEventListener("change", () => on.toggleTask(task, box.checked, box));
          return h(
            "li",
            { class: "cases-task" + (task.done ? " is-done" : "") },
            box,
            h("label", { for: id, class: "cases-row-main" }, task.text),
            task.assignee ? h("span", { class: "muted" }, " " + task.assignee) : null,
            task.done && task.done_by ? h("span", { class: "muted" }, " done by " + task.done_by) : null,
            on.deleteTask ? removeButton("Remove the task " + task.text, (event) => on.deleteTask(task, event.currentTarget)) : null,
          );
        }),
      )
    : h("p", { class: "muted" }, "No tasks yet.");
  const add = on.addTask
    ? form({
        fields: [input({ label: "Add a task", name: "text", required: true, placeholder: "What has to be checked or done" })],
        submitLabel: "Add task",
        failLabel: "Could not add the task",
        onSubmit: (values) => on.addTask(String(values.text).trim()),
      })
    : null;
  return section("Tasks", [list, add], { meta: tasks.length ? (c.tasks_done || tasks.filter((t) => t.done).length) + " of " + tasks.length + " done" : "0" });
}

const KIND_WORD = { alert: "Alert", note: "Note", pin: "Pin", status: "Status", task: "Task" };

export function timelineSection(c) {
  const items = c.timeline || [];
  return section(
    "Timeline",
    items.length
      ? h(
          "ol",
          { class: "cases-timeline" },
          items.map((item) => h("li", { class: "cases-timeline-item" }, h("time", { class: "mono", datetime: item.at }, exactTime(item.at)), h("span", null, badge(KIND_WORD[item.kind] || words(item.kind || "event")), " ", item.text, item.actor ? h("span", { class: "muted" }, " by " + item.actor) : null))),
        )
      : h("p", { class: "muted" }, "Nothing has happened in this case yet."),
    { meta: "In the order things happened" },
  );
}

export function detailsSection(ctx, c) {
  const tags = (c.tags || []).length ? h("span", { class: "cases-tags" }, c.tags.map((tag) => chip(tag))) : null;
  return section(
    "Details",
    kvList([
      { key: "Status", value: caseStatus(c.status) },
      c.resolution ? { key: "Resolution", value: c.resolution } : null,
      { key: "Severity", value: severityPill(c.severity) },
      { key: "Owner", value: c.owner || "Nobody" },
      { key: "Tags", value: tags },
      { key: "Opened", value: h("span", null, timeAgo(c.opened_at || c.created_at, { exact: true }), c.opened_by ? " by " + c.opened_by : "") },
      c.resolved_at ? { key: "Resolved", value: timeAgo(c.resolved_at, { exact: true }) } : null,
      { key: "Updated", value: timeAgo(c.updated_at) },
      c.merged_into ? { key: "Merged into", value: c.merged_into, href: ctx.href("/alerts/cases/" + encodeURIComponent(c.merged_into)) } : null,
      { key: "Case id", value: c.id, mono: true, copy: true },
    ]),
  );
}
