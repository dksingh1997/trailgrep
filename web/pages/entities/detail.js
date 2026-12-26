// One entity: /entities/<kind>/<value>. What it is, when it was first and last seen, its
// activity across every source, the entities seen with it, and the alerts and cases that
// name it. Notes, tags and the watch list need cases:write.
//
// A window from another page comes in the URL (?start=&end=) and is passed to the server;
// without it the server uses its own (30 days).

import { h } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { badge, button, chip, confirmDialog, emptyState, form, input, notice, textarea, toast } from "../../components/index.js";
import { ENTITY_KINDS, ENTITY_KIND_LABELS, act, exactTime, fieldError, loadFailure, moreButton, noAccess, pageHead, section, stateSlot } from "../alerts/kit.js";
import { riskBadge } from "./risk.js";
import { activitySection, alertsSection, casesSection, enrichmentSection, relatedSection, searchLink, sourcesSection, summarySection, timelineRow } from "./parts.js";

export const TIMELINE_PAGE = 50;

function windowParams(query) {
  const out = {};
  if (query && query.start) out.start = query.start;
  if (query && query.end) out.end = query.end;
  return out;
}

export function render(context) {
  let ctx = context;
  const kind = ctx.params.kind;
  const value = ctx.params.value;
  const head = pageHead({ title: value, subtitle: ENTITY_KIND_LABELS[kind] || kind, crumbs: [{ label: "Entities", href: ctx.href("/entities") }, { label: ENTITY_KIND_LABELS[kind] || kind, href: ctx.href("/entities", { kind }) }, { label: value }] });
  const slot = stateSlot({ class: "entities-detail", skeleton: { kind: "table", rows: 8 } });
  const el = h("div", { class: "page entities-page" }, head, slot);

  if (!ctx.can("entities:read")) {
    slot.fail(noAccess(ctx, { what: "open entity pages", needs: "entities:read" }));
    return el;
  }
  if (!ENTITY_KINDS.includes(kind)) {
    slot.fail(emptyState({ icon: "users", title: "There is no entity kind called " + kind, body: "Entities are users, IP addresses, hosts, access keys, domains and hashes.", action: { label: "Search entities", href: ctx.href("/entities", { q: value }) } }));
    return el;
  }

  let entity = null;
  let windowKey = JSON.stringify(windowParams(ctx.query));
  const canAnnotate = ctx.can("cases:write");

  // -- timeline: its own request, with a cursor -----------------------------------
  const timelineList = h("ol", { class: "entities-timeline" });
  const timelineMeta = h("span", { class: "muted", "aria-live": "polite" });
  const timelineSlot = stateSlot({ class: "entities-timeline-slot", skeleton: { lines: 6 } });
  let shown = 0;
  const more = moreButton({ label: "Load older events", load: (cursor) => loadTimeline(cursor) });

  async function loadTimeline(cursor) {
    if (!cursor) timelineSlot.loading();
    try {
      const params = Object.assign({ limit: TIMELINE_PAGE }, windowParams(ctx.query), cursor ? { cursor } : null);
      const page = await ctx.api.getEntityTimeline(kind, value, params, { cancelKey: cursor ? "entity-timeline-more" : "entity-timeline" });
      const items = (page && page.items) || [];
      if (!cursor) {
        timelineList.replaceChildren();
        shown = 0;
      }
      for (const item of items) timelineList.appendChild(timelineRow(ctx, item));
      shown += items.length;
      more.setNext(page && page.next);
      const total = page && typeof page.total === "number" ? page.total : shown;
      timelineMeta.textContent = shown ? "Showing " + formatNumber(shown) + " of " + formatNumber(Math.max(total, shown)) + ", newest first" : "";
      if (shown === 0) {
        const href = entity ? searchLink(ctx, entity) : null;
        timelineSlot.show(emptyState({ compact: true, title: "No events in this window", body: "Nothing names this entity between the dates in the summary.", action: href ? { label: "Open in Search", href } : null, note: href ? null : "Try a wider time range." }));
      } else {
        timelineSlot.show(page && page.partial ? notice("The window holds more events than were read; the oldest may be missing.", { tone: "warn" }) : null, timelineList);
      }
      return page;
    } catch (err) {
      if (err.cancelled) return null;
      if (cursor) throw err;
      more.setNext(null);
      timelineMeta.textContent = "";
      timelineSlot.fail(loadFailure(ctx, { error: err, what: "Could not load the timeline", forbidden: "read this timeline", needs: "entities:read", onRetry: () => loadTimeline(null) }));
      return null;
    }
  }

  // -- notes, tags, watch list ----------------------------------------------------
  function merge(stored) {
    if (!entity || !stored) return;
    for (const key of ["tags", "watched", "updated_at"]) if (stored[key] !== undefined) entity[key] = stored[key];
    if (Array.isArray(stored.notes)) entity.notes = stored.notes;
    draw();
  }

  async function setWatched(on, buttonEl) {
    await act(buttonEl, on ? "watch this entity" : "stop watching this entity", async () => {
      merge(await ctx.api.updateEntity(kind, value, { watched: on }));
      toast(on ? "Added to the watch list." : "Removed from the watch list.", { kind: "success" });
      rescore();
    });
  }

  // The watch list is part of the risk score: after a change the server is asked for
  // the score again. A failed read leaves the old badge; the next load puts it right.
  async function rescore() {
    if (!entity || !entity.risk) return;
    try {
      const fresh = await ctx.api.getEntity(kind, value, windowParams(ctx.query), { cancelKey: "entity-risk" });
      if (!entity || !fresh) return;
      entity.risk = fresh.risk;
      draw();
    } catch (err) {
      // Kept as it was.
    }
  }

  async function setTags(tags, buttonEl) {
    await act(buttonEl, "change the tags", async () => {
      merge(await ctx.api.updateEntity(kind, value, { tags }));
    });
  }

  async function removeNote(note, buttonEl) {
    const ok = await confirmDialog({ title: "Delete this note?", body: "The note by " + (note.author || "someone") + " is removed for everyone. This cannot be undone.", actionLabel: "Delete the note", danger: true });
    if (!ok) return;
    await act(buttonEl, "delete the note", async () => {
      await ctx.api.deleteEntityNote(kind, value, note.id);
      entity.notes = (entity.notes || []).filter((n) => n.id !== note.id);
      draw();
      toast("Note deleted.", { kind: "success" });
    });
  }

  function tagsBlock() {
    const tags = entity.tags || [];
    const list = h(
      "div",
      { class: "entities-tags", role: "group", "aria-label": "Tags" },
      tags.length ? tags.map((tag) => chip(tag, canAnnotate ? { onRemove: (event) => setTags(tags.filter((t) => t !== tag), event.currentTarget) } : null)) : h("span", { class: "muted" }, "No tags."),
    );
    if (!canAnnotate) return list;
    const field = input({ label: "Add a tag", name: "tag", placeholder: "finance, vip, service-account", maxLength: 64 });
    const add = form({
      fields: [field],
      submitLabel: "Add tag",
      failLabel: "Could not add the tag",
      validate: (v) => (!v.tag.trim() ? { tag: "Type a tag." } : tags.includes(v.tag.trim()) ? { tag: "It already has this tag." } : null),
      onSubmit: async (v) => {
        try {
          merge(await ctx.api.updateEntity(kind, value, { tags: tags.concat(v.tag.trim()) }));
        } catch (err) {
          throw fieldError(err, { tags: "tag" });
        }
      },
    });
    add.classList.add("entities-inline-form");
    return [list, add];
  }

  function notesBlock() {
    const notes = entity.notes || [];
    const list = notes.length
      ? h(
          "ul",
          { class: "entities-notes" },
          notes.map((note) =>
            h(
              "li",
              null,
              h("div", { class: "entities-note-head" }, h("strong", null, note.author || "Unknown"), h("span", { class: "muted" }, exactTime(note.at)), canAnnotate ? button({ label: "Delete", size: "sm", variant: "ghost", ariaLabel: "Delete the note by " + (note.author || "unknown") + " from " + exactTime(note.at), onClick: (event) => removeNote(note, event.currentTarget) }) : null),
              h("p", { class: "entities-note-text" }, note.text),
            ),
          ),
        )
      : h("p", { class: "muted" }, canAnnotate ? "No notes yet. Write down what you know about it; the next analyst sees it here." : "No notes yet.");
    if (!canAnnotate) return list;
    const text = textarea({ label: "Add a note", name: "text", rows: 3, required: true, placeholder: "Service account of the build system; expected to assume roles at night." });
    const add = form({
      fields: [text],
      submitLabel: "Add note",
      failLabel: "Could not add the note",
      onSubmit: async (v) => {
        try {
          const note = await ctx.api.addEntityNote(kind, value, { text: v.text });
          entity.notes = (entity.notes || []).concat(note);
          draw();
          toast("Note added.", { kind: "success" });
        } catch (err) {
          throw fieldError(err);
        }
      },
    });
    return [list, add];
  }

  function annotationsSection() {
    if (entity.notes === null || entity.notes === undefined) {
      return section("Notes and tags", notice("Your role cannot see notes, tags or the watch list. It needs the permission cases:read.", { tone: "info" }));
    }
    return section("Notes and tags", [h("div", { class: "entities-tags-block" }, tagsBlock()), notesBlock()], { meta: plural((entity.notes || []).length, "note", "notes") });
  }

  // -- the page --------------------------------------------------------------------
  function draw() {
    const kindLabel = ENTITY_KIND_LABELS[entity.kind] || entity.kind;
    head.setSubtitle(kindLabel + (entity.last_seen_at ? ", last seen " + exactTime(entity.last_seen_at) : ", not seen in this window"));
    const href = searchLink(ctx, entity);
    const watchable = canAnnotate && entity.watched !== null && entity.watched !== undefined;
    head.setActions(
      riskBadge(ctx, entity),
      entity.watched ? badge("On the watch list", { tone: "accent" }) : null,
      watchable ? button({ label: entity.watched ? "Stop watching" : "Watch", icon: entity.watched ? "x" : "plus", onClick: (event) => setWatched(!entity.watched, event.currentTarget) }) : null,
      href ? button({ label: "Open in Search", icon: "search", variant: "primary", href }) : null,
    );
    const unseen = !entity.events && !entity.first_seen_at;
    slot.show(
      unseen ? notice("No event in this window names this " + kindLabel.toLowerCase() + ". Notes and tags can still be kept for it.", { tone: "info" }) : null,
      summarySection(ctx, entity),
      activitySection(ctx, entity),
      sourcesSection(ctx, entity),
      section("Timeline", [timelineSlot, h("div", { class: "entities-more" }, more)], { meta: timelineMeta }),
      relatedSection(ctx, entity),
      h("div", { class: "entities-columns" }, alertsSection(ctx, entity), casesSection(ctx, entity)),
      enrichmentSection(ctx, entity),
      annotationsSection(),
    );
  }

  async function load() {
    slot.loading();
    try {
      entity = await ctx.api.getEntity(kind, value, windowParams(ctx.query), { cancelKey: "entity" });
      draw();
      loadTimeline(null);
    } catch (err) {
      if (err.cancelled) return;
      head.setActions();
      slot.fail(
        loadFailure(ctx, {
          error: err,
          what: "Could not load this entity",
          forbidden: "open entity pages",
          needs: "entities:read",
          onRetry: load,
          action: { label: "Search entities", href: ctx.href("/entities") },
        }),
      );
    }
  }

  load();
  return {
    el,
    update(next) {
      ctx = next;
      const key = JSON.stringify(windowParams(ctx.query));
      if (key === windowKey) return;
      windowKey = key;
      load();
    },
    destroy() {
      ctx.api.cancel("entity");
      ctx.api.cancel("entity-risk");
      ctx.api.cancel("entity-timeline");
      ctx.api.cancel("entity-timeline-more");
    },
  };
}
