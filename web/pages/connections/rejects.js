// "Skipped events" on a connection's page (docs/site/ingestion/rejected-records.md): the
// records the connection could not use. A summary from the connection's own `rejects`,
// then the kept entries from GET /v1/connections/{id}/rejects: the reason in words, where
// the record was, the start of its text and when. Filter by reason, page, and clear.

import { h, replace } from "../../lib/dom.js";
import { formatAge, formatNumber, plural } from "../../lib/format.js";
import { badge, button, codeBlock, confirmByTyping, emptyState, errorPanel, notice, select, skeleton, toast } from "../../components/index.js";
import { errorExtra } from "./model.js";
import { plainAdvice, refusedBy, rejectOrigin, rejectSummary, textStatusWords } from "./intake_model.js";
import { isForbidden, noAccess } from "./ui.js";

const PAGE = 50;

function entryCard(entry) {
  const words = textStatusWords(entry.text_status);
  return h(
    "li",
    { class: "card card-pad stack conn-reject", "data-reject": entry.id, "data-reason": entry.reason },
    h("div", { class: "row-between row-wrap" }, h("div", { class: "row row-wrap" }, h("strong", null, entry.message || entry.reason), entry.count > 1 ? badge(formatNumber(entry.count) + " records", { tone: "neutral" }) : null), h("span", { class: "muted small" }, entry.at ? formatAge(entry.at) : "")),
    h("p", { class: "small conn-reject-where" }, h("span", { class: "muted" }, "Where: "), h("span", { class: "mono" }, rejectOrigin(entry)), h("span", { class: "muted" }, ". Refused by: " + refusedBy(entry).replace(/^The /, "the ") + ".")),
    entry.text !== null && entry.text !== undefined ? codeBlock(entry.text, { label: entry.truncated ? "The start of the record" : "The record", wrap: true, maxHeight: 160 }) : null,
    words ? h("p", { class: "muted small" }, words) : null,
  );
}

// rejectsPanel(ctx, connection, {onCleared})
export function rejectsPanel(ctx, connection, opts) {
  const o = opts || {};
  const id = connection.id;
  const summary = rejectSummary(connection);
  const state = { reason: ctx.query.reason || "", items: [], next: null, total: 0, seen: new Map() };
  for (const item of summary.reasons) state.seen.set(item.reason, item.message || item.reason);
  const filterSlot = h("div", { class: "conn-reject-filter" });
  const listSlot = h("div", { class: "conn-result", "aria-busy": "true" }, skeleton({ lines: 4 }));
  const adviceSlot = h("div", { class: "stack" });
  let more = null;

  function drawFilter() {
    if (state.reason && !state.seen.has(state.reason)) state.seen.set(state.reason, state.reason);
    const options = [{ value: "", label: "Every reason" }].concat(Array.from(state.seen, ([value, label]) => ({ value, label })));
    replace(
      filterSlot,
      select({
        label: "Reason",
        name: "reason",
        value: state.reason,
        options,
        onChange: (value) => {
          state.reason = value;
          ctx.setQuery({ reason: value || null });
          load(false);
        },
      }),
    );
  }

  function drawList() {
    listSlot.setAttribute("aria-busy", "false");
    if (!state.items.length) {
      replace(
        listSlot,
        emptyState({
          compact: true,
          title: state.reason ? "Nothing was skipped for this reason" : "Nothing was skipped",
          body: state.reason ? "No kept entry has this reason." : "Every record this connection read in the last 7 days could be used.",
          action: state.reason ? { label: "Show every reason", onClick: () => ((state.reason = ""), ctx.setQuery({ reason: null }), drawFilter(), load(false)) } : null,
          note: state.reason ? null : "A record that cannot be used is skipped and listed here; the rest of its file or request is stored as usual.",
        }),
      );
      replace(adviceSlot);
      return;
    }
    more = state.next ? button({ label: "Show more", onClick: () => load(true) }) : null;
    replace(
      listSlot,
      h("p", { class: "muted small", role: "status" }, "Showing " + formatNumber(state.items.length) + " of " + plural(state.total, "entry", "entries") + ", the newest first."),
      h("ul", { class: "conn-rejects", "aria-label": "Skipped events" }, state.items.map(entryCard)),
      more ? h("div", null, more) : null,
    );
    // The advice is the same for every entry of one kind: say each once.
    const advice = Array.from(new Set(state.items.map((item) => plainAdvice(item.replay && item.replay.text)).filter(Boolean)));
    replace(adviceSlot, advice.length ? h("section", { class: "stack", "aria-labelledby": "conn-reject-advice" }, h("h3", { id: "conn-reject-advice" }, "Getting the data in after a fix"), advice.map((text) => h("p", { class: "small" }, text))) : null);
  }

  async function load(append) {
    if (!append) {
      listSlot.setAttribute("aria-busy", "true");
      if (state.items.length) listSlot.classList.add("is-stale");
    } else if (more) more.setBusy(true);
    try {
      const query = { limit: PAGE };
      if (state.reason) query.reason = state.reason;
      if (append && state.next) query.cursor = state.next;
      const page = await ctx.api.listConnectionRejects(id, query, { cancelKey: "rejects-" + id });
      const items = (page && page.items) || [];
      state.items = append ? state.items.concat(items) : items;
      state.next = (page && page.next) || null;
      state.total = page && typeof page.total === "number" ? page.total : state.items.length;
      for (const item of items) if (!state.seen.has(item.reason)) state.seen.set(item.reason, String(item.message || item.reason).split(". ")[0].replace(/\.$/, "") + ".");
      drawFilter();
      drawList();
    } catch (err) {
      if (err && err.cancelled) return;
      listSlot.setAttribute("aria-busy", "false");
      // A reason the server does not know lands next to the filter.
      if (errorExtra(err, "field") === "reason" && filterSlot.firstChild && filterSlot.firstChild.setError) {
        filterSlot.firstChild.setError(err.message);
        replace(listSlot);
      } else {
        replace(listSlot, isForbidden(err) ? noAccess("the skipped events of this connection", err) : errorPanel({ what: "Could not load the skipped events", error: err, onRetry: () => load(false) }));
      }
    }
    listSlot.classList.remove("is-stale");
  }

  function clearAll() {
    confirmByTyping({
      title: "Clear the skipped events of " + connection.name,
      body: h("div", { class: "stack" }, h("p", null, "This removes every kept entry of this connection: the reasons, the places and the kept text. It cannot be undone."), h("p", null, "Events that were stored are not touched, and the connection keeps collecting. Type the connection's name to confirm.")),
      expected: connection.name,
      actionLabel: "Clear",
      // The server wants the name in the request body, as a guard of its own.
      onConfirm: async () => {
        const answer = await ctx.api.clearConnectionRejects(id, null, { body: { name: connection.name } });
        toast("Cleared " + plural((answer && answer.cleared) || 0, "skipped entry", "skipped entries") + " of " + connection.name, { kind: "success" });
        state.seen.clear();
        await load(false);
        if (o.onCleared) o.onCleared();
      },
    });
  }

  drawFilter();
  load(false);
  return h(
    "div",
    { class: "stack-lg conn-skipped" },
    h(
      "div",
      { class: "row-between row-wrap" },
      h(
        "p",
        { class: "conn-skipped-summary", role: "status" },
        summary.count ? plural(summary.count, "record was", "records were") + " skipped in the last 24 hours" + (summary.lastAt ? ", the last " + formatAge(summary.lastAt) : "") + "." : "Nothing was skipped in the last 24 hours" + (summary.lastAt ? "; the last skipped record was " + formatAge(summary.lastAt) : "") + ".",
      ),
      ctx.can("connections:write") ? button({ label: "Clear", ariaLabel: "Clear the skipped events", onClick: clearAll }) : null,
    ),
    summary.reasons.length
      ? h(
          "ul",
          { class: "conn-reject-reasons", "aria-label": "Most frequent reasons, last 24 hours" },
          summary.reasons.map((item) =>
            h(
              "li",
              null,
              button({
                label: formatNumber(item.count) + ": " + (item.message || item.reason),
                size: "sm",
                variant: "ghost",
                onClick: () => {
                  state.reason = item.reason;
                  ctx.setQuery({ reason: item.reason });
                  drawFilter();
                  load(false);
                },
              }),
            ),
          ),
        )
      : null,
    connection.keep_rejects === false ? notice("This connection does not keep the text of skipped events. Each entry still says where the record was and why it was skipped.", { tone: "info" }) : null,
    h("p", { class: "muted small" }, "A record Trailgrep cannot use is skipped and the rest is stored. The last 500 skipped records of a connection are kept for 7 days, with at most the first 4 KB of each."),
    filterSlot,
    listSlot,
    adviceSlot,
  );
}

// One line for a list or a page head: "12 skipped" as a link to the panel, or null.
export function skippedLink(ctx, connection) {
  const summary = rejectSummary(connection);
  if (!summary.count) return null;
  return h("a", { href: ctx.href("/connections/" + encodeURIComponent(connection.id), { tab: "skipped" }), title: summary.reasons.map((r) => formatNumber(r.count) + ": " + r.message).join("\n") || null }, formatNumber(summary.count));
}
