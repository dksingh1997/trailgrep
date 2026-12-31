// Query history: the caller's own recent queries as the server remembers them
// (GET /v1/query/history), so a query run from another browser, the CLI or the API is
// here too. Choosing one puts it back in the editor with its time range and runs it.
//
// Query text is whatever someone typed; it goes in as text only.

import { h, clear } from "../../lib/dom.js";
import { formatAge, formatNumber, plural } from "../../lib/format.js";
import { everyPage } from "../../lib/listing.js";
import { stageNames } from "../../lib/query/tokenize.js";
import { printable } from "../../lib/safe.js";
import { rangeLabel } from "../../lib/time.js";
import { button, emptyState, errorPanel, listCut, modal, skeleton } from "../../components/index.js";
import { historyRows } from "./model.js";

const HOW = { export: "exported", job: "run as a job" };

// "Last 24 hours · run 3 times · 435 events · 5 minutes ago"
// The server remembers how many events the filter matched. Behind a stage (`| where`,
// `| head 10`, `| stats`) that is not what the query gave, and the line says whose count
// it is. A run that stopped before it had counted them all (at its limit, or at a
// `head` that had its rows) has no total: the line then says how many it had found as
// "at least", and never leaves the number out as if the run had none.
export function historyFacts(row) {
  const out = [];
  if (row.range) out.push(rangeLabel(row.range));
  if (row.runs > 1) out.push("run " + formatNumber(row.runs) + " times");
  if (HOW[row.how]) out.push(HOW[row.how]);
  const whose = stageNames(row.text || "").length > 0 ? "the filter matched " : "";
  if (typeof row.matched === "number") out.push(whose + plural(row.matched, "event", "events"));
  else if (typeof row.atLeast === "number") out.push(whose + "at least " + plural(row.atLeast, "event", "events"));
  else if (row.cut === true) out.push("stopped before every event was counted");
  if (row.ranAt) out.push(formatAge(row.ranAt));
  return out.join(" \u00b7 ");
}

// openHistory(ctx, {onPick({text, range})}) opens the dialog and returns it.
export function openHistory(ctx, opts) {
  const o = opts || {};
  const slot = h("div", { class: "search-history", "aria-live": "polite" }, skeleton({ lines: 4, label: "Loading your query history" }));
  const dialog = modal({ title: "Query history", body: slot, size: "lg", onClose: () => ctx.api.cancel("search-history") });

  // The newest queries; when there are older ones, the notice says so and reads on.
  async function load(from) {
    try {
      const read = await everyPage((query) => ctx.api.getQueryHistory(query, { cancelKey: "search-history" }), { limit: 100, pages: 1, from });
      const rows = historyRows(read.items);
      if (rows.length === 0) {
        clear(slot).appendChild(emptyState({ compact: true, icon: "history", title: "No queries yet", note: "Queries you run are listed here, newest first." }));
        return;
      }
      // Laid out with the context list's frame (styles/pages-search.css).
      const list = h("ol", { class: "search-context-list search-history-list" });
      for (const row of rows) {
        const pick = h(
          "button",
          {
            type: "button",
            class: "search-link search-history-pick",
            onClick: () => {
              dialog.close();
              if (o.onPick) o.onPick({ text: row.text === "*" ? "" : row.text, range: row.range });
            },
          },
          h("span", { class: "mono search-history-text" }, printable(row.text, 400)),
        );
        list.appendChild(h("li", { class: "search-history-row" }, pick, h("div", { class: "muted small search-history-facts" }, historyFacts(row))));
      }
      const cut = listCut(read, "query", "queries", { onMore: () => load(read) });
      clear(slot).append(...[h("p", { class: "muted small" }, "Your own queries, newest first. Choose one to run it again over the same time range."), cut, list].filter(Boolean));
    } catch (err) {
      if (err && err.cancelled) return;
      clear(slot).appendChild(errorPanel({ what: "Could not load your query history", error: err, onRetry: () => load(), compact: true }));
    }
  }

  load();
  return dialog;
}

// The button beside Run.
export function historyButton(ctx, opts) {
  return button({ label: "History", icon: "history", title: "Queries you ran before", onClick: () => openHistory(ctx, opts) });
}
