// Every row of a list the server gives a page at a time.
//
// The server's lists answer {items, next, total}: `next` is the cursor of the page that
// follows (null at the end) and `total` counts every row. A page of the app that asks
// once and draws `items` shows the first page as if it were the list: the API keys page
// showed 500 of 700 keys and said nothing of the other 200. `everyPage` reads a list to
// its end, and `cutWords` is what a page says when the end was not reached.
//
//   const read = await everyPage((query) => api.listApiKeys(query), { limit: 500 });
//   read.items     every row that was read
//   read.complete  whether that is the whole list
//   read.total     how many rows there are
//   cutWords(read, "API key", "API keys")   "" or "The first 20,000 of 90,000 API keys are shown."
//
// No DOM here: the notice a page draws from this is `listCut` in components/states.js.

import { formatNumber } from "./format.js";
import { MAX_PAGES, PAGE_ROWS } from "./limits.js";

// The most rows of a page and the most pages one list reads: see lib/limits.js.
export { MAX_PAGES, PAGE_ROWS };

// everyPage(ask, {query, limit, pages, from, enough, gaps, key})
//   -> {items, total, complete, cursor, stuck, pages, last}
//
// `ask(query)` makes one request. `query` is sent with every request, with `limit`
// (PAGE_ROWS when neither the options nor the query name one; `limit: null` sends none,
// for a route that takes no such parameter and answers its whole list) and, from the
// second page on, `cursor`: the `next` of the page before. A list of one page costs one
// request and its query is exactly what the page sent before there was this function.
//
//   complete  false when `pages` pages did not end the list, when the server sent a
//             page that leads nowhere (a cursor it had sent before, or no rows and a
//             cursor), and when its last answer said `truncated`: what was read is then
//             not known to be everything
//   total     the rows read when the list is complete; else the server's count, and
//             never less than the rows read. null when the server gave no count
//   cursor    where the list goes on; null when it is complete
//   from      an earlier answer of this function for the same list: reading goes on at
//             its cursor and its rows are kept in front ("Load more")
//   last      the last answer of the server as it came, for what a route says beside
//             its rows (the `note` of the audit log)
//
// For a list that is read a screen at a time, and for a server that says more than
// `next` about where its answer ends (GET /v1/audit):
//   enough    stop once this many rows were added by this call; the list is then not
//             complete while the server says there is more, and `cursor` goes on
//   gaps      true for a route whose page may hold no row and still have a `next` (a
//             read that stopped at its scan limit): such a page is followed
//   key       (row) => its id: a row that was read already is not added again
// An answer that says `truncated: true` is never the end of a list. With a `next` it is
// followed like any other; without one the list is not complete and cannot be
// continued (`stuck`), and the page must say that rows are missing.
//
// A page that fails rejects. The rows read so far are not handed on: a figure or a list
// made from them would pass for the whole.
export async function everyPage(ask, options) {
  const o = options || {};
  const base = Object.assign({}, o.query || {});
  if (o.limit === null) delete base.limit;
  else if (o.limit !== undefined) base.limit = o.limit;
  else if (base.limit === undefined) base.limit = PAGE_ROWS;
  // The first request of a route that is sent nothing stays a request without a query.
  const first = Object.keys(base).length ? base : undefined;
  const most = Number.isInteger(o.pages) && o.pages > 0 ? o.pages : MAX_PAGES;
  const before = o.from && !o.from.complete && o.from.cursor ? o.from : null;
  const items = before ? before.items.slice() : [];
  const seen = new Set(before ? [before.cursor] : []);
  const key = typeof o.key === "function" ? o.key : null;
  const have = key ? new Set(items.map(key)) : null;
  const enough = Number.isInteger(o.enough) && o.enough > 0 ? items.length + o.enough : Infinity;
  let total = before && typeof before.total === "number" ? before.total : null;
  let cursor = before ? before.cursor : null;
  let last = before ? before.last || null : null;
  let pages = 0;
  let stuck = false;
  let cut = false;
  while (pages < most) {
    const found = (await (cursor ? ask(Object.assign({}, base, { cursor })) : first ? ask(first) : ask())) || {};
    pages += 1;
    last = found;
    const rows = Array.isArray(found) ? found : Array.isArray(found.items) ? found.items : [];
    for (const row of rows) {
      if (have) {
        const id = key(row);
        if (have.has(id)) continue;
        have.add(id);
      }
      items.push(row);
    }
    if (typeof found.total === "number") total = found.total;
    const next = Array.isArray(found) ? null : found.next || null;
    cut = !Array.isArray(found) && found.truncated === true;
    if (!next) {
      cursor = null;
      break;
    }
    cursor = String(next);
    if (seen.has(cursor) || (!rows.length && !o.gaps)) {
      stuck = true;
      break;
    }
    seen.add(cursor);
    if (items.length >= enough) break;
  }
  // Rows are missing and the server named no place to read on from.
  if (!cursor && cut) stuck = true;
  const complete = !cursor && !cut;
  return {
    items,
    complete,
    total: complete ? items.length : total === null ? null : Math.max(total, items.length),
    cursor: complete ? null : cursor,
    // A list the server cannot take further is not offered "Load more": it would ask
    // for the same page again.
    stuck,
    pages,
    last,
  };
}

// What to say beside a list that is not all of it; "" for one that is.
//   cutWords(read, "API key", "API keys")
//   "The first 20,000 of 90,000 API keys are shown."
//   "The first 20,000 API keys are shown. There are more."   (the server gave no count)
//   "Only the first of 9 API keys is shown."                  (one row)
export function cutWords(read, one, many) {
  if (!read || read.complete !== false) return "";
  const shown = (read.items || []).length;
  const nouns = many || one + "s";
  const of = typeof read.total === "number" && read.total > shown ? " of " + formatNumber(read.total) + " " + nouns : "";
  if (!shown) return of ? "None" + of + " could be read." : "The " + nouns + " could not be read to the end of the list.";
  if (shown === 1) return of ? "Only the first" + of + " is shown." : "Only the first " + one + " is shown. There are more.";
  return of ? "The first " + formatNumber(shown) + of + " are shown." : "The first " + formatNumber(shown) + " " + nouns + " are shown. There are more.";
}

// "700 API keys", or "20,000 of 90,000 API keys" for a list that is not all of it: the
// count a heading or a status line gives. Never the rows on screen under the name of all.
export function countWords(read, one, many) {
  const shown = ((read && read.items) || []).length;
  const whole = !read || read.complete !== false;
  const total = whole ? shown : typeof read.total === "number" ? Math.max(read.total, shown) : null;
  const noun = (n) => (n === 1 ? one : many || one + "s");
  if (whole) return formatNumber(shown) + " " + noun(shown);
  if (total === null || total === shown) return shown === 1 ? "The first " + one : "The first " + formatNumber(shown) + " " + noun(2);
  return formatNumber(shown) + " of " + formatNumber(total) + " " + noun(total);
}
