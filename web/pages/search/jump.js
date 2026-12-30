// "Jump to the data": when a page finds nothing in its time range although the indexes
// hold events outside it (a data set from years ago, say), it offers the period that
// holds them. Search, Entities and dashboards share this.

import { everyPage } from "../../lib/listing.js";
import { formatDateTime, rangeLabel, resolveTime } from "../../lib/time.js";
import { notice } from "../../components/index.js";
import { eventsOutside } from "./model.js";

// The period of the events outside `range`, or null: there are none, the caller may not
// list indexes, or the list could not be read. Answers {start, end, earliest, latest, names}.
export async function dataOutside(ctx, range, cancelKey) {
  if (!ctx.can("indexes:read")) return null;
  try {
    const page = await everyPage((query) => ctx.api.listIndexes(query, { cancelKey: cancelKey || "jump-index-spans" }), { limit: 500 });
    const now = Date.now();
    const outside = eventsOutside((page && page.items) || [], null, resolveTime(range.start, now), resolveTime(range.end || "now", now), now);
    if (!outside) return null;
    // The period that holds the events, to the minute: a chart of August 2018 drawn
    // over every year since would be one bar.
    const minute = 60000;
    const end = (Math.floor(outside.latest / minute) + 1) * minute;
    return Object.assign({}, outside, { end: end >= now ? "now" : new Date(end).toISOString().replace(".000Z", "Z") });
  } catch (err) {
    return null;
  }
}

// The sentence and the button. `onJump({start, end})` shows that period.
export function jumpOffer(range, outside, opts) {
  const o = opts || {};
  const span = formatDateTime(outside.earliest) + " to " + formatDateTime(outside.latest);
  const where = outside.names.length === 1 ? "The index " + outside.names[0] + " holds" : "Your indexes hold";
  const el = notice((o.what || "Nothing was found in ") + rangeLabel(range).toLowerCase().replace(/^last /, "the last ") + ". " + where + " events from " + span + ".", {
    tone: "info",
    action: { label: o.label || "Show that period", onClick: () => o.onJump({ start: outside.start, end: outside.end }) },
  });
  el.classList.add("jump-offer");
  return el;
}
