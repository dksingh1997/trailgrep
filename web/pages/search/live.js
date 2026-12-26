// Live tail on the Search page: the events that match a filter, as they are ingested.
// POST /v1/query/tail is polled with a cursor (src/trailgrep/queryapi/tail.py). The rules
// the server asks of a client, all kept here:
//
//   - the query is the same on every poll: the cursor is bound to it;
//   - the cursor is replaced by `next` after every answer, an empty one too;
//   - `items` are appended in the order given (ingest order, oldest first);
//   - the next poll waits `poll_after_ms`;
//   - `meta.notes` are shown; an answer that left events out (`skipped` above 0,
//     `meta.partial`) adds to a count that stays in view, and its notes stay with it,
//     because they say why and the next answer, two seconds later, has none;
//     `reset` draws a divider;
//   - 429: wait `retry_after` seconds; `invalid_cursor`: start again without a cursor;
//     `unsupported_query` (a query with stages): say why and turn live off;
//     `invalid_query`: the text cannot be read at all, so the editor marks where and
//     live waits, paused, for the text to be fixed and run again;
//   - no polling while the tab is hidden or after the page is left;
//   - the page keeps the newest LIVE_KEEP events and drops the oldest; Pause stops the
//     polling and Resume goes on from the same cursor.

import { h } from "../../lib/dom.js";
import { formatNumber } from "../../lib/format.js";
import { printable } from "../../lib/safe.js";
import { formatDateTime } from "../../lib/time.js";
import { button, notice } from "../../components/index.js";
import { errInfo } from "../alerts/kit.js";
import { eventSummary, queryText } from "./model.js";

export const LIVE_KEEP = 2000;
export const LIVE_LIMIT = 200;
const CANCEL_KEY = "search-live";

function timeText(value) {
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? printable(value) : formatDateTime(ms, { seconds: true });
}

// "Events appear about 12 s after they are ingested." The first answer holds events
// that may be old, so its lag says nothing; the settle time is what the server waits.
export function delayText(answer, first) {
  const lag = !first && typeof answer.lag_ms === "number" ? answer.lag_ms : null;
  const ms = lag === null ? answer.settle_ms : lag;
  if (typeof ms !== "number") return "";
  const seconds = Math.max(1, Math.round(ms / 1000));
  return "Events appear about " + formatNumber(seconds) + " s after they are ingested.";
}

// liveTail({api, text, onOpenEvent(event), onOff(message), onInvalid(error), schedule, doc, keep})
//   schedule(fn, ms) -> cancel()   (setTimeout by default; a test passes its own)
// Returns {el, start(), pause(), resume(), destroy(), state()}.
export function liveTail(opts) {
  const o = opts || {};
  const api = o.api;
  const query = queryText(o.text || "");
  const keep = o.keep || LIVE_KEEP;
  const doc = o.doc === undefined ? globalThis.document : o.doc;
  const schedule = o.schedule || ((fn, ms) => {
    const id = setTimeout(fn, ms);
    return () => clearTimeout(id);
  });

  let after = null; // the cursor: always the `next` of the last answer
  let cancelNext = null;
  let polling = false;
  let paused = false;
  let ended = false;
  let answers = 0;
  let shown = 0;
  let dropped = 0;
  let delay = "";
  let lag = null; // ms from ingest to shown, as last measured on an answer after the first
  let leftOut = 0; // events the server left out since this view started
  let why = []; // the notes of the last answer that left events out

  const status = h("p", { class: "search-live-status", role: "status" });
  const notes = h("div", { class: "search-live-notes" });
  const list = h("ol", { class: "search-live-list", "aria-label": "Live events, oldest first" });
  const empty = h("p", { class: "search-live-empty muted" }, "Waiting for the first event that matches\u2026");
  const pauseButton = button({ label: "Pause", size: "sm", onClick: () => (paused ? resume() : pause()) });
  const stopButton = button({ label: "Stop live", size: "sm", variant: "ghost", onClick: () => off("") });
  const el = h("div", { class: "search-live" }, h("div", { class: "search-live-bar" }, status, h("span", { class: "grow" }), pauseButton, stopButton), notes, empty, list);

  const hidden = () => Boolean(doc && doc.visibilityState === "hidden");

  function say() {
    const count = shown ? formatNumber(shown) + (shown === 1 ? " event" : " events") + " shown, the newest last" : "No event yet";
    const cut = dropped ? ". The oldest " + formatNumber(dropped) + " left the page: it keeps the newest " + formatNumber(keep) : "";
    status.textContent = (paused ? "Live is paused. " : "Live. ") + count + cut + ". " + delay;
    empty.hidden = shown > 0 || paused;
  }

  function divider(text) {
    list.appendChild(h("li", { class: "search-live-divider", role: "separator" }, text));
  }

  function append(events) {
    for (const event of events) {
      list.appendChild(
        h(
          "li",
          { class: "search-live-event" },
          h("time", { class: "mono", datetime: event._time }, timeText(event._time)),
          h("span", { class: "muted search-live-type" }, printable(event._type, 40)),
          h("span", { class: "grow truncate" }, printable(eventSummary(event), 160)),
          o.onOpenEvent ? button({ label: "Details", size: "sm", variant: "ghost", onClick: () => o.onOpenEvent(event) }) : null,
        ),
      );
      shown += 1;
    }
    // The page keeps the newest; the oldest events leave first (dividers with them).
    while (shown > keep && list.firstChild) {
      const first = list.firstChild;
      if (first.classList.contains("search-live-event")) {
        shown -= 1;
        dropped += 1;
      }
      list.removeChild(first);
    }
  }

  function later(ms) {
    if (cancelNext) cancelNext();
    cancelNext = schedule(() => {
      cancelNext = null;
      poll();
    }, Math.max(0, Number(ms) || 0));
  }

  function off(message) {
    if (ended) return;
    destroy();
    if (o.onOff) o.onOff(message || "");
  }

  async function poll() {
    if (ended || paused || polling || hidden()) return;
    polling = true;
    const body = { query, limit: LIVE_LIMIT };
    if (after) body.after = after;
    let answer;
    try {
      answer = await api.tailQuery(body, { cancelKey: CANCEL_KEY });
    } catch (err) {
      polling = false;
      if (ended || (err && err.cancelled)) return;
      if (err && err.status === 429) {
        const wait = Math.max(1, Number(errInfo(err, "retry_after")) || 5);
        notes.replaceChildren(notice("The server asked for fewer requests. Live goes on in " + wait + " s; no event is lost.", { tone: "info" }));
        later(wait * 1000);
        return;
      }
      if (err && err.code === "invalid_cursor") {
        // The place it stood at is no longer good: begin again at the newest events.
        after = null;
        divider("Live could not go on from where it was, so it starts again at the newest events. A search finds the ones in between.");
        later(0);
        return;
      }
      if (err && err.code === "unsupported_query") {
        off(err.message || "Live takes a filter only: remove everything from the first | on.");
        return;
      }
      if (err && err.code === "invalid_query") {
        // Asking again would get the same answer: wait for the text to change.
        paused = true;
        pauseButton.hidden = true;
        notes.replaceChildren(notice("Live cannot start: " + err.message + " Fix the query and run it again.", { tone: "danger" }));
        say();
        if (o.onInvalid) o.onInvalid(err);
        return;
      }
      paused = true;
      pauseButton.setLabel("Resume");
      notes.replaceChildren(notice("Live stopped: " + ((err && err.message) || "the server did not answer") + " The events above are still right. Resume to try again.", { tone: "danger" }));
      say();
      return;
    }
    polling = false;
    if (ended) return;
    answers += 1;
    // The cursor is replaced after every answer, an empty one too: it also remembers
    // what was already returned.
    if (answer && typeof answer.next === "string" && answer.next) after = answer.next;
    if (answer.reset) divider("Live was too far behind and starts again here. The events in between are not shown; a search finds them.");
    append(answer.items || []);
    const texts = ((answer.meta && answer.meta.notes) || []).map(String);
    if (answer.skipped > 0 || (answer.meta && answer.meta.partial)) {
      leftOut += Number(answer.skipped) || 0;
      why = texts;
    }
    const said = texts.concat(why.filter((text) => !texts.includes(text))).map((text) => notice(text, { tone: "info" }));
    if (leftOut > 0) said.push(notice(formatNumber(leftOut) + (leftOut === 1 ? " event was left out of this live view. A search finds it." : " events were left out of this live view. A search finds them."), { tone: "warn" }));
    notes.replaceChildren(...said);
    // The lag last measured stands until a later answer with events measures it again.
    if (answers > 1 && typeof answer.lag_ms === "number") lag = answer.lag_ms;
    delay = delayText({ lag_ms: lag, settle_ms: answer.settle_ms }, lag === null) || delay;
    say();
    if (!paused) later(answer.poll_after_ms || 2000);
  }

  function pause() {
    if (ended || paused) return;
    paused = true;
    if (cancelNext) cancelNext();
    cancelNext = null;
    pauseButton.setLabel("Resume");
    say();
  }

  function resume() {
    if (ended || !paused) return;
    paused = false;
    pauseButton.setLabel("Pause");
    notes.replaceChildren();
    say();
    poll();
  }

  // A hidden tab asks for nothing; when it is shown again the tail goes on from its cursor.
  function onVisibility() {
    if (ended || paused) return;
    if (hidden()) {
      if (cancelNext) cancelNext();
      cancelNext = null;
    } else if (!cancelNext) poll();
  }
  if (doc && doc.addEventListener) doc.addEventListener("visibilitychange", onVisibility);

  function destroy() {
    if (ended) return;
    ended = true;
    if (cancelNext) cancelNext();
    cancelNext = null;
    if (doc && doc.removeEventListener) doc.removeEventListener("visibilitychange", onVisibility);
    if (api && api.cancel) api.cancel(CANCEL_KEY);
  }

  say();
  return {
    el,
    start: () => poll(),
    pause,
    resume,
    destroy,
    visibilityChanged: onVisibility,
    state: () => ({ after, paused, ended, shown, dropped, waiting: Boolean(cancelNext) }),
  };
}
