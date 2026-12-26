// "Waiting for the first event…": a live check for a connection nothing has arrived for
// yet. It reads the connection every few seconds until events are there, then shows the
// first one as Trailgrep parsed it. While it waits it says what it knows: how long ago it
// looked, and whether records arrived that could not be used.

import { h, replace } from "../../lib/dom.js";
import { formatAge, plural } from "../../lib/format.js";
import { button, errorPanel, notice } from "../../components/index.js";
import { rejectSummary } from "./intake_model.js";
import { eventPanes } from "./setup_data.js";

const INTERVAL_MS = 3000;
const MAX_CHECKS = 200; // ten minutes at the usual interval

export function hasArrived(connection) {
  const c = connection || {};
  return c.waiting_for_first_event === false || Boolean(c.last_event_at) || Number(c.events_24h) > 0;
}

// firstEvent(ctx, connection, {intervalMs, maxChecks, onArrived(connection)})
// The node carries `.check()` (look now; resolves when it has) and `.stop()`.
export function firstEvent(ctx, connection, opts) {
  const o = opts || {};
  const id = connection.id;
  const interval = o.intervalMs === undefined ? INTERVAL_MS : o.intervalMs;
  const limit = o.maxChecks || MAX_CHECKS;
  const line = h("p", { class: "conn-wait-line", role: "status" });
  const extra = h("div", { class: "stack" });
  const el = h("section", { class: "conn-wait stack", "aria-label": "First event", "data-state": "waiting" }, line, extra);
  let timer = null;
  let stopped = false;
  let checks = 0;
  let busy = null;

  function schedule() {
    if (stopped || el.dataset.state !== "waiting") return;
    timer = setTimeout(() => {
      timer = null;
      check();
    }, interval);
    // In a test runner a pending timer would keep the process alive.
    if (timer && typeof timer.unref === "function") timer.unref();
  }

  function stop() {
    stopped = true;
    if (timer !== null) clearTimeout(timer);
    timer = null;
    ctx.api.cancel("first-event-" + id);
  }

  function waiting(current) {
    const skipped = rejectSummary(current);
    line.textContent = "Waiting for the first event\u2026 Looked " + plural(checks, "time", "times") + "; this page looks again every few seconds.";
    replace(
      extra,
      current && current.state === "paused" ? notice("This connection is paused, so events sent to it are refused. Resume it on its page.", { tone: "warn" }) : null,
      skipped.count
        ? notice(plural(skipped.count, "record", "records") + " arrived that Trailgrep could not use" + (skipped.reasons[0] ? ". Most often: " + skipped.reasons[0].message : "."), {
            tone: "warn",
            action: { label: "See the skipped events", href: ctx.href("/connections/" + encodeURIComponent(id), { tab: "skipped" }) },
          })
        : null,
      h("div", null, button({ label: "Look now", size: "sm", icon: "refresh", onClick: () => check() })),
    );
  }

  function gaveUp() {
    el.dataset.state = "idle";
    line.textContent = "Nothing has arrived yet.";
    replace(
      extra,
      h("p", { class: "muted" }, "Things to check on the sender: the address and the port are reachable from it, the token is the one shown here, and it has something to send."),
      h(
        "div",
        null,
        button({
          label: "Keep waiting",
          onClick: () => {
            checks = 0;
            el.dataset.state = "waiting";
            check();
          },
        }),
      ),
    );
  }

  async function arrived(current) {
    el.dataset.state = "arrived";
    line.textContent = "The first event arrived" + (current.last_event_at ? " " + formatAge(current.last_event_at) : "") + ".";
    const search = current.index ? h("a", { href: ctx.href("/search", { q: "_index=" + current.index }) }, "Search its events") : null;
    replace(extra, notice("Events are arriving.", { tone: "ok" }), search);
    if (o.onArrived) o.onArrived(current);
    try {
      // What the connection collected, parsed the way it will be stored.
      const preview = await ctx.api.previewConnection({ connection_id: id, limit: 1 });
      const first = ((preview && preview.events) || [])[0];
      if (first && !stopped) replace(extra, notice("Events are arriving. This is the first one as Trailgrep read it.", { tone: "ok" }), eventPanes(first), search);
    } catch (err) {
      // The event is in; only its preview is missing. The search link still leads to it.
    }
  }

  async function check() {
    if (stopped) return null;
    if (busy) return busy;
    if (timer !== null) clearTimeout(timer);
    timer = null;
    busy = (async () => {
      try {
        const current = await ctx.api.getConnection(id, undefined, { cancelKey: "first-event-" + id });
        if (stopped) return;
        checks += 1;
        if (hasArrived(current)) {
          await arrived(current);
        } else if (checks >= limit) {
          gaveUp();
        } else {
          waiting(current);
          schedule();
        }
      } catch (err) {
        if ((err && err.cancelled) || stopped) return;
        el.dataset.state = "error";
        line.textContent = "Could not look for the first event.";
        replace(
          extra,
          errorPanel({
            what: "Could not read the connection",
            error: err,
            compact: true,
            onRetry: () => {
              el.dataset.state = "waiting";
              check();
            },
          }),
        );
      }
    })();
    try {
      await busy;
    } finally {
      busy = null;
    }
    return null;
  }

  el.check = check;
  el.stop = stop;
  waiting(connection);
  line.textContent = "Waiting for the first event\u2026";
  schedule();
  return el;
}
