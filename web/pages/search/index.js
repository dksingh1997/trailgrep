// Search (docs/spec/product.md section 6).
//
// How it stays fast: typing only repaints the editor; a debounced, cancellable validate
// call underlines errors; Run (Cmd/Ctrl+Enter) fires the query and the histogram as two
// cancellable requests; a newer run aborts the older one; the previous result stays on
// screen, dimmed, until the new one arrives. The URL carries the query, the time range
// and the view, so the address bar is the share link and Back works.

import { h, clear, debounce } from "../../lib/dom.js";
import { everyPage } from "../../lib/listing.js";
import { fieldStats } from "../../lib/jsonview.js";
import { excludeValue, includeValue, requireField } from "../../lib/query/edit.js";
import { formatDateTime, rangeFromQuery, rangeLabel, resolveTime, toIso, validateRange } from "../../lib/time.js";
import { button, chartFrame, emptyState, errorPanel, histogram, notice, queryEditor, skeleton, truthMarks } from "../../components/index.js";
import { actionsMenu } from "./actions.js";
import { openEventDetail } from "./detail.js";
import { historyButton } from "./history.js";
import { liveTail } from "./live.js";
import { DEFAULT_COLUMNS, EVENT_LIMIT, eventsOutside, factsDetails, factsHeadline, knownFields, mergeHistory, pushHistory, queryText, readHistory, readUrl, resultKind, urlPatch } from "./model.js";
import { resultsView } from "./results.js";
import { fieldSidebar } from "./sidebar.js";

const VALIDATE_MS = 250;
const CHART_HINT = "Drag across the bars to zoom into that time.";

export function render(ctx) {
  let current = ctx;
  const storage = globalThis.localStorage || null;
  const historyUser = () => ((current.store.get("me") || {}).user || {}).id || null; // whose queries this browser keeps
  const fromUrl = readUrl(ctx.query);
  const state = {
    text: fromUrl.text,
    range: ctx.store.get("timeRange"),
    view: fromUrl.view,
    display: fromUrl.display,
    columns: fromUrl.columns || DEFAULT_COLUMNS.slice(),
    eventId: fromUrl.eventId,
    result: null,
    resultText: null, // the query that gave `result` (the editor's text may have changed since)
    resultRange: null, // the time range that gave `result`
    limit: EVENT_LIMIT, // how many events the last run asked for ("Load more" raises it)
    fields: [],
    known: [], // field statistics for autocomplete: the index's, then the result's
  };
  let serverHistory = []; // GET /v1/query/history items, for Alt+Up in the editor
  let ran = null; // {text, range} of the last run
  let shown = null; // {text, range} of the run that gave the result on screen, as they were run; null when no result is there
  let running = false; // a search is on its way
  let runSeq = 0;
  let detail = null;
  let destroyed = false;
  let live = null; // the live tail while "Live" is on (live.js)

  // --- parts ---------------------------------------------------------------
  const editor = queryEditor({
    value: state.text,
    rows: 2,
    label: "Query",
    onChange: (text) => {
      state.text = text;
      validateSoon();
    },
    onRun: () => run({ push: true }),
    suggest: (text, cursor) => current.api.suggestQuery({ query: text, cursor, start: state.range.start, end: state.range.end }, { cancelKey: "search-suggest" }),
    known: () => ({ fields: state.known.length ? state.known : state.fields, columns: state.result && state.result.columns ? state.result.columns : [] }),
    history: () => mergeHistory(readHistory(storage, historyUser()), serverHistory),
  });
  const mac = /Mac|iPhone|iPad/.test((globalThis.navigator && globalThis.navigator.platform) || "");
  const runButton = button({ label: "Run", icon: "play", variant: "primary", kbd: (mac ? "\u2318" : "Ctrl") + "+Enter", title: "Run the query", onClick: () => run({ push: true }) });
  // Not setBusy(): that disables the button, and a second Run must be able to replace
  // the first.
  const setRunning = (on) => {
    running = on;
    runButton.classList.toggle("is-busy", on);
    if (on) runButton.setAttribute("aria-busy", "true");
    else runButton.removeAttribute("aria-busy");
  };
  // Live: the events that match the filter as they are ingested, instead of a search
  // over the time range. The button is a switch.
  const liveButton = button({ label: "Live", icon: "dot", pressed: false, title: "Show the events that match as they are ingested", onClick: () => (live ? stopLive("") : startLive()) });
  const liveNote = h("div", { class: "search-live-note" });
  const facts = h("div", { class: "search-facts", role: "status" });
  const chart = histogram({ buckets: [], spanSeconds: 3600, height: 110, label: "Events over time", onBrush: ({ startMs, endMs }) => current.store.set("timeRange", { start: toIso(startMs), end: toIso(endMs) }) });
  const chartMarks = h("div", { class: "search-histogram-marks" });
  const chartCard = chartFrame({ title: "Events over time", subtitle: CHART_HINT, chart, tableData: chart.tableData() });
  // What stands in the chart's place after its request failed, or null. The chart and
  // the results are two requests: a chart that could not be loaded must not go on
  // showing the bars of the search before it above the results of this one.
  let chartGone = null;
  const sidebar = fieldSidebar({
    onInclude: (field, value) => edit(includeValue(state.text, field, value)),
    onExclude: (field, value) => edit(excludeValue(state.text, field, value)),
    onRequire: (field, present) => edit(requireField(state.text, field, present)),
    onToggleColumn: (field) => toggleColumn(field),
    isColumn: (field) => state.columns.includes(field),
  });
  const results = resultsView({
    onOpenEvent: (event) => openDetail(event),
    onInclude: (field, value) => edit(includeValue(state.text, field, value)),
    onColumns: (keys) => {
      state.columns = keys.length ? keys : DEFAULT_COLUMNS.slice();
      syncUrl(false);
      redraw();
    },
    onView: (view) => {
      state.view = view;
      syncUrl(false);
      redraw();
    },
    onDisplay: (display) => {
      state.display = display;
      syncUrl(false);
      redraw();
    },
    // "Load more" belongs to the result on screen. While another search is on its way that
    // result is about to go: a click on it must not take the place of that search.
    onMore: (limit) => {
      if (running) return;
      state.limit = limit;
      run({ more: true });
    },
  });
  const histogramCard = h("div", { class: "card search-histogram" }, chartCard, chartMarks);
  const el = h(
    "div",
    { class: "page search" },
    h("div", { class: "search-top" }, h("h1", { class: "sr-only" }, "Search"), h("div", { class: "search-editor" }, editor), h("div", { class: "search-run" }, runButton, liveButton, historyButton(ctx, { onPick: (picked) => openFromHistory(picked) }), actionsMenu(ctx, () => state))),
    liveNote,
    facts,
    histogramCard,
    h("div", { class: "search-main" }, sidebar, results),
  );
  results.setBody(skeleton({ kind: "table", rows: 10, label: "Loading events" }));

  // --- behaviour -----------------------------------------------------------
  function syncUrl(push) {
    current.setQuery(urlPatch(state), { push: Boolean(push) });
  }

  function redraw() {
    if (state.result) results.show(state);
    sidebar.refresh();
  }

  // The result has left the screen: an error stands in its place, or the live tail does.
  // From here on nothing is there to draw again, to export, or to make a panel of, until
  // a search gives a result.
  function forgetResult() {
    state.result = null;
    state.resultText = null;
    state.resultRange = null;
    shown = null;
  }

  function toggleColumn(field) {
    state.columns = state.columns.includes(field) ? state.columns.filter((key) => key !== field) : state.columns.concat([field]);
    if (state.columns.length === 0) state.columns = DEFAULT_COLUMNS.slice();
    syncUrl(false);
    redraw();
  }

  // A click that edits the query: change the text, then run it.
  function edit(text) {
    if (text === state.text) return;
    state.text = text;
    editor.setValue(text);
    run({ push: true });
  }

  // A query chosen from the history dialog: its text and, when it had one, its time
  // range. Setting the global range runs the search through the subscription below.
  function openFromHistory(picked) {
    state.text = picked.text;
    editor.setValue(picked.text);
    const range = picked.range;
    if (range && (range.start !== state.range.start || range.end !== state.range.end) && !validateRange(range, Date.now())) {
      ran = null;
      current.store.set("timeRange", range);
    } else {
      run({ push: true });
    }
  }

  const validateSoon = debounce(async () => {
    const text = state.text;
    if (text.trim() === "") return;
    try {
      await current.api.validateQuery({ query: text }, { cancelKey: "search-validate" });
      if (state.text === text) editor.setError(null);
    } catch (err) {
      if (err && err.code === "invalid_query" && state.text === text) editor.setError({ message: err.message, position: err.position });
    }
  }, VALIDATE_MS);

  // The indexes with the time of their first and last event, asked for once when a
  // search comes back empty. A role that cannot list indexes gets the plain empty state.
  let indexSpans = null;
  function loadIndexSpans() {
    if (!indexSpans) {
      indexSpans = current.can("indexes:read")
        ? everyPage((query) => current.api.listIndexes(query, { cancelKey: "search-index-spans" }), { limit: 500 }).then(
            (page) => (page && page.items) || [],
            () => ((indexSpans = null), []),
          )
        : Promise.resolve([]);
    }
    return indexSpans;
  }

  // Nothing matched in the range, but the indexes hold events outside it (a data set
  // from years ago, say): offer the range that holds all of them.
  async function offerAllTime(mine, result, range, text) {
    const items = await loadIndexSpans();
    if (mine !== runSeq || destroyed || state.result !== result) return;
    const now = Date.now();
    // No ordinary index holds an event: the workspace is empty, and a wider range would
    // find nothing either. The next step is a source.
    const ordinary = items.filter((index) => index && index.name && !index.builtin && !String(index.name).startsWith("_"));
    if (current.can("indexes:read") && !ordinary.some((index) => index.events > 0 || index.earliest_at)) {
      results.setBody(emptyState({ icon: "plug", title: "No events yet", body: "No source has delivered events to this workspace. Connect one and its events show here within minutes.", action: { label: "Connect a source", href: current.href("/connections", { tab: "catalog" }) } }));
      return;
    }
    // "Search the last 7 days" stays the first step while that would find the events: all
    // time is offered when the indexes hold events outside the range and those 7 days.
    const outside = eventsOutside(items, result.meta && result.meta.indexes, Math.min(resolveTime(range.start, now), now - 7 * 86400000), Math.max(resolveTime(range.end, now), now), now);
    if (!outside) return;
    const span = formatDateTime(outside.earliest) + " to " + formatDateTime(outside.latest);
    results.setBody(
      emptyState({
        icon: "search",
        title: "No events match",
        body: (text.trim() ? "Nothing matched this query in " : "There are no events in ") + rangeLabel(range).toLowerCase().replace(/^last /, "the last ") + ". " + (outside.names.length === 1 ? "The index " + outside.names[0] + " holds" : "The indexes " + outside.names.join(", ") + " hold") + " events from " + span + ".",
        action: { label: "Search all time", onClick: () => current.store.set("timeRange", { start: outside.start, end: outside.end }) },
        secondary: text.trim() ? { label: "Clear the query", onClick: clearQuery } : null,
      }),
    );
  }

  // No event, in an answer that says it is not whole (its read stopped early): "nothing
  // matches" is not known, and a wider time range would have the search read less of it.
  function showEmptyCut(result) {
    const notes = ((result.meta && result.meta.notes) || []).map((note) => String(note));
    results.setBody(
      emptyState({
        icon: "search",
        title: "No events found in the part that was read",
        body: "The search stopped before it had read every event, so events that match may exist.",
        note: notes.length ? notes.join(" ") : "Narrow the time range or add a filter, then run the search again.",
      }),
    );
  }

  // "Clear the query" under an empty result: search without the filter. The editor may be
  // empty already, cleared while the search was on its way, and then it is run as it is.
  function clearQuery() {
    if (state.text === "") run({ push: true });
    else edit("");
  }

  // `text` and `range` are those of the search that came back empty. The editor may hold
  // another text by now: "there are no events" is said of a search without a filter, and
  // not of one whose filter matched nothing.
  function showEmpty(text, range) {
    // "All time" is already the widest there is: nothing wider to offer.
    const wider = range.start !== "all" && (range.start !== "-7d" || range.end !== "now");
    results.setBody(
      emptyState({
        icon: "search",
        title: "No events match",
        body: (text.trim() ? "Nothing matched this query in " : "There are no events in ") + rangeLabel(range).toLowerCase().replace(/^last /, "the last ") + ".",
        action: wider ? { label: "Search the last 7 days", onClick: () => current.store.set("timeRange", { start: "-7d", end: "now" }) } : { label: "Connect a source", href: current.href("/connections") },
        secondary: text.trim() ? { label: "Clear the query", onClick: clearQuery } : null,
      }),
    );
  }

  // Above the result: how much, how long, how exact. How it was reached is one click away.
  // `text` is the query that gave this result, not what the editor holds by now.
  function showFacts(result, text) {
    clear(facts).append(...factsHeadline(result, text).map((line, i) => h("span", { class: "search-fact" + (i === 0 ? " search-fact-lead" : "") }, line)));
    const more = factsDetails(result, text);
    if (more.length) facts.appendChild(h("details", { class: "search-facts-more" }, h("summary", null, "Details"), h("ul", { class: "search-facts-detail" }, more.map((text) => h("li", null, text)))));
  }

  // --- the chart above the results -------------------------------------------
  function showChart(hist) {
    if (chartGone) {
      chartCard.setChart(chart);
      chartCard.setSubtitle(CHART_HINT);
      chartGone = null;
    }
    chart.update({ buckets: hist.buckets, spanSeconds: hist.span_seconds });
    chartCard.setTableData(chart.tableData());
    chart.setLoading(false);
    // The bars of a read that stopped early are a lower bound: the chart says so.
    const marks = truthMarks(hist.meta || { partial: hist.partial, more: hist.more });
    if (marks) chartMarks.replaceChildren(marks);
    else chartMarks.replaceChildren();
  }

  // The request for the chart failed. The bars, their table and their marks are those
  // of another search: all three go, and the card says that there is no chart and why.
  // An empty chart would say "No events in this time range", which nobody found out.
  function showChartFailed(err) {
    chart.update({ buckets: [] });
    chart.setLoading(false);
    chartMarks.replaceChildren();
    // The editor and the results already say what is wrong with a query.
    chartGone =
      err && err.code === "invalid_query"
        ? notice("No chart: the query has an error.", { tone: "warn" })
        : notice("The chart could not be loaded. " + ((err && err.message) || "The server did not say why."), { tone: "danger", action: { label: "Try again", onClick: () => run() } });
    chartGone.classList.add("search-histogram-failed");
    chartCard.setChart(chartGone);
    chartCard.setTableData(null);
    chartCard.setSubtitle("");
  }

  // --- live ----------------------------------------------------------------
  // While it is on, the histogram and the field list (both describe a finished search)
  // are put away, and Run starts the tail again with what is in the editor.
  function startLive() {
    if (live) live.destroy();
    runSeq += 1; // an answer of a search still out is no longer wanted
    for (const key of ["search-run", "search-histogram"]) current.api.cancel(key);
    setRunning(false);
    results.setStale(false);
    chart.setLoading(false);
    clear(facts);
    forgetResult(); // the tail stands where the result was
    liveNote.replaceChildren();
    editor.setError(null);
    live = liveTail({
      api: current.api,
      text: state.text,
      onOpenEvent: (event) => openDetail(event),
      onOff: (message) => stopLive(message),
      // The text is not a query: mark where, as a search would.
      onInvalid: (err) => {
        editor.setError({ message: err.message, position: err.position });
        editor.focus();
      },
    });
    liveButton.setAttribute("aria-pressed", "true");
    el.classList.add("is-live");
    histogramCard.hidden = true;
    sidebar.hidden = true;
    results.setBody(live.el);
    live.start();
  }

  // `message`: why the server could not tail this query (it has stages, say).
  function stopLive(message) {
    if (!live) return;
    live.destroy();
    live = null;
    liveButton.setAttribute("aria-pressed", "false");
    el.classList.remove("is-live");
    histogramCard.hidden = false;
    sidebar.hidden = false;
    if (!destroyed) run({ push: false });
    // After run(), which clears the note of an earlier refusal.
    if (message) liveNote.replaceChildren(notice("Live is off. " + message, { tone: "warn" }));
  }

  async function run(opts) {
    const more = Boolean(opts && opts.more);
    if (live) {
      // Live has no time range and no limit to raise: the same switch, the new filter.
      syncUrl(Boolean(opts && opts.push) && (!ran || ran.text !== state.text));
      ran = { text: state.text, range: state.range };
      pushHistory(storage, state.text, historyUser());
      startLive();
      return;
    }
    liveNote.replaceChildren();
    if (!more) state.limit = EVENT_LIMIT;
    // "Load more" is the search on screen again with a higher limit: the query and the time
    // range that gave the result, whatever was typed into the editor since. The editor's
    // text stays what it is, unrun: not in the URL's history, not in the list of past
    // queries, and its error mark is its own.
    const again = more && shown ? shown : null;
    const text = again ? again.text : state.text;
    const range = again ? again.range : state.range;
    const problem = validateRange(range, Date.now());
    if (problem) {
      forgetResult();
      clear(facts);
      results.setBody(errorPanel({ what: "Could not run the search", why: problem, fix: "Choose a time range in the picker at the top of the page." }));
      return;
    }
    const mine = (runSeq += 1);
    if (!again) {
      validateSoon.cancel();
      const textChanged = !ran || ran.text !== text;
      ran = { text, range };
      syncUrl(Boolean(opts && opts.push) && textChanged);
      pushHistory(storage, text, historyUser());
    }
    setRunning(true);
    results.setStale(true); // the previous result stays visible while this one loads
    if (!more) {
      chart.setLoading(true);
      // What is known of the chart stays until the answer is in, shown as asked for again.
      if (chartGone) chartGone.classList.add("is-stale");
    }
    // An empty editor means every event; the server wants that written as `*`.
    const body = { query: queryText(text), start: range.start, end: range.end };
    // "Load more" is the same search with a higher limit: the chart above is unchanged.
    const histRequest = more ? Promise.resolve() : current.api.queryHistogram(body, { cancelKey: "search-histogram" }).then(
      (hist) => {
        if (mine !== runSeq || destroyed) return;
        showChart(hist);
      },
      (err) => {
        // Cancelled, or the answer for a search that a newer one replaced: not this chart's.
        if ((err && err.cancelled) || mine !== runSeq || destroyed) return;
        showChartFailed(err);
      },
    );
    try {
      const result = await current.api.runQuery(Object.assign({ limit: state.limit }, body), { cancelKey: "search-run" });
      if (mine !== runSeq || destroyed) return;
      state.result = result;
      state.resultText = queryText(text); // the query this result answers; the editor may move on
      state.resultRange = range; // and the time range it was asked over
      shown = { text, range };
      state.keepPlace = more;
      if (!again) editor.setError(null);
      if (!more) results.resetPaging();
      showFacts(result, state.resultText);
      if (resultKind(result) === "events") {
        state.fields = fieldStats(result.events, { top: 8 });
        sidebar.update({ fields: state.fields, total: result.events.length });
        if (result.events.length === 0 && result.meta && result.meta.more === true) showEmptyCut(result);
        else if (result.events.length === 0) {
          showEmpty(text, range);
          offerAllTime(mine, result, range, text);
        } else results.show(state);
        if (state.eventId) {
          const wanted = result.events.find((event) => event._id === state.eventId);
          if (wanted && !detail) openDetail(wanted);
        }
      } else {
        results.show(state);
      }
    } catch (err) {
      if ((err && err.cancelled) || mine !== runSeq || destroyed) return;
      clear(facts);
      forgetResult(); // an error stands where the result was
      if (err.code === "invalid_query") {
        editor.setError({ message: err.message, position: err.position });
        // The old result is no longer the answer to what is in the editor.
        results.setBody(errorPanel({ what: "The query has an error", why: err.message, fix: "Fix it at the underlined position, then run it again.", compact: true }));
        editor.focus();
      } else {
        results.setBody(errorPanel({ what: "Could not run the search", error: err, onRetry: () => run() }));
      }
    } finally {
      if (mine === runSeq) {
        results.setStale(false);
        setRunning(false);
      }
    }
    await histRequest;
  }

  function openDetail(event) {
    if (detail) detail.close();
    state.eventId = event._id;
    syncUrl(false);
    detail = openEventDetail({
      event,
      api: current.api,
      onInclude: (field, value) => edit(includeValue(state.text, field, value)),
      onExclude: (field, value) => edit(excludeValue(state.text, field, value)),
      onToggleColumn: (field) => toggleColumn(field),
      isColumn: (field) => state.columns.includes(field),
      onOpenEvent: (other) => openDetail(other),
      onPivot: (pivot) => {
        state.text = pivot.text;
        editor.setValue(pivot.text);
        ran = null;
        if (pivot.range) current.store.set("timeRange", pivot.range); // the subscription runs the search
        else run({ push: true });
      },
      onClose: () => {
        detail = null;
        if (state.eventId === event._id) {
          state.eventId = null;
          if (!destroyed) syncUrl(false);
        }
      },
    });
  }

  // The global time range (top bar, histogram brush, pivots) drives a new run.
  const unsubscribe = current.store.subscribe("timeRange", (range) => {
    if (range.start === state.range.start && range.end === state.range.end) return;
    state.range = range;
    if (live) return; // live shows what arrives now: the range is used when it is turned off
    run({ push: false });
  });

  // Field names for autocomplete before any result is loaded: the fields of the
  // ordinary indexes (the built-in ones, _audit and the like, are searched only when
  // named). Failure is fine: the server's suggest endpoint and the loaded result cover it.
  async function loadKnownFields() {
    let names = [];
    if (current.can("indexes:read")) {
      try {
        const page = await everyPage((query) => current.api.listIndexes(query, { cancelKey: "search-indexes" }), { limit: 100 });
        names = ((page && page.items) || []).filter((index) => index && index.name && !index.builtin && !String(index.name).startsWith("_")).sort((a, b) => (b.events || 0) - (a.events || 0)).map((index) => index.name);
      } catch (err) {
        names = [];
      }
    }
    if (names.length === 0) names = ["main"];
    const found = [];
    for (const name of names.slice(0, 3)) {
      try {
        found.push(await current.api.listIndexFields(name, { top: 8 }));
      } catch (err) {
        // An index with no fields yet, or one outside this caller's scope.
      }
      if (destroyed) return;
    }
    state.known = knownFields(found);
  }
  loadKnownFields();

  // The server's history feeds Alt+Up, so queries run elsewhere can be recalled here.
  current.api.getQueryHistory({ limit: 50 }, { cancelKey: "search-history-recall" }).then(
    (page) => {
      serverHistory = (page && page.items) || [];
    },
    () => {},
  );

  run({ push: false });

  return {
    el,
    // The URL changed under us (Back, a link, a saved query): follow it.
    update(next) {
      current = next;
      const url = readUrl(next.query);
      const viewChanged = url.view !== state.view || url.display !== state.display || (url.columns && url.columns.join(",") !== state.columns.join(","));
      state.view = url.view;
      state.display = url.display;
      if (url.columns) state.columns = url.columns;
      // Take the URL's time range here, so that when the app then sets the global range
      // the subscription above sees nothing new and the search runs once.
      const urlRange = rangeFromQuery(next.query, state.range, Date.now());
      const rangeChanged = urlRange.start !== state.range.start || urlRange.end !== state.range.end;
      if (rangeChanged) state.range = urlRange;
      if (url.text !== state.text || (rangeChanged && !live)) {
        state.text = url.text;
        editor.setValue(url.text);
        run({ push: false });
      } else if (viewChanged) {
        redraw();
      }
    },
    destroy() {
      destroyed = true;
      if (live) live.destroy();
      live = null;
      unsubscribe();
      validateSoon.cancel();
      if (detail) detail.close();
      for (const key of ["search-run", "search-histogram", "search-validate", "search-suggest", "search-indexes", "search-index-spans", "search-context", "search-export", "search-history", "search-history-recall"]) current.api.cancel(key);
    },
  };
}

// Kept for pages that link here: the hash for a search.
export function searchHref(href, text, range) {
  const query = { q: text };
  if (range) Object.assign(query, { start: range.start, end: range.end });
  return href("/search", query);
}
