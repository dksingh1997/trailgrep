// The Discover and Preview steps. Discover lists what is in the bucket: the prefixes, the
// log types recognised under each and a sample object. Preview shows real events three
// ways side by side (the raw line, the parsed event, the normalised fields) with the
// timestamp that was chosen and every warning.

import { h, replace } from "../../lib/dom.js";
import { formatBytes, formatNumber } from "../../lib/format.js";
import { badge, button, codeBlock, emptyState, errorPanel, input, jsonTree, notice, skeleton, textarea } from "../../components/index.js";
import { draftBody, errorExtra, flattenFields, noun } from "./model.js";
import { checkList } from "./ui.js";

// Ask once per input; going back and forward shows the answer already held.
function asked(flow, key, call, draw, what) {
  const slot = h("div", { class: "conn-result", "aria-busy": "true" });
  async function run(force) {
    if (!force && flow.results[key]) {
      slot.setAttribute("aria-busy", "false");
      replace(slot, draw(flow.results[key], run));
      return;
    }
    slot.setAttribute("aria-busy", "true");
    replace(slot, skeleton({ lines: 5 }));
    try {
      flow.results[key] = await call();
      replace(slot, draw(flow.results[key], run));
    } catch (err) {
      if (err && err.cancelled) return;
      flow.results[key] = null;
      const checks = errorExtra(err, "checks");
      const field = errorExtra(err, "field");
      replace(
        slot,
        errorPanel({ what, error: err, onRetry: () => run(true), action: Array.isArray(checks) || (field && field !== "samples") ? { label: "Back to Give access", onClick: () => flow.go("access") } : null }),
        Array.isArray(checks) ? checkList(checks) : null,
      );
    }
    slot.setAttribute("aria-busy", "false");
  }
  run(false);
  return slot;
}

export function discoverStep(flow) {
  const { draft, source } = flow;
  const body = () => {
    const full = draftBody(draft);
    return { storage_account_id: full.storage_account_id, storage_account: full.storage_account, source_type: draft.source_type };
  };
  const prefixField = input({
    label: "Key prefix to read",
    name: "prefix",
    value: draft.prefix,
    mono: true,
    hint: "Only objects under this prefix are read. Choose one below or type it. Empty reads the whole bucket.",
    onInput: (value) => {
      draft.prefix = value;
      flow.results.preview = null;
      flow.results.estimate = null;
    },
  });
  const use = (prefix) => {
    draft.prefix = prefix;
    prefixField.setValue(prefix);
    flow.results.preview = null;
    flow.results.estimate = null;
    flow.redraw();
  };
  const result = asked(
    flow,
    "discover",
    () => flow.ctx.api.discoverConnection(body()),
    (data, rerun) => {
      const found = [];
      for (const group of data.prefixes || []) for (const type of group.source_types || []) found.push(type);
      const mine = found.filter((type) => type.source_type === draft.source_type);
      const scanned = data.scanned || {};
      if (!found.length) {
        return emptyState({
          title: "Nothing recognisable was found in " + (data.bucket || "the bucket"),
          body: data.note || "The bucket may be empty, or the logs may sit under a prefix the role cannot list. You can still type the prefix above and look at a preview.",
          action: { label: "Look again", onClick: () => rerun(true) },
        });
      }
      return h(
        "div",
        { class: "stack" },
        h("p", { class: "muted small", role: "status" }, "Looked at " + formatNumber(scanned.objects || 0) + " " + noun(scanned.objects || 0, "object", "objects") + " in " + (data.bucket || "the bucket") + (scanned.truncated ? ". The bucket is larger than the sample; there may be more." : ".")),
        data.note ? notice(data.note, { tone: "info" }) : null,
        !mine.length ? notice("No " + source.name + " logs were recognised. Other log types were found: choose a prefix anyway, or go back and choose the matching source.", { tone: "warn" }) : null,
        h(
          "ul",
          { class: "conn-found", "aria-label": "What was found" },
          mine.concat(found.filter((type) => type.source_type !== draft.source_type)).map((type) => {
            const match = type.source_type === draft.source_type;
            const chosen = match && draft.prefix === type.prefix;
            return h(
              "li",
              { class: "conn-found-item" + (match ? " is-match" : ""), "data-found": type.source_type },
              h("div", { class: "row-wrap" }, h("strong", null, type.name), match ? badge("The source you chose", { tone: "ok" }) : badge("A different source", { tone: "neutral" }), badge(type.confidence === "pattern" ? "Recognised by file name" : "A guess from the content", { tone: type.confidence === "pattern" ? "info" : "warn" })),
              h("p", { class: "mono small conn-found-prefix" }, type.prefix || "(top of the bucket)"),
              h("p", { class: "muted xsmall truncate", title: type.sample_key }, formatNumber(type.matched || 0) + " sample " + noun(type.matched || 0, "object", "objects") + ", for example " + type.sample_key),
              match ? (chosen ? badge("Using this prefix", { tone: "accent" }) : button({ label: "Use this prefix", ariaLabel: "Use the prefix " + (type.prefix || "top of the bucket"), size: "sm", onClick: () => use(type.prefix) })) : null,
            );
          }),
        ),
      );
    },
    "Could not look into the bucket",
  );
  return h("div", { class: "conn-step-body stack" }, h("h2", null, "What is in the bucket"), prefixField, result);
}

function summaryLine(summary) {
  const s = summary || {};
  const parts = [badge(formatNumber(s.events || 0) + " " + noun(s.events || 0, "event", "events") + " parsed", { tone: s.events ? "ok" : "warn" })];
  if (s.bad_records) parts.push(badge(s.bad_records + " could not be parsed", { tone: "danger" }));
  if (s.unparsed) parts.push(badge(s.unparsed + " not split into fields", { tone: "warn" }));
  if (s.step_errors) parts.push(badge(s.step_errors + " failed a transform step", { tone: "warn" }));
  if (s.missing_time) parts.push(badge(s.missing_time + " without a timestamp", { tone: "warn" }));
  if (s.dropped) parts.push(badge(s.dropped + " dropped by a transform", { tone: "neutral" }));
  if ((s.unknown_fields || []).length) parts.push(badge(s.unknown_fields.length + " fields not normalised", { tone: "neutral", title: s.unknown_fields.join(", ") }));
  return h("div", { class: "row-wrap conn-preview-summary" }, parts);
}

// What of the sample would not become an event, and why, in words: [sentence].
export function skipNotes(data) {
  const s = (data && data.summary) || {};
  const out = [];
  const records = (n) => formatNumber(n) + " " + noun(n, "record", "records");
  if (s.bad_records) out.push(records(s.bad_records) + " could not be read in this format. Such a record is skipped; the rest of its file or request is stored.");
  if (s.unparsed) out.push(records(s.unparsed) + " could not be split into fields. The preview shows each whole, in the field message; when it is collected a record the format cannot read is skipped.");
  if (s.dropped) out.push(records(s.dropped) + " would be dropped by a transform of this source, on purpose.");
  if (s.step_errors) out.push(records(s.step_errors) + " failed a transform step. They are stored as they were before that step.");
  for (const file of (data && data.files) || []) {
    if (file.error) out.push("The file " + file.key + " could not be read: " + file.error);
    else if (file.bad_records) out.push(records(file.bad_records) + " in " + file.key + " could not be read.");
  }
  return out;
}

// One event three ways. The panes sit side by side on a wide screen and stack on a
// narrow one; each is a labelled region that scrolls by itself.
export function eventPanes(event) {
  const ts = event.timestamp || {};
  const fields = flattenFields(event.normalised || {});
  return h(
    "div",
    { class: "conn-event" },
    h(
      "div",
      { class: "conn-event-time" },
      h("strong", null, "Timestamp: "),
      h("span", { class: "mono" }, ts.value || event.time || "none"),
      h("span", { class: "muted" }, " " + (ts.explanation || (event.time_source ? "From " + event.time_source + "." : ""))),
      ts.source && ts.source !== "field" ? badge("Not from the event", { tone: "warn" }) : null,
    ),
    (event.warnings || []).map((w) => notice(typeof w === "string" ? w : w.message || JSON.stringify(w), { tone: "warn" })),
    event.dropped ? notice("A transform drops this event: it will not be stored.", { tone: "warn" }) : null,
    h(
      "div",
      { class: "conn-panes" },
      h("section", { class: "conn-pane", "aria-label": "Raw line" }, h("h4", null, "Raw line"), codeBlock(event.raw === undefined || event.raw === null ? "" : String(event.raw), { label: "Raw line", wrap: true, copy: false, maxHeight: 320 })),
      h("section", { class: "conn-pane", "aria-label": "Parsed event" }, h("h4", null, "Parsed event"), jsonTree(event.parsed || {}, { expandDepth: 1 })),
      h(
        "section",
        { class: "conn-pane", "aria-label": "Normalised fields" },
        h("h4", null, "Normalised fields"),
        fields.length
          ? h("dl", { class: "conn-fields" }, fields.map((row) => [h("dt", { class: "mono" }, row.name), h("dd", { class: "mono" }, String(row.value))]))
          : h("p", { class: "muted small" }, "No field of this event maps to a normalised name. It is stored and searchable as parsed."),
      ),
    ),
  );
}

// What a preview answered: the counts, what would be skipped and why, every warning,
// the files read and the events one at a time.
//   opts: {draft, empty: node shown when no event parsed, onPattern(key_regex)}
export function previewResult(data, opts) {
  const o = opts || {};
  const events = data.events || [];
  let at = 0;
  const pane = h("div", null);
  const where = h("span", { class: "muted small", role: "status" });
  const show = (i) => {
    at = Math.max(0, Math.min(events.length - 1, i));
    where.textContent = "Event " + (at + 1) + " of " + events.length;
    replace(pane, eventPanes(events[at]));
  };
  if (events.length) show(0);
  const origin = { files: "from files in the bucket", samples: "from the samples you pasted", collected: "from events already collected", vendor: "fetched from the vendor just now" }[data.origin] || "";
  const skipped = skipNotes(data);
  const pattern = data.suggestion && data.suggestion.key_regex;
  return h(
    "div",
    { class: "stack" },
    summaryLine(data.summary),
    h("p", { class: "muted small" }, "Read as " + (data.format || "auto") + (data.compression && data.compression !== "none" ? ", " + data.compression : "") + (origin ? ", " + origin : "") + ". Events go to the index " + (data.index || (o.draft && o.draft.index) || "chosen on the next step") + "."),
    skipped.length
      ? h(
          "section",
          { class: "conn-skip-notes stack", "aria-labelledby": "conn-skip-title" },
          h("h3", { id: "conn-skip-title" }, "What would be skipped, and why"),
          h("ul", { class: "conn-needs" }, skipped.map((line) => h("li", null, line))),
          h("p", { class: "muted small" }, "Once the connection exists, every skipped record is listed with its reason and the start of its text under Skipped events on the connection's page."),
        )
      : null,
    (data.warnings || []).map((w) => notice(String(w).replace(/`/g, ""), { tone: "warn" })),
    pattern && o.onPattern
      ? h(
          "div",
          { class: "row-wrap conn-pattern" },
          button({ label: "Read the files named like this", ariaLabel: "Read the files named like " + data.suggestion.sample_key, onClick: () => o.onPattern(pattern) }),
          h("span", { class: "muted small" }, "Sets the file name pattern to "),
          h("code", null, pattern),
        )
      : null,
    (data.files || []).length
      ? h("details", { class: "conn-files" }, h("summary", null, (data.files || []).length + " sample " + noun(data.files.length, "file", "files") + " read"), h("ul", null, data.files.map((f) => h("li", { class: "mono xsmall" }, f.key + " (" + formatBytes(f.size || 0) + ", " + (f.events || 0) + " events)"))))
      : null,
    events.length ? h("div", { class: "stack" }, h("div", { class: "row" }, button({ label: "Previous event", size: "sm", onClick: () => show(at - 1) }), button({ label: "Next event", size: "sm", onClick: () => show(at + 1) }), where), pane) : o.empty || null,
  );
}

export function previewStep(flow) {
  const { draft } = flow;
  const wantsSamples = draft.method !== "s3";
  const samples = wantsSamples
    ? textarea({
        label: "Sample events",
        name: "samples",
        value: draft.samples,
        rows: 5,
        mono: true,
        hint: "One event per line. Used only for this preview.",
        onInput: (value) => {
          draft.samples = value;
        },
      })
    : null;
  const holder = h("div", null);
  function ask() {
    replace(
      holder,
      asked(
        flow,
        "preview",
        () => flow.ctx.api.previewConnection(Object.assign(draftBody(draft), { limit: 5 })),
        (data) =>
          previewResult(data, {
            draft,
            // The server proposes the pattern that lets the files under the prefix through.
            onPattern: (pattern) => {
              draft.key_regex = pattern;
              flow.results.estimate = null;
              again();
            },
            empty: emptyState({
              compact: true,
              title: "No event to show yet",
              body: wantsSamples ? "Paste a few sample events above and preview again, or continue: the first real events will show on the connection's page." : "No file under this prefix parsed as this source. Go back to Discover and check the prefix.",
              action: wantsSamples ? { label: "Preview again", onClick: again } : { label: "Back to Discover", onClick: () => flow.go("discover") },
            }),
          }),
        "Could not preview events",
      ),
    );
  }
  function again() {
    flow.results.preview = null;
    ask();
  }
  ask();
  return h(
    "div",
    { class: "conn-step-body stack" },
    h("h2", null, "Check how events will be read"),
    samples,
    samples ? h("div", null, button({ label: "Preview again", icon: "refresh", onClick: again })) : null,
    draft.key_regex ? h("p", { class: "muted small conn-pattern-set" }, "Only files whose name matches ", h("code", null, draft.key_regex), " are read.") : null,
    holder,
  );
}
