// Library, Threat feeds: the dialogs that add or change a feed.
//
//   POST /v1/threat-feeds          {preset: "cisa_kev"}, or a feed of your own:
//                                  {name, type, url, title, interval_seconds,
//                                   expire_after_seconds, max_age_seconds, headers, username,
//                                   password, bearer_token, options, table, allow_http,
//                                   allow_private}
//   PUT  /v1/threat-feeds/{id}     the fields to change; a built-in feed takes its schedule only
//   POST /v1/threat-feeds/test     the same body, or {id, ...changes}: fetched and read once,
//                                  nothing saved; {ok, error, indicators, shown, counts}
//
// No answer carries a secret: a saved header value comes back as ***, a password or token
// as has_password / has_bearer_token. Sent back unchanged, or left out, they stay as saved.
// The server names a refused part flat on the error, as `field`.

import { h, replace } from "../../lib/dom.js";
import { formatNumber, plural } from "../../lib/format.js";
import { SECRET_MARKER, isSecretMarker } from "../../lib/safe.js";
import { badge, button, checkbox, form, input, modal, notice, secretInput, select, textarea, toast } from "../../components/index.js";
import { errInfo } from "../alerts/kit.js";

export const TYPE_WORDS = Object.freeze({ plain: "Plain list, one indicator on each line", csv: "CSV, with columns you name", misp: "MISP feed", stix: "STIX 2.1 bundle", taxii: "TAXII 2.1 collection", json: "JSON catalog" });
export const FEED_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const UNIT_SECONDS = { s: 1, m: 60, h: 3600, d: 86400 };
const SPAN_WORDS = "Give a number and a unit, such as 30m, 6h or 1d.";
const SAMPLE_SHOWN = 5;

// "30m" -> 1800; null for anything that is not a number and a unit.
export function secondsOf(text) {
  const found = /^([0-9]{1,8})\s*([smhd])$/.exec(String(text === null || text === undefined ? "" : text).trim().toLowerCase());
  return found ? Number(found[1]) * UNIT_SECONDS[found[2]] : null;
}

// 1800 -> "30m", as the server writes schedule.every. Nothing gives "".
export function spanOf(seconds) {
  if (seconds === null || seconds === undefined || seconds === "") return "";
  const n = Number(seconds);
  for (const unit of ["d", "h", "m"]) if (n >= UNIT_SECONDS[unit] && n % UNIT_SECONDS[unit] === 0) return n / UNIT_SECONDS[unit] + unit;
  return n + "s";
}

// "X-Org: abc" on each line -> {"X-Org": "abc"}; null when a line is not Name: value.
export function headersOf(text) {
  const out = {};
  for (const line of String(text || "").split("\n")) {
    if (!line.trim()) continue;
    const at = line.indexOf(":");
    if (at < 1 || !line.slice(at + 1).trim()) return null;
    out[line.slice(0, at).trim()] = line.slice(at + 1).trim();
  }
  return out;
}

// The `options` of the body: the JSON box, with the column of a csv feed and the collection
// of a taxii feed from their own boxes. null when the JSON box does not hold an object.
export function optionsOf(v) {
  let out = {};
  if (String(v.options || "").trim()) {
    try {
      out = JSON.parse(v.options);
    } catch (err) {
      return null;
    }
    if (!out || typeof out !== "object" || Array.isArray(out)) return null;
  }
  if (v.type === "csv" && String(v.indicator_column || "").trim()) out.mapping = Object.assign({}, out.mapping, { indicator: v.indicator_column.trim() });
  if (v.type === "taxii" && String(v.collection || "").trim()) out.collection = v.collection.trim();
  return out;
}

// What the form starts with: a feed as the list shows it, or the defaults of a new one.
export function feedValues(feed) {
  const f = feed || {};
  const options = Object.assign({}, f.options);
  const mapping = Object.assign({}, options.mapping);
  const indicator = mapping.indicator || "";
  delete mapping.indicator;
  if (Object.keys(mapping).length) options.mapping = mapping;
  else delete options.mapping;
  const collection = options.collection || "";
  delete options.collection;
  return {
    name: f.name || "",
    title: f.title && f.title !== f.name ? f.title : "",
    type: f.type || "plain",
    url: f.url || "",
    every: feed ? spanOf(f.schedule && f.schedule.interval_seconds) : "1h",
    expire: feed ? spanOf(f.expire_after_seconds) : "30d",
    max_age: spanOf(f.max_age_seconds),
    headers: Object.keys(f.headers || {}).map((name) => name + ": " + f.headers[name]).join("\n"),
    username: f.username || "",
    password: f.has_password ? SECRET_MARKER : "",
    bearer_token: f.has_bearer_token ? SECRET_MARKER : "",
    indicator_column: indicator,
    collection: String(collection),
    options: Object.keys(options).length ? JSON.stringify(options, null, 2) : "",
    table: f.table && f.table !== f.name ? f.table : "",
    allow_http: Boolean(f.allow_http),
    allow_private: Boolean(f.allow_private),
  };
}

// What is wrong with the form, by field name. opts: {feed, preset, test, admin}.
export function feedProblems(v, opts) {
  const o = opts || {};
  const out = {};
  if (secondsOf(v.every) === null) out.every = SPAN_WORDS;
  if (String(v.expire || "").trim() && secondsOf(v.expire) === null) out.expire = SPAN_WORDS;
  if (String(v.max_age || "").trim() && secondsOf(v.max_age) === null) out.max_age = SPAN_WORDS;
  if (o.preset) return out;
  const name = String(v.name || "").trim();
  if (!o.feed && !(o.test && !name) && !FEED_NAME.test(name)) out.name = name ? "A feed's name has only letters, digits, _ and -, and is at most 64 long." : "Give the feed a name.";
  const url = String(v.url || "").trim();
  const plainHttp = v.allow_http === undefined ? Boolean(o.feed && o.feed.allow_http) : v.allow_http;
  if (!/^https?:\/\/\S+$/i.test(url)) out.url = "Give the https address the feed is fetched from.";
  else if (/^http:/i.test(url) && !plainHttp) out.url = "Only https addresses are fetched." + (o.admin ? " Tick Fetch over plain http below to fetch this one anyway." : "");
  if (headersOf(v.headers) === null) out.headers = "Write each header as Name: value, one on each line.";
  const options = optionsOf(v);
  if (options === null) out.options = 'This must be a JSON object, for example {"default_type": "ip"}.';
  else if (v.type === "csv" && !(options.mapping && options.mapping.indicator)) out.indicator_column = "A csv feed needs the name of the column that holds the indicator.";
  else if (v.type === "taxii" && !options.collection) out.collection = "A taxii feed needs the id or title of the collection to read.";
  return out;
}

// The body the server takes. A new feed leaves out what is empty; a change sends what the
// form shows, so that emptying a box clears it. A secret left as saved is not sent.
export function feedBody(v, opts) {
  const o = opts || {};
  const feed = o.feed || null;
  const schedule = { interval_seconds: secondsOf(v.every), expire_after_seconds: String(v.expire || "").trim() ? secondsOf(v.expire) : null };
  if (String(v.max_age || "").trim()) schedule.max_age_seconds = secondsOf(v.max_age);
  else if (feed) schedule.max_age_seconds = null;
  if (o.preset) return schedule;
  const body = Object.assign(feed ? {} : { name: v.name.trim() }, { type: v.type, url: v.url.trim() }, schedule);
  if (v.title.trim() || feed) body.title = v.title.trim();
  const headers = headersOf(v.headers) || {};
  if (Object.keys(headers).length || feed) body.headers = headers;
  if (v.username.trim() || feed) body.username = v.username.trim();
  for (const secret of ["password", "bearer_token"]) if (v[secret] && !isSecretMarker(v[secret])) body[secret] = v[secret];
  const options = optionsOf(v) || {};
  if (Object.keys(options).length || feed) body.options = options;
  if (v.table.trim() || feed) body.table = v.table.trim() || feed.name;
  for (const flag of ["allow_http", "allow_private"]) if (v[flag] !== undefined && (v[flag] || feed)) body[flag] = Boolean(v[flag]);
  return body;
}

// The body of a test: a draft may have no name yet; a saved feed is tested by its id, so
// that the server uses the secrets it has.
export function testBody(v, feed) {
  const body = feedBody(v, { feed });
  if (feed) return Object.assign({ id: feed.id }, body);
  if (!body.name) delete body.name;
  return body;
}

// The form's name for the part the server refused, or null when the form has no box for it.
export function feedField(field) {
  const name = String(field || "");
  if (!name || name.startsWith("allow_")) return null;
  if (name === "format") return "type";
  if (name.startsWith("headers")) return "headers";
  if (name.startsWith("options")) return "options";
  return { interval_seconds: "every", schedule: "every", expire_after_seconds: "expire", max_age_seconds: "max_age" }[name] || name;
}

// form() reads err.details.field; the server sends `field` flat. Put it where form() looks.
// A 403 for allow_http or allow_private lists them as `fields`, a list of names; form()
// reads `fields` as {name: message}, so the list is taken out and the sentence is shown
// above the buttons.
function withField(err) {
  if (!err || typeof err !== "object") return err;
  const details = Object.assign({}, err.details);
  if (Array.isArray(details.fields)) delete details.fields;
  const field = feedField(errInfo(err, "field"));
  if (field) details.field = field;
  err.details = details;
  return err;
}

export function kindWords(byKind) {
  return Object.keys(byKind || {}).map((kind) => formatNumber(byKind[kind]) + " " + kind).join(", ");
}

// What a test answered, in words, with the first indicators it read.
export function testResult(answer) {
  const a = answer || {};
  if (!a.ok) return notice("The test failed: " + (a.error || "the server did not say why."), { tone: "danger" });
  const counts = a.counts || {};
  const first = (a.indicators || []).slice(0, SAMPLE_SHOWN);
  const kinds = kindWords(counts.by_kind);
  if (!counts.total) return notice("The feed answered, and no indicator could be read from it. Check the type. Nothing was saved.", { tone: "warn" });
  return h(
    "div",
    { class: "stack" },
    notice("The feed answered with " + plural(counts.total, "indicator") + (kinds ? " (" + kinds + ")" : "") + ". Nothing was saved.", { tone: "ok" }),
    h("ul", { class: "library-threat-sample", "aria-label": "The first indicators read" }, first.map((row) => h("li", null, h("span", { class: "mono" }, row.indicator), " ", h("span", { class: "muted" }, row.type)))),
  );
}

// Add a feed of your own, or change one. opts: {feed, types, onSaved(feed)}. A built-in
// feed (feed.preset) takes its schedule and nothing else.
export function feedDialog(ctx, opts) {
  const o = opts || {};
  const feed = o.feed || null;
  const preset = Boolean(feed && feed.preset);
  const admin = ctx.can("settings:write");
  const start = feedValues(feed);
  const types = ((o.types && o.types.length ? o.types : ["plain", "csv", "misp", "stix", "taxii"]).concat(start.type)).filter((id, i, all) => all.indexOf(id) === i);
  const indicator = input({ label: "Indicator column", name: "indicator_column", value: start.indicator_column, mono: true, hint: "The column of the CSV that holds the indicator." });
  const collection = input({ label: "Collection", name: "collection", value: start.collection, mono: true, hint: "The id or title of the collection to read." });
  const showFor = (type) => {
    indicator.hidden = type !== "csv";
    collection.hidden = type !== "taxii";
  };
  showFor(start.type);
  const schedule = [
    input({ label: "Fetch every", name: "every", value: start.every, required: true, mono: true, hint: "A number and a unit: 30m, 6h or 1d. Due feeds are looked for every five minutes." }),
    input({ label: "Drop a delisted indicator after", name: "expire", value: start.expire, mono: true, hint: "How long an indicator stays once the feed no longer lists it, such as 30d. Empty keeps it for ever." }),
    input({ label: "Also drop indicators older than", name: "max_age", value: start.max_age, mono: true, hint: "Optional, such as 90d. It applies to indicators the feed still lists." }),
  ];
  const own = [
    input({ label: "Name", name: "name", value: start.name, required: !feed, readOnly: Boolean(feed), mono: true, maxLength: 64, hint: feed ? "A feed's name is its id and cannot change." : "Letters, digits, _ and -. It is the feed's id and the name of its lookup table." }),
    input({ label: "Title", name: "title", value: start.title, hint: "Optional. Shown in lists in place of the name." }),
    select({ label: "Type", name: "type", value: start.type, options: types.map((id) => ({ value: id, label: TYPE_WORDS[id] || id })), onChange: showFor }),
    input({ label: "Address", name: "url", value: start.url, required: true, mono: true, placeholder: "https://feeds.example.com/blocklist.txt", hint: "The https address of the file; the API root of a TAXII server; the base address of a MISP feed. The server fetches it, your browser does not." + (feed && feed.url_has_credentials ? " The saved address has a key or sign-in that is not shown: leave the address as it is to keep it." : "") }),
    indicator,
    collection,
    schedule,
    textarea({ label: "Request headers", name: "headers", value: start.headers, mono: true, rows: 2, placeholder: "X-Api-Key: ${FEED_KEY}", hint: "Optional. One on each line, as Name: value. A saved value shows as ***: leave it to keep it. ${NAME} is replaced by that environment variable of the server." }),
    input({ label: "User name", name: "username", value: start.username, hint: "Optional. For HTTP basic authentication, with the password." }),
    secretInput({ label: "Password", name: "password", value: start.password }),
    secretInput({ label: "Bearer token", name: "bearer_token", value: start.bearer_token, hint: "Optional. Sent as Authorization: Bearer." }),
    textarea({ label: "Other settings of the type", name: "options", value: start.options, mono: true, rows: 2, hint: 'Optional, as JSON. For example {"default_type": "ip"} for a plain list.' }),
    input({ label: "Lookup table", name: "table", value: start.table, mono: true, hint: "Optional. Empty writes the table named after the feed." }),
    // The two that open the server's own network need settings:write as well.
    admin ? checkbox({ label: "Fetch over plain http", name: "allow_http", checked: start.allow_http, hint: "Anyone on the way can change what is fetched." }) : null,
    admin ? checkbox({ label: "Fetch from an address on your own network", name: "allow_private", checked: start.allow_private, hint: "For a MISP or TAXII server of your own." }) : null,
  ];
  const result = h("div", { class: "library-threat-result", "aria-live": "polite" });
  const test = button({ label: "Test", icon: "play", onClick: runTest });
  const testRow = h("div", { class: "library-threat-test" }, h("div", { class: "row row-wrap" }, test, h("span", { class: "muted small" }, "Fetches and reads the feed once. Nothing is saved.")), result);
  const title = feed ? feed.title || feed.name : "";

  async function runTest() {
    const v = body.getValues();
    // The answer of an earlier test says nothing about what is in the form now.
    replace(result);
    if (body.setErrors(feedProblems(v, { feed, admin, test: true }))) return;
    test.setBusy(true);
    try {
      replace(result, testResult(await ctx.api.testThreatFeed(testBody(v, feed))));
    } catch (err) {
      if (err && err.cancelled) return;
      const field = feedField(errInfo(err, "field"));
      if (!field || !body.setErrors({ [field]: err.message })) replace(result, notice("The test could not run: " + ((err && err.message) || "the server did not say why."), { tone: "danger" }));
    } finally {
      test.setBusy(false);
    }
  }

  const body = form({
    fields: preset ? [h("p", { class: "muted" }, "A built-in feed takes its schedule and nothing else. To change more, add a feed of your own.")].concat(schedule) : own.flat().concat(testRow),
    submitLabel: feed ? "Save changes" : "Add the feed",
    failLabel: feed ? "Could not save the feed" : "Could not add the feed",
    secondary: { label: "Cancel", onClick: () => dialog.close() },
    validate: (v) => feedProblems(v, { feed, preset, admin }),
    onSubmit: async (v) => {
      let saved;
      try {
        saved = feed ? await ctx.api.updateThreatFeed(feed.id, feedBody(v, { feed, preset })) : await ctx.api.createThreatFeed(feedBody(v));
      } catch (err) {
        throw withField(err);
      }
      dialog.close();
      toast(feed ? "Saved " + (saved.title || saved.name) + "." : "Added the feed " + (saved.title || saved.name) + ". It is fetched within a few minutes, or at once with Fetch now.", { kind: "success" });
      if (o.onSaved) o.onSaved(saved);
    },
  });
  const dialog = modal({ title: feed ? "Change " + title : "Add a feed of your own", size: "md", body });
  return dialog;
}

// The built-in feeds the list offers, each with its licence. opts: {presets, onAdded(feed)}.
export function presetDialog(ctx, opts) {
  const o = opts || {};
  const rows = (o.presets || []).map((preset) => {
    const problem = h("div", { class: "library-threat-problem" });
    const add = button({
      label: "Add",
      ariaLabel: "Add " + preset.title,
      variant: "primary",
      size: "sm",
      onClick: async () => {
        add.setBusy(true);
        replace(problem);
        try {
          const made = await ctx.api.createThreatFeed({ preset: preset.id });
          dialog.close();
          toast("Added " + (made.title || preset.title) + ". It is fetched within a few minutes, or at once with Fetch now.", { kind: "success" });
          if (o.onAdded) o.onAdded(made);
        } catch (err) {
          if (err && err.cancelled) return;
          replace(problem, notice("Could not add " + preset.title + ": " + ((err && err.message) || "the server did not say why."), { tone: "danger" }));
        } finally {
          add.setBusy(false);
        }
      },
    });
    return h(
      "li",
      { class: "library-threat-preset", "data-preset": preset.id },
      h("div", { class: "library-threat-preset-head" }, h("h3", null, preset.title), preset.enabled ? badge("Added", { tone: "ok" }) : add),
      h(
        "p",
        { class: "muted small" },
        "Fetched every " + spanOf(preset.interval_seconds) + "." + (preset.needs_key ? " " : " Needs no key. ") + "Licence: " + preset.licence + ". ",
        preset.terms_url ? h("a", { href: preset.terms_url, target: "_blank", rel: "noopener noreferrer", "aria-label": "The publisher's terms for " + preset.title }, "The publisher's terms") : null,
        preset.terms_url && preset.terms_read_on ? " were read on " + preset.terms_read_on + "." : null,
      ),
      problem,
    );
  });
  const dialog = modal({
    title: "Add from a preset",
    size: "md",
    body: h("div", { class: "stack" }, h("p", { class: "muted" }, "Feeds that ship with Trailgrep. Each is free to use; publishers change their terms, so read them again before you rely on a feed."), h("ul", { class: "library-threat-presets", "aria-label": "Built-in feeds" }, rows)),
  });
  return dialog;
}
