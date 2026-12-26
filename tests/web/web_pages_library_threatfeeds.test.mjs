// pages/library, the Threat feeds tab: the list with each feed's table, schedule, last
// refresh, indicators and status; adding a preset or a feed of your own (with Test);
// fetch now, change and delete; what a configuration feed and a role without
// lookups:write may do. Over payloads captured from the server's own handlers
// (tests/web/payloads/library/capture_threatfeeds.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems } from "./helpers.mjs";
import { payload, me, mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";
import { boot } from "./appkit.mjs";

const { document } = installDom();
const index = await import(join(WEB, "pages", "library", "index.js"));
const feeds = await import(join(WEB, "pages", "library", "threatfeeds.js"));
const forms = await import(join(WEB, "pages", "library", "threatfeedform.js"));
const { errorFromResponse } = await import(join(WEB, "lib", "api.js"));

const P = (name) => payload("library", "threat_" + name);
const LISTED = P("feeds");
const BLOCKLIST = P("feed"); // the feed of our own, after its first good fetch
const ONE = { items: [BLOCKLIST], next: null, total: 1, presets: LISTED.presets, types: LISTED.types };

// A captured refusal is {status, body: {error: {code, message, ...extra}}}. The server
// sends the extra fields flat, so on a plain error they sit on the error itself ...
function flatError(name) {
  const saved = P(name);
  return Object.assign(new Error(saved.body.error.message), saved.body.error, { status: saved.status });
}
// ... and the API client keeps them as `details` too.
const clientError = (name) => errorFromResponse(P(name).status, P(name).body, "POST", "/v1/threat-feeds");

const cardOf = (el, id) => el.querySelector('li[data-feed="' + id + '"]');
const named = (root, name) => root.querySelectorAll("button, a").find((b) => (b.getAttribute("aria-label") || textOf(b)) === name) || null;
const dialogOf = () => overlays(document).querySelectorAll('[role="dialog"], [role="alertdialog"]').at(-1) || null;
const field = (root, name) => root.querySelector('[name="' + name + '"]');
const fieldErrorOf = (root, name) => textOf(field(root, name).closest(".field").querySelector(".field-error"));
const toastText = () => textOf(toasts(document));

async function open(api, options) {
  const out = await mount(document, index, Object.assign({ path: "/library", query: { tab: "threat-feeds" }, api: Object.assign({ listThreatFeeds: async () => LISTED }, api), me: me("admin") }, options || {}));
  await tick(5);
  return out;
}

function fill(dialog, values) {
  for (const name of Object.keys(values)) {
    const control = field(dialog, name);
    if (control.localName === "select") {
      control.value = values[name];
      fire(control, "change");
    } else type(control, values[name]);
  }
}

test("threat feeds are a tab of the Library; the form's values become the body the server takes", () => {
  assert.deepEqual(index.LIBRARY_TABS, ["queries", "lookups", "feeds", "threat-feeds"]);
  assert.equal(index.libraryTab({ tab: "threat-feeds" }, () => true), "threat-feeds");
  assert.deepEqual([forms.secondsOf("30m"), forms.secondsOf(" 6H "), forms.secondsOf("1d"), forms.secondsOf("soon"), forms.secondsOf("")], [1800, 21600, 86400, null, null]);
  assert.deepEqual([1800, 43200, 86400, 90, null].map(forms.spanOf), ["30m", "12h", "1d", "90s", ""], "spans read as the server writes schedule.every");
  assert.deepEqual(forms.headersOf("X-Org: org-1\n\nAccept: text/plain"), { "X-Org": "org-1", Accept: "text/plain" });
  assert.equal(forms.headersOf("no colon here"), null);

  const draft = Object.assign(forms.feedValues(null), { name: " blocklist ", url: "https://feeds.example.com/blocklist.txt", every: "30m" });
  assert.deepEqual(forms.feedBody(draft), { name: "blocklist", type: "plain", url: "https://feeds.example.com/blocklist.txt", interval_seconds: 1800, expire_after_seconds: 2592000 });
  assert.deepEqual(forms.feedProblems(draft, {}), {});
  assert.deepEqual(Object.keys(forms.feedProblems(Object.assign({}, draft, { name: "bad name", url: "http://feeds.example.com/x", every: "often", headers: "nope", options: "[1]" }), {})), ["every", "name", "url", "headers", "options"]);
  assert.match(forms.feedProblems(Object.assign({}, draft, { type: "csv" }), {}).indicator_column, /column that holds the indicator/);
  assert.deepEqual(forms.feedBody(Object.assign({}, draft, { type: "csv", indicator_column: "ioc", options: '{"delimiter": ";"}', expire: "" })).options, { delimiter: ";", mapping: { indicator: "ioc" } });
  assert.equal(forms.feedBody(Object.assign({}, draft, { expire: "" })).expire_after_seconds, null, "empty keeps a delisted indicator for ever");

  // A saved feed: what the list shows goes back as it was shown, so its secrets stay.
  const saved = forms.feedValues(BLOCKLIST);
  assert.equal(saved.headers, "Accept: text/plain\nX-Org: ***");
  assert.deepEqual(forms.feedBody(saved, { feed: BLOCKLIST }), { type: "plain", url: "https://feeds.example.com/blocklist.txt", interval_seconds: 1800, expire_after_seconds: 2592000, max_age_seconds: null, title: "Partner blocklist", headers: { Accept: "text/plain", "X-Org": "***" }, username: "", options: {}, table: "blocklist", allow_http: false, allow_private: false });
  assert.deepEqual(forms.testBody(saved, BLOCKLIST).id, "blocklist");
  assert.deepEqual(forms.feedBody(Object.assign({}, saved, { every: "12h" }), { feed: BLOCKLIST, preset: true }), { interval_seconds: 43200, expire_after_seconds: 2592000, max_age_seconds: null });
  assert.deepEqual(["url", "format", "headers.X-Org", "interval_seconds", "allow_private", ""].map(forms.feedField), ["url", "type", "headers", "every", null, null]);
  assert.equal(feeds.sentence("feed x: it answered HTTP 404"), "Feed x: it answered HTTP 404.");
});

test("the list shows each feed's table, schedule, last refresh, indicators and status", async () => {
  let answer;
  const { el, ctx } = await open({ listThreatFeeds: () => new Promise((resolve) => { answer = resolve; }) });
  assert.ok(el.querySelector('[role="status"][aria-label="Loading"]'));
  assert.deepEqual(a11yProblems(document), []);
  answer(LISTED);
  await tick(5);
  assert.deepEqual(ctx.calls[0].args, [{}, { cancelKey: "library-threat-feeds" }]);
  assert.equal(el.querySelector('.alerts-kit-nav a[aria-current="page"]').textContent, "Threat feeds");
  assert.equal(findByText(el, "Threat feeds", "a").getAttribute("href"), "#/library?tab=threat-feeds");
  assert.equal(el.querySelectorAll("li[data-feed]").length, 4);
  assert.match(textOf(el.querySelector(".library-summary")), /4 threat feeds, 2 failing/);

  const kev = cardOf(el, "cisa_kev");
  assert.match(textOf(kev), /CISA Known Exploited Vulnerabilities catalog\s*cisa_kev\s*Fetched/);
  assert.match(textOf(kev), /Lookup table\s*cisa_kev\s*Schedule\s*Every 12h, next fetch .*Last refresh.*, 2 added, 0 removed\s*Indicators\s*2: 2 cve\s*Type\s*JSON catalog\s*Fetched from\s*https:\/\/www\.cisa\.gov\/.*Licence\s*CC0 1\.0 Universal/);
  assert.equal(findByText(kev, "cisa_kev", "a").getAttribute("href"), "#/library?tab=lookups&table=cisa_kev", "the table opens in the Lookup tables tab");

  const tor = cardOf(el, "tor_exit_nodes");
  assert.match(textOf(tor), /Tor Project: exit relay addresses\s*tor_exit_nodes\s*Not fetched yet/);
  assert.match(textOf(tor), /Lookup table\s*tor_exit_nodes\s*\(written by the first fetch\).*Every 1h.*Last refresh\s*Never\s*Indicators\s*0/);
  assert.equal(tor.querySelector('a[href*="table="]'), null, "no link to a table that is not written yet");

  const own = cardOf(el, "blocklist");
  assert.match(textOf(own), /Partner blocklist, hourly\s*blocklist\s*Failed/);
  assert.match(textOf(own.querySelector(".library-threat-reason")), /^Why it failed: Feed blocklist: https:\/\/feeds\.example\.com\/blocklist\.txt answered HTTP 404\. Its lookup table is as it was\.$/);
  assert.match(textOf(own), /Indicators\s*3: 1 cidr, 1 domain, 1 ip.*Fetched from\s*https:\/\/feeds\.example\.com\/blocklist\.txt\s*\(its key or sign-in is saved and not shown\)/);
  assert.match(textOf(cardOf(el, "legacy")), /^legacy\s*Cannot be used\s*From the configuration\s*Why it cannot be used: Feed legacy: 'url' must be an https URL\./);
  assert.deepEqual(a11yProblems(document), []);
});

test("add from a preset: the presets the list offers, with their licence; Add sends {preset}", async () => {
  let listed = P("feeds_empty");
  const { el, calls } = await open({ listThreatFeeds: async () => listed, createThreatFeed: async () => P("preset_created") });
  assert.match(textOf(el.querySelector(".empty")), /No threat feeds yet/);
  assert.ok(named(el.querySelector(".empty"), "Add a feed of your own"));
  assert.equal(el.querySelectorAll("button").length, 2, "the two ways to add are offered once, in the empty state");
  fire(named(el, "Add from a preset"), "click");
  let dialog = dialogOf();
  assert.deepEqual(dialog.querySelectorAll("li[data-preset]").map((li) => li.getAttribute("data-preset")), ["cisa_kev", "feodo_tracker", "tor_exit_nodes"]);
  const kev = dialog.querySelector('li[data-preset="cisa_kev"]');
  assert.match(textOf(kev), /CISA Known Exploited Vulnerabilities catalog\s*Add\s*Fetched every 1d\. Needs no key\. Licence: CC0 1\.0 Universal\. The publisher's terms were read on 2026-12-24\./);
  assert.equal(kev.querySelector("a").getAttribute("href"), "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt");
  assert.deepEqual(a11yProblems(document), []);
  listed = LISTED;
  fire(named(dialog, "Add CISA Known Exploited Vulnerabilities catalog"), "click");
  await tick(5);
  assert.deepEqual(calls("createThreatFeed")[0].args, [{ preset: "cisa_kev" }]);
  assert.equal(dialogOf(), null, "the dialog closes once the feed is added");
  assert.match(toastText(), /Added CISA Known Exploited Vulnerabilities catalog\./);
  assert.equal(calls("listThreatFeeds").length, 2, "the list is read again");
  assert.equal(el.querySelectorAll("li[data-feed]").length, 4);

  // A preset that is on already says so; what the server refuses is said beside the preset.
  const taken = await open({ createThreatFeed: () => Promise.reject(flatError("error_preset_taken")) });
  fire(named(taken.el, "Add from a preset"), "click");
  dialog = dialogOf();
  assert.match(textOf(dialog.querySelector('li[data-preset="tor_exit_nodes"]')), /Added/);
  assert.equal(named(dialog, "Add Tor Project: exit relay addresses"), null);
  fire(named(dialog, "Add abuse.ch Feodo Tracker: botnet command-and-control servers"), "click");
  await tick(5);
  assert.deepEqual(taken.calls("createThreatFeed")[0].args, [{ preset: "feodo_tracker" }]);
  assert.match(textOf(dialog.querySelector('li[data-preset="feodo_tracker"] [role="alert"]')), /Could not add abuse\.ch Feodo Tracker.*There is already a threat feed named cisa_kev\./);
  assert.ok(dialogOf(), "the dialog stays open");
  assert.deepEqual(a11yProblems(document), []);
});

test("fetch now: a refresh that answers ok: false shows its reason beside the feed", async () => {
  let answer = P("refresh_failed");
  const { el, calls } = await open({ listThreatFeeds: async () => ONE, refreshThreatFeed: async () => { if (answer instanceof Error) throw answer; return answer; } });
  assert.match(textOf(cardOf(el, "blocklist")), /Partner blocklist\s*blocklist\s*Fetched/);
  assert.equal(cardOf(el, "blocklist").querySelector(".library-threat-reason"), null);
  fire(named(el, "Fetch Partner blocklist now"), "click");
  await tick(5);
  assert.deepEqual(calls("refreshThreatFeed")[0].args, ["blocklist"]);
  const card = cardOf(el, "blocklist");
  assert.match(textOf(card), /blocklist\s*Failed/, "the feed in the answer replaces the one shown");
  assert.equal(textOf(card.querySelector(".library-threat-reason")), "Fetch now failed: Feed blocklist: https://feeds.example.com/blocklist.txt answered HTTP 404. Its lookup table is as it was.");
  assert.match(textOf(card), /Indicators\s*3: 1 cidr, 1 domain, 1 ip/, "the table is as it was");
  assert.match(toastText(), /Could not fetch Partner blocklist\. The reason is shown with the feed\./);
  assert.equal(calls("listThreatFeeds").length, 1);
  assert.deepEqual(a11yProblems(document), []);

  // A refusal of the request itself is shown the same way; a good fetch clears it.
  answer = Object.assign(new Error("Another refresh is still running. Try again in a moment."), { status: 409, code: "refresh_running" });
  fire(named(el, "Fetch Partner blocklist, hourly now"), "click");
  await tick(5);
  assert.match(textOf(cardOf(el, "blocklist").querySelector(".library-threat-reason")), /^Fetch now failed: Another refresh is still running\. Try again in a moment\./);
  answer = P("refreshed");
  fire(named(el, "Fetch Partner blocklist, hourly now"), "click");
  await tick(5);
  assert.equal(cardOf(el, "blocklist").querySelector(".library-threat-reason"), null);
  assert.match(textOf(cardOf(el, "blocklist")), /Partner blocklist\s*blocklist\s*Fetched/);
  assert.match(toastText(), /Fetched Partner blocklist, hourly: 3 added, 0 removed, 3 indicators now\./);
  assert.deepEqual(a11yProblems(document), []);
});

test("a feed of your own: Test says what the feed answered; a refused field lands next to its field", async () => {
  let refuse = flatError("error_url");
  let tested = P("test_failed");
  const api = {
    createThreatFeed: async () => { if (refuse) throw refuse; return P("created"); },
    testThreatFeed: async () => { if (tested instanceof Error) throw tested; return tested; },
  };
  const { el, calls } = await open(api, { me: me("detection_engineer") });
  fire(named(el, "Add a feed of your own"), "click");
  const dialog = dialogOf();
  assert.match(textOf(dialog), /Add a feed of your own/);
  assert.deepEqual(dialog.querySelectorAll("select[name=type] option").map((o) => o.value), LISTED.types);
  assert.equal(field(dialog, "allow_private"), null, "opening the server's own network needs settings:write");
  assert.equal(field(dialog, "indicator_column").closest(".field").hidden, true);
  assert.deepEqual(a11yProblems(document), []);

  // The page asks for what is missing before the server has to.
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(fieldErrorOf(dialog, "name"), "Give the feed a name.");
  assert.equal(fieldErrorOf(dialog, "url"), "Give the https address the feed is fetched from.");
  assert.equal(calls("createThreatFeed").length, 0);

  // Test: a draft needs no name yet. A feed that cannot be fetched answers ok: false.
  fill(dialog, { url: "https://feeds.example.com/gone.txt", every: "30m", headers: "X-Org: org-secret-42\nAccept: text/plain" });
  type(field(dialog, "bearer_token"), "tok-secret-abcdef");
  fire(named(dialog, "Test"), "click");
  await tick(5);
  assert.deepEqual(calls("testThreatFeed")[0].args, [{ type: "plain", url: "https://feeds.example.com/gone.txt", interval_seconds: 1800, expire_after_seconds: 2592000, headers: { "X-Org": "org-secret-42", Accept: "text/plain" }, bearer_token: "tok-secret-abcdef" }]);
  assert.equal(textOf(dialog.querySelector(".library-threat-result [role=alert]")), "The test failed: Feed blocklist: https://feeds.example.com/gone.txt answered HTTP 404.");
  assert.equal(toastText(), "", "the reason is beside the form, not in a toast");
  assert.deepEqual(a11yProblems(document), []);
  tested = clientError("error_test_url");
  fire(named(dialog, "Test"), "click");
  await tick(5);
  assert.match(fieldErrorOf(dialog, "url"), /points at a private, loopback or link-local address/, "a test the server refuses names the field too");
  tested = P("test_ok");
  fill(dialog, { url: "https://feeds.example.com/blocklist.txt?key=EXAMPLEKEY" });
  fire(named(dialog, "Test"), "click");
  await tick(5);
  assert.equal(fieldErrorOf(dialog, "url"), "");
  assert.match(textOf(dialog.querySelector(".library-threat-result")), /The feed answered with 3 indicators \(1 cidr, 1 domain, 1 ip\)\. Nothing was saved\.\s*198\.51\.100\.7 ip\s*198\.51\.100\.0\/28 cidr\s*bad\.example\.com domain/);
  assert.equal(calls("createThreatFeed").length, 0, "a test saves nothing");

  // Save: each refusal sits under the field the server names, in both shapes of the error.
  fill(dialog, { name: "blocklist", title: "Partner blocklist", table: "partner" });
  for (const [error, name, words] of [
    [flatError("error_url"), "url", /The feed's URL cannot be used/],
    [clientError("error_name_taken"), "name", /There is already a threat feed named blocklist/],
    [flatError("error_table_taken"), "table", /already writes the lookup table blocklist/],
    [clientError("error_header"), "headers", /Send the value of the header X-Org/],
  ]) {
    refuse = error;
    fire(dialog.querySelector("form"), "submit");
    await tick(5);
    assert.match(fieldErrorOf(dialog, name), words, name);
    assert.equal(field(dialog, name).getAttribute("aria-invalid"), "true");
    assert.equal(dialog.querySelector(".form-error").childNodes.length, 0, "said once, at the field");
    assert.equal(field(dialog, "name").value, "blocklist", "what was typed is kept");
    assert.deepEqual(a11yProblems(document), []);
  }
  // A refusal that names no box of the form is said above the buttons.
  for (const [error, words] of [[flatError("error_csv_mapping"), /a csv feed needs options\.mapping\.indicator/], [clientError("error_private"), /needs the settings:write permission/]]) {
    refuse = error;
    fire(dialog.querySelector("form"), "submit");
    await tick(5);
    assert.match(textOf(dialog.querySelector(".form-error")), /Could not add the feed/);
    assert.match(textOf(dialog.querySelector(".form-error")), words);
    assert.equal(dialog.querySelectorAll(".field.has-error").length, 0, "no box is blamed for it");
  }
  refuse = null;
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(calls("createThreatFeed").at(-1).args, [{ name: "blocklist", type: "plain", url: "https://feeds.example.com/blocklist.txt?key=EXAMPLEKEY", interval_seconds: 1800, expire_after_seconds: 2592000, title: "Partner blocklist", headers: { "X-Org": "org-secret-42", Accept: "text/plain" }, bearer_token: "tok-secret-abcdef", table: "partner" }]);
  assert.equal(dialogOf(), null);
  assert.match(toastText(), /Added the feed Partner blocklist\./);
  assert.equal(calls("listThreatFeeds").length, 2, "the list is read again");
  assert.deepEqual(a11yProblems(document), []);
});

test("a csv feed asks for its column; an administrator may open the server's own network", async () => {
  const { el, calls } = await open({ createThreatFeed: async () => P("created") });
  fire(named(el, "Add a feed of your own"), "click");
  const dialog = dialogOf();
  fill(dialog, { name: "inside", type: "csv", url: "http://10.1.2.3/list.csv" });
  assert.equal(field(dialog, "indicator_column").closest(".field").hidden, false);
  assert.equal(field(dialog, "collection").closest(".field").hidden, true);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.match(fieldErrorOf(dialog, "url"), /Only https addresses are fetched\. Tick Fetch over plain http below/);
  assert.match(fieldErrorOf(dialog, "indicator_column"), /A csv feed needs the name of the column/);
  for (const name of ["allow_http", "allow_private"]) {
    field(dialog, name).checked = true;
    fire(field(dialog, name), "change");
  }
  fill(dialog, { indicator_column: "ioc", expire: "", max_age: "90d" });
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(calls("createThreatFeed")[0].args, [{ name: "inside", type: "csv", url: "http://10.1.2.3/list.csv", interval_seconds: 3600, expire_after_seconds: null, max_age_seconds: 7776000, options: { mapping: { indicator: "ioc" } }, allow_http: true, allow_private: true }]);
  assert.deepEqual(a11yProblems(document), []);
});

test("change: a feed's secrets stay as saved; a built-in feed takes its schedule only", async () => {
  const sent = [];
  const api = { updateThreatFeed: async (id, body) => { sent.push([id, body]); return id === "cisa_kev" ? P("preset_updated") : P("updated"); }, testThreatFeed: async () => P("test_ok") };
  const { el, calls } = await open(api);
  fire(named(el, "Change Partner blocklist, hourly"), "click");
  let dialog = dialogOf();
  assert.match(textOf(dialog), /Change Partner blocklist, hourly/);
  assert.equal(field(dialog, "name").value, "blocklist");
  assert.equal(field(dialog, "name").hasAttribute("readonly"), true, "the name is the id and cannot change");
  assert.equal(field(dialog, "headers").value, "Accept: text/plain\nX-Org: ***");
  assert.match(textOf(field(dialog, "bearer_token").closest(".field")), /Saved/);
  assert.match(textOf(field(dialog, "url").closest(".field")), /leave the address as it is to keep it/);
  assert.deepEqual(a11yProblems(document), []);
  fire(named(dialog, "Test"), "click");
  await tick(5);
  assert.equal(calls("testThreatFeed")[0].args[0].id, "blocklist", "a saved feed is tested by its id, with the secrets it has");
  fill(dialog, { title: "Partner blocklist, every two hours", every: "2h" });
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], ["blocklist", { type: "plain", url: "https://feeds.example.com/blocklist.txt", interval_seconds: 7200, expire_after_seconds: 2592000, max_age_seconds: null, title: "Partner blocklist, every two hours", headers: { Accept: "text/plain", "X-Org": "***" }, username: "", options: {}, table: "blocklist", allow_http: false, allow_private: false }]);
  assert.equal(dialogOf(), null);
  assert.match(toastText(), /Saved Partner blocklist, hourly\./);
  assert.equal(calls("listThreatFeeds").length, 2);

  fire(named(el, "Change CISA Known Exploited Vulnerabilities catalog"), "click");
  dialog = dialogOf();
  assert.match(textOf(dialog), /A built-in feed takes its schedule and nothing else/);
  assert.deepEqual(dialog.querySelectorAll("input, select, textarea").map((c) => c.getAttribute("name")), ["every", "expire", "max_age"]);
  assert.equal(named(dialog, "Test"), null);
  assert.equal(field(dialog, "every").value, "12h");
  fill(dialog, { every: "1d" });
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[1], ["cisa_kev", { interval_seconds: 86400, expire_after_seconds: null, max_age_seconds: null }]);
  assert.deepEqual(a11yProblems(document), []);
});

test("delete confirms in words and says the lookup table stays", async () => {
  const { el, calls } = await open({ deleteThreatFeed: async () => P("deleted") });
  fire(named(el, "Delete Partner blocklist, hourly"), "click");
  await tick(2);
  let dialog = dialogOf();
  assert.match(textOf(dialog), /Delete the feed Partner blocklist, hourly\?.*Trailgrep stops fetching it\. Its lookup table blocklist stays, because rules and enrichment steps may read it\./);
  assert.deepEqual(a11yProblems(document), []);
  fire(named(dialog, "Cancel"), "click");
  await tick(2);
  assert.equal(calls("deleteThreatFeed").length, 0, "Cancel deletes nothing");
  fire(named(el, "Delete Partner blocklist, hourly"), "click");
  await tick(2);
  dialog = dialogOf();
  fire(named(dialog, "Delete the feed"), "click");
  await tick(5);
  assert.deepEqual(calls("deleteThreatFeed")[0].args, ["blocklist"]);
  assert.match(toastText(), /Deleted the feed Partner blocklist, hourly\. Its lookup table blocklist stays\./);
  assert.equal(calls("listThreatFeeds").length, 2, "the list is read again");

  const refused = await open({ deleteThreatFeed: () => Promise.reject(flatError("error_managed")) });
  fire(named(refused.el, "Delete Partner blocklist, hourly"), "click");
  await tick(2);
  fire(named(dialogOf(), "Delete the feed"), "click");
  await tick(5);
  assert.match(toastText(), /Could not delete Partner blocklist, hourly: The feed tor_exit_nodes comes from the server's configuration/);
  assert.deepEqual(a11yProblems(document), []);
});

test("a feed from the configuration cannot be changed or deleted here, and says why", async () => {
  const { el } = await open({ refreshThreatFeed: async () => P("refreshed_preset") });
  const tor = cardOf(el, "tor_exit_nodes");
  assert.match(textOf(tor), /From the configuration/);
  assert.equal(textOf(tor.querySelector(".library-threat-managed")), "This feed comes from the configuration file, so it is changed there.");
  for (const name of ["Change Tor Project: exit relay addresses", "Delete Tor Project: exit relay addresses"]) assert.equal(named(el, name), null, name);
  // Fetching is not a change: the server refreshes a configuration feed for lookups:write.
  assert.deepEqual(tor.querySelectorAll("button").map((b) => b.getAttribute("aria-label")), ["Fetch Tor Project: exit relay addresses now"]);
  // One that cannot be used has nothing to fetch either.
  const legacy = cardOf(el, "legacy");
  assert.equal(legacy.querySelectorAll("button").length, 0);
  assert.match(textOf(legacy), /This feed comes from the configuration file, so it is changed there\./);
  // The feeds made here keep all three.
  assert.deepEqual(cardOf(el, "blocklist").querySelectorAll("button").map((b) => textOf(b)), ["Fetch now", "Change", "Delete"]);
  assert.deepEqual(a11yProblems(document), []);
});

test("without lookups:write the feeds are listed and nothing can be changed", async () => {
  for (const role of ["analyst", "reader"]) {
    const { el } = await open({ listThreatFeeds: async () => P("feeds_as_reader") }, { me: me(role) });
    assert.equal(el.querySelectorAll("li[data-feed]").length, 4, role);
    assert.equal(el.querySelector(".library-body").querySelectorAll("button").length, 0, role + " has no action buttons");
    assert.match(textOf(cardOf(el, "blocklist")), /Why it failed: Feed blocklist/);
    assert.ok(findByText(cardOf(el, "cisa_kev"), "cisa_kev", "a"), "the table can still be opened");
    assert.deepEqual(a11yProblems(document), []);
  }
  const empty = await open({ listThreatFeeds: async () => P("feeds_empty") }, { me: me("analyst") });
  assert.match(textOf(empty.el), /No threat feeds yet.*Adding a feed needs the permission lookups:write\./);
  assert.equal(empty.el.querySelector(".library-body").querySelectorAll("button").length, 0);
  assert.deepEqual(a11yProblems(document), []);

  // A role without lookups:read has no such tab; the server's refusal reads the same.
  const none = await open({ listThreatFeeds: () => Promise.reject(clientError("error_forbidden")) });
  assert.match(textOf(none.el), /Your role cannot see threat feeds.*lookups:read/);
  assert.deepEqual(a11yProblems(document), []);
});

test("a list that cannot be loaded says why and has Retry", async () => {
  let fail = true;
  const { el, calls } = await open({ listThreatFeeds: async () => { if (fail) throw Object.assign(new Error("The connections service is not running."), { status: 503, code: "unavailable" }); return LISTED; } });
  assert.match(textOf(el.querySelector(".error-panel")), /Could not load the threat feeds.*The connections service is not running\./);
  assert.equal(named(el, "Add from a preset"), null, "nothing to add to while the list is unknown");
  assert.deepEqual(a11yProblems(document), []);
  fail = false;
  fire(named(el, "Retry"), "click");
  await tick(5);
  assert.equal(calls("listThreatFeeds").length, 2);
  assert.equal(el.querySelectorAll("li[data-feed]").length, 4);
  assert.ok(named(el, "Add from a preset"));
  assert.deepEqual(a11yProblems(document), []);
});

test("inside the app, over the mock API: the tab opens by its address and lists what the fixture holds", async (t) => {
  const app = await boot(t, { hash: "#/library?tab=threat-feeds", mock: true });
  await app.until(() => app.main().querySelector("li[data-feed], .empty"), "the threat feeds");
  assert.equal(app.main().querySelector('.alerts-kit-nav a[aria-current="page"]').textContent, "Threat feeds");
  assert.ok(app.sent("GET", "/v1/threat-feeds").some((r) => r.status === 200));
  assert.ok(named(app.main(), "Add a feed of your own"), "the mock's admin may add one");
  assert.deepEqual(app.errors, []);
  assert.deepEqual(a11yProblems(app.document), []);
});
