// pages/cases: the case list and the case page (alerts, pins, notes, tasks, status,
// export, delete) in every state and for each role, over payloads captured from the
// server (tests/web/payloads/cases/capture.py).

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick, findByText, fire, type } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture } from "./helpers.mjs";
import { payload, apiError, rejects, me, mount, overlays, toasts } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const list = await import(join(WEB, "pages", "cases", "list.js"));
const detail = await import(join(WEB, "pages", "cases", "detail.js"));

const P = (name) => payload("cases", name);
const META = P("_meta");
const CASE = P("case");
// The rows of the case list (the figures above it have tables of their own).
const rowsOf = (el) => el.querySelectorAll(".cases-list tbody tr[data-index]");
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;
// GET /v1/cases/metrics before any case exists, in the server's shape. The figures have
// their own tests (web_pages_cases_metrics.test.mjs); here they only have to be quiet.
const NO_FIGURES = {
  window: { start: "2026-11-24T00:00:01Z", end: "2026-12-24T00:00:01Z" },
  cases: 0,
  merged: 0,
  opened: 0,
  resolved: 0,
  open_now: { total: 0, by_status: { open: 0, in_progress: 0 }, by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
  time_to_resolve: { cases: 0, median_seconds: null, p90_seconds: null },
  by_owner: [],
  by_resolution: [],
  other_resolutions: 0,
  partial: false,
  note: null,
};

async function openList(api, options) {
  const out = await mount(document, list, Object.assign({ path: "/alerts/cases", api: Object.assign({ getCaseMetrics: async () => NO_FIGURES }, api), role: "analyst" }, options || {}));
  await tick(5);
  return out;
}

async function openCase(api, options) {
  const base = { getCase: async () => P("case") };
  const out = await mount(document, detail, Object.assign({ path: "/alerts/cases/" + CASE.id, params: { id: CASE.id }, role: "analyst", api: Object.assign(base, api || {}) }, options || {}));
  await tick(5);
  return out;
}

test("case filters: open and in progress by default, the rest from the URL", () => {
  const who = me("analyst");
  who.user.username = "analyst-user";
  assert.deepEqual(list.caseParams(list.caseFilters({}), who), { limit: 50, status: "open,in_progress" });
  assert.deepEqual(list.caseParams(list.caseFilters({ status: "all" }), who), { limit: 50 });
  assert.deepEqual(list.caseParams(list.caseFilters({ status: "resolved", severity: "high", owner: "me", q: " keys " }), who, "C"), { limit: 50, status: "resolved", severity: "high", owner: "analyst-user", q: "keys", cursor: "C" });
  assert.equal(list.caseFilters({ status: "bogus", severity: "loud" }).status, "active");
  assert.equal(list.caseFilters({ severity: "loud" }).severity, "");
});

test("the case list shows each case with its status, owner and progress", async () => {
  let answer;
  const { el, ctx } = await openList({ listCases: () => new Promise((resolve) => { answer = resolve; }) });
  assert.ok(el.querySelector('[role="status"][aria-label="Loading"]'));
  assert.deepEqual(a11yProblems(document), []);
  answer(P("cases"));
  await tick(5);
  assert.deepEqual(ctx.calls[0].args[0], { limit: 50, status: "open,in_progress" });
  const rows = rowsOf(el);
  assert.equal(rows.length, 2);
  const big = rows.find((r) => /Access keys created for deploy-bot/.test(textOf(r)));
  assert.match(textOf(big), /In progress.*High.*analyst-user.*2.*1 of 2 done/);
  assert.equal(big.querySelector("a").getAttribute("href"), "#/alerts/cases/" + CASE.id);
  assert.equal(el.querySelector('.alerts-kit-nav a[aria-current="page"]').textContent, "Cases");
  assert.equal(findByText(el, "Alerts", "a").getAttribute("href"), "#/alerts");
  assert.ok(findByText(el, "New case", "button"));
  assert.deepEqual(a11yProblems(document), []);
});

test("case filters change the URL and the request; empty and failed states say what next", async () => {
  const { el, ctx, calls, page } = await openList({ listCases: async (q) => (q.status === "resolved" ? P("cases_none") : P("cases")) });
  fire(findByText(el, "Resolved", "button"), "click");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "setQuery", patch: { status: "resolved" }, push: true });
  assert.equal(calls("listCases").at(-1).args[0].status, "resolved");
  assert.match(textOf(el), /No resolved cases/);
  fire(findByText(el, "See all cases", "button"), "click");
  await tick(5);
  assert.equal(calls("listCases").at(-1).args[0].status, undefined);
  type(el.querySelector('input[name="q"]'), "deploy");
  await tick(300);
  assert.equal(calls("listCases").at(-1).args[0].q, "deploy");
  const n = calls("listCases").length;
  page.update(ctx);
  await tick(5);
  assert.equal(calls("listCases").length, n);

  const empty = await openList({ listCases: async () => P("cases_empty") }, { query: { status: "all" } });
  assert.match(textOf(empty.el), /No cases yet/);
  assert.equal(findByText(empty.el, "Open the alert queue", "a").getAttribute("href"), "#/alerts");
  assert.deepEqual(a11yProblems(document), []);

  const refused = await openList({ listCases: rejects("cases", "cases_forbidden") });
  assert.match(textOf(refused.el), /Your role cannot see cases/);
  let fail = true;
  const broken = await openList({ listCases: async () => { if (fail) throw Object.assign(new Error("Storage is busy."), { status: 500, code: "internal_error" }); return P("cases"); } });
  assert.match(textOf(broken.el.querySelector(".error-panel")), /Could not load cases.*Storage is busy\./);
  fail = false;
  fire(findByText(broken.el, "Retry", "button"), "click");
  await tick(5);
  assert.equal(rowsOf(broken.el).length, 2);
});

test("a new case is opened from the list; readers cannot; a role without cases sees why", async () => {
  const sent = [];
  let refuse = true;
  const api = { listCases: async () => P("cases"), createCase: async (body) => { sent.push(body); if (refuse) throw apiError("cases", "case_invalid"); return P("case_created"); } };
  const { el, ctx } = await openList(api);
  fire(findByText(el, "New case", "button"), "click");
  const dialog = overlays(document).querySelector('[role="dialog"]');
  assert.deepEqual(a11yProblems(document), []);
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.length, 0, "a title is required before anything is sent");
  dialog.querySelector('input[name="title"]').value = "Keys for deploy-bot";
  dialog.querySelector('textarea[name="description"]').value = "Several keys in a minute.";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], { title: "Keys for deploy-bot", severity: "medium", description: "Several keys in a minute." });
  assert.match(textOf(dialog.querySelector('input[name="title"]').closest(".field").querySelector(".field-error")), /title is required/, "the server's refusal sits beside the field");
  refuse = false;
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/alerts/cases/" + P("case_created").id, query: {} });

  const reader = await openList({ listCases: async () => P("cases") }, { role: "reader" });
  assert.equal(findByText(reader.el, "New case", "button"), null);
  assert.equal(rowsOf(reader.el).length, 2);
  const none = await openList({ listCases: async () => P("cases") }, { role: "ingest" });
  assert.deepEqual(none.names(), []);
  assert.match(textOf(none.el), /needs the permission cases:read/);
  assert.deepEqual(a11yProblems(document), []);
});

test("the case page shows alerts, pins, tasks, notes, the timeline and the details", async () => {
  const { el, ctx } = await openCase({});
  assert.equal(ctx.calls[0].args[0], CASE.id);
  assert.equal(textOf(el.querySelector("h1")), CASE.title);
  assert.match(textOf(el.querySelector(".cases-state")), /^In progress High Opened .* Owner: analyst-user$/);
  assert.match(textOf(sectionOf(el, "Summary")), /Several people created keys for the deploy user within a minute\./);
  const alerts = sectionOf(el, "Alerts");
  assert.equal(alerts.querySelectorAll("li").length, 2);
  assert.equal(alerts.querySelector("a").getAttribute("href"), "#/alerts/" + CASE.alerts[0].id);
  const pins = sectionOf(el, "Pinned events and queries");
  assert.equal(pins.querySelectorAll(".cases-pin").length, 2);
  assert.match(textOf(pins), /Event.*The first key\./);
  const search = findByText(pins, "Open in Search", "a").getAttribute("href");
  const params = new URLSearchParams(search.slice(search.indexOf("?") + 1));
  assert.equal(params.get("q"), "eventName=CreateAccessKey requestParameters.userName=deploy-bot");
  assert.equal(params.get("start"), "-24h");
  const tasks = sectionOf(el, "Tasks");
  assert.match(textOf(tasks.querySelector("header")), /1 of 2 done/);
  assert.deepEqual(tasks.querySelectorAll('input[type="checkbox"]').map((b) => b.checked), [true, false]);
  assert.match(textOf(sectionOf(el, "Notes")), /analyst-user.*\(edited\)/);
  const timeline = sectionOf(el, "Timeline").querySelectorAll("li");
  assert.equal(timeline.length, CASE.timeline.length);
  assert.match(textOf(timeline[1]), /Alert Alert fired: Access key created for deploy-bot/);
  assert.match(textOf(sectionOf(el, "Details")), /Status\s*In progress.*Owner\s*analyst-user.*Tags\s*aws\s*iam/);
  assert.deepEqual(el.querySelectorAll(".page-actions .btn").map(textOf), ["Resolve", "Assign to me", "Edit", "Export", "Delete"]);
  assert.equal(findByText(el, "Cases", "a").getAttribute("href"), "#/alerts/cases");
  assert.deepEqual(a11yProblems(document), []);
});

test("a reader sees the case but no way to change it; missing and refused cases say so", async () => {
  const reader = await openCase({ getCase: async () => P("case_as_reader") }, { role: "reader" });
  assert.deepEqual(reader.el.querySelectorAll(".page-actions .btn").map(textOf), ["Export"]);
  assert.equal(reader.el.querySelector("form"), null);
  assert.equal(reader.el.querySelector('button[aria-label^="Remove"]'), null);
  assert.ok(reader.el.querySelectorAll('input[type="checkbox"]').every((b) => b.disabled), "tasks cannot be ticked");
  assert.deepEqual(a11yProblems(document), []);

  const missing = await openCase({ getCase: rejects("cases", "case_not_found") });
  assert.match(textOf(missing.el), /This case was not found, or it is not visible to your role/);
  assert.equal(findByText(missing.el, "Back to cases", "a").getAttribute("href"), "#/alerts/cases");
  const refused = await openCase({ getCase: rejects("cases", "cases_forbidden") });
  assert.match(textOf(refused.el), /Your role cannot see this case/);
  const none = await openCase({}, { role: "ingest" });
  assert.deepEqual(none.names(), []);
});

test("status changes carry the version; resolving asks for a resolution; a conflict reloads", async () => {
  const sent = [];
  let conflict = false;
  const api = {
    getCase: async () => P("case_created"),
    updateCase: async (id, body) => {
      sent.push([id, body]);
      if (conflict) throw apiError("cases", "case_conflict");
      if (body.status === "resolved") return P("case_resolved");
      return P("case_in_progress");
    },
  };
  const { el, calls } = await openCase(api);
  assert.deepEqual(el.querySelectorAll(".page-actions .btn").map(textOf), ["Start work", "Resolve", "Assign to me", "Edit", "Export", "Delete"]);
  fire(findByText(el, "Start work", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[0], [CASE.id, { status: "in_progress", version: P("case_created").version }]);
  assert.match(textOf(el.querySelector(".cases-state")), /^In progress/);
  assert.equal(findByText(el, "Start work", "button"), null);

  fire(findByText(el, "Resolve", "button"), "click");
  const dialog = overlays(document).querySelector('[role="dialog"]');
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.equal(sent.length, 1, "no resolution, nothing sent");
  assert.match(textOf(dialog), /This is required\./);
  dialog.querySelector('textarea[name="resolution"]').value = "Keys revoked; rotation confirmed with the platform team.";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[1], [CASE.id, { status: "resolved", resolution: "Keys revoked; rotation confirmed with the platform team.", version: P("case_in_progress").version }]);
  assert.match(textOf(el.querySelector(".cases-state")), /^Resolved/);
  assert.match(textOf(sectionOf(el, "Details")), /Resolution\s*benign/);

  conflict = true;
  fire(findByText(el, "Reopen", "button"), "click");
  await tick(5);
  assert.match(textOf(toasts(document).querySelector('[role="alert"]')), /Someone else changed this case/);
  assert.equal(calls("getCase").length, 2, "the case is read again after a conflict");
});

test("notes and tasks: add, tick, edit and remove, each followed by a fresh read", async () => {
  const sent = [];
  const api = {
    addCaseNote: async (id, body) => { sent.push(["note", body]); if (!body.text) throw apiError("cases", "note_invalid"); return P("note_added"); },
    updateCaseNote: async (id, nid, body) => { sent.push(["edit", nid, body]); return P("note_edited"); },
    deleteCaseNote: async (id, nid) => { sent.push(["unnote", nid]); return { deleted: true, id: nid }; },
    addCaseTask: async (id, body) => { sent.push(["task", body]); return P("task_added"); },
    updateCaseTask: async (id, tid, body) => { sent.push(["tick", tid, body]); return P("task_done"); },
    deleteCaseTask: async (id, tid) => { sent.push(["untask", tid]); return { deleted: true, id: tid }; },
  };
  const { el, calls } = await openCase(api);
  const noteBox = el.querySelector('textarea[name="text"]');
  noteBox.value = "Both keys came from the office.";
  fire(noteBox.closest("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[0], ["note", { text: "Both keys came from the office." }]);
  assert.equal(calls("getCase").length, 2);

  const taskBox = el.querySelector('input[name="text"]');
  taskBox.value = "Ask the platform team";
  fire(taskBox.closest("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[1], ["task", { text: "Ask the platform team" }]);

  const open = sectionOf(el, "Tasks").querySelectorAll('input[type="checkbox"]')[1];
  open.checked = true;
  fire(open, "change");
  await tick(5);
  assert.deepEqual(sent[2], ["tick", CASE.tasks[1].id, { done: true }]);
  assert.match(textOf(toasts(document)), /Task done\./);

  fire(sectionOf(el, "Notes").querySelector('button[aria-label^="Edit the note"]'), "click");
  const dialog = overlays(document).querySelector('[role="dialog"]');
  assert.equal(dialog.querySelector("textarea").value, CASE.notes[0].text);
  dialog.querySelector("textarea").value = "Rewritten.";
  fire(dialog.querySelector("form"), "submit");
  await tick(5);
  assert.deepEqual(sent[3], ["edit", META.note_id, { text: "Rewritten." }]);

  fire(sectionOf(el, "Notes").querySelector('button[aria-label^="Remove the note"]'), "click");
  assert.match(textOf(overlays(document)), /Remove this note\?/);
  fire(findByText(overlays(document), "Cancel", "button"), "click");
  await tick(5);
  assert.equal(sent.length, 4, "cancel removes nothing");
  fire(sectionOf(el, "Notes").querySelector('button[aria-label^="Remove the note"]'), "click");
  fire(findByText(overlays(document), "Remove", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[4], ["unnote", META.note_id]);

  fire(sectionOf(el, "Tasks").querySelector('button[aria-label="Remove the task Confirm the rotation ticket"]'), "click");
  fire(findByText(overlays(document), "Remove", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[5], ["untask", META.task_id]);
  assert.deepEqual(a11yProblems(document), []);
});

test("a pin is shown by its kind: an event with its digest, a query, a saved query, and one the reader may not see", async () => {
  // What the real server answers for a case with one pin of every kind
  // (web/mock/GET_v1_cases_ID.json): the third is a saved query that was deleted since.
  const found = fixture("GET_v1_cases_ID.json");
  assert.deepEqual(found.pins.map((pin) => pin.kind + (pin.hidden ? " hidden" : "")), ["event", "saved_query", "saved_query hidden", "query"]);
  const { el } = await openCase({ getCase: async () => found }, { params: { id: found.id }, path: "/alerts/cases/" + found.id });
  const pins = sectionOf(el, "Pinned events and queries").querySelectorAll(".cases-pin");
  assert.equal(pins.length, 4);

  // The event: what it is, the note, and the SHA-256 of the copy kept with the case.
  assert.match(textOf(pins[0]), /^Event .*aws:cloudtrail/);
  assert.match(textOf(pins[0]), /The first call from the unfamiliar address\./);
  assert.equal(textOf(pins[0].querySelector(".cases-pin-digest code")), found.pins[0].sha256);
  assert.ok(pins[0].querySelector("details"), "the kept copy can be opened");

  // The saved query is not an event: its name links to the Library, its text is shown
  // and it runs in Search.
  const saved = found.pins[1];
  assert.match(textOf(pins[1]), /^Saved query /);
  const name = pins[1].querySelector("a.cases-pin-name");
  assert.equal(textOf(name), saved.title);
  const link = name.getAttribute("href");
  assert.match(link, /^#\/library\?/);
  const asked = new URLSearchParams(link.slice(link.indexOf("?") + 1));
  assert.equal(asked.get("tab"), "queries");
  assert.equal(asked.get("q"), saved.title);
  assert.equal(textOf(pins[1].querySelector("code.cases-pin-query")), saved.query);
  assert.equal(pins[1].querySelector("details"), null, "no event to open");
  const run = findByText(pins[1], "Open in Search", "a").getAttribute("href");
  assert.equal(new URLSearchParams(run.slice(run.indexOf("?") + 1)).get("q"), saved.query);
  assert.equal(pins[1].querySelector('button[aria-label^="Remove"]').getAttribute("aria-label"), "Remove the pinned saved query " + saved.title);

  // The hidden pin: that it is there, the server's reason and who pinned it; no link,
  // no name, no query.
  const hidden = pins[2];
  assert.ok(hidden.classList.contains("cases-pin-hidden"));
  assert.match(textOf(hidden), /^Hidden A pinned item you do not have access to/);
  assert.equal(textOf(hidden.querySelector(".cases-pin-hidden-note")), found.pins[2].hidden_note);
  assert.match(textOf(hidden), /Pinned by admin@example\.com/);
  assert.equal(hidden.querySelectorAll("a").length, 0);
  assert.equal(hidden.querySelectorAll("code").length, 0);
  assert.doesNotMatch(textOf(hidden), /Saved query|Event/);

  // The plain query keeps its period.
  assert.match(textOf(pins[3]), /^Query /);
  const again = findByText(pins[3], "Open in Search", "a").getAttribute("href");
  assert.equal(new URLSearchParams(again.slice(again.indexOf("?") + 1)).get("start"), "-14d");
  assert.deepEqual(a11yProblems(document), []);

  // A role without saved queries sees the name as text; one that cannot search gets no run link.
  const narrow = me("reader");
  const plain = await openCase({ getCase: async () => found }, { params: { id: found.id }, me: Object.assign({}, narrow, { permissions: narrow.permissions.filter((p) => p !== "dashboards:read" && p !== "query:run") }) });
  const second = sectionOf(plain.el, "Pinned events and queries").querySelectorAll(".cases-pin")[1];
  assert.equal(second.querySelectorAll("a").length, 0);
  assert.match(textOf(second), new RegExp(saved.title.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.deepEqual(a11yProblems(document), []);
});

test("alerts and pins are removed from a case only after a confirmation", async () => {
  const sent = [];
  const api = { removeCaseAlert: async (id, aid) => { sent.push(["alert", aid]); return P("alert_unlinked"); }, deleteCasePin: async (id, pid) => { sent.push(["pin", pid]); return P("pin_deleted"); } };
  const { el } = await openCase(api);
  fire(sectionOf(el, "Alerts").querySelector('button[aria-label^="Remove the alert"]'), "click");
  assert.match(textOf(overlays(document)), /The alert stays in the queue/);
  fire(findByText(overlays(document), "Remove", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[0], ["alert", CASE.alerts[0].id]);
  fire(sectionOf(el, "Pinned events and queries").querySelector('button[aria-label^="Remove the pinned event"]'), "click");
  fire(findByText(overlays(document), "Remove", "button"), "click");
  await tick(5);
  assert.deepEqual(sent[1], ["pin", META.pin_id]);

  const refused = await openCase({ deleteCasePin: rejects("cases", "case_change_forbidden") });
  fire(sectionOf(refused.el, "Pinned events and queries").querySelector('button[aria-label^="Remove the pinned event"]'), "click");
  fire(findByText(overlays(document), "Remove", "button"), "click");
  await tick(5);
  assert.match(textOf(toasts(document).querySelector('[role="alert"]')), /Could not remove the pin: Your role does not allow this/);
});

test("export downloads the file the server names; edit and delete go through dialogs", async () => {
  const sent = [];
  const blobs = [];
  const realCreate = URL.createObjectURL;
  URL.createObjectURL = (blob) => { blobs.push(blob); return "blob:test"; };
  const api = {
    exportCase: async (id, q) => { sent.push(["export", q]); return q.format === "json" ? P("export_json") : P("export_markdown"); },
    updateCase: async (id, body) => { sent.push(["edit", body]); return P("case"); },
    deleteCase: async (id) => { sent.push(["delete", id]); return P("case_deleted"); },
  };
  try {
    const { el, ctx } = await openCase(api);
    const exportBtn = findByText(el, "Export", "button");
    assert.equal(exportBtn.getAttribute("aria-haspopup"), "menu");
    fire(exportBtn, "click");
    fire(findByText(document.body, "Markdown, for a report", '[role="menuitem"]'), "click");
    await tick(5);
    assert.deepEqual(sent[0], ["export", { format: "markdown" }]);
    assert.match(await blobs[0].text(), /^# Access keys created for deploy-bot/);
    assert.match(textOf(toasts(document)), /Exported case_.*\.md\./);

    fire(findByText(el, "Edit", "button"), "click");
    let dialog = overlays(document).querySelector('[role="dialog"]');
    assert.equal(dialog.querySelector('input[name="tags"]').value, "aws, iam");
    assert.deepEqual(a11yProblems(document), []);
    dialog.querySelector('input[name="tags"]').value = "aws, iam, keys";
    dialog.querySelector('input[name="owner"]').value = "";
    fire(dialog.querySelector("form"), "submit");
    await tick(5);
    assert.deepEqual(sent[1], ["edit", { title: CASE.title, severity: "high", owner: null, description: CASE.description, tags: ["aws", "iam", "keys"], version: CASE.version }]);

    fire(findByText(el, "Delete", "button"), "click");
    dialog = overlays(document).querySelector('[role="dialog"]');
    assert.equal(dialog.querySelector('button[type="submit"]').disabled, true);
    type(dialog.querySelector("input"), CASE.title);
    fire(dialog.querySelector("form"), "submit");
    await tick(5);
    assert.deepEqual(sent[2], ["delete", CASE.id]);
    assert.deepEqual(ctx.navigations.at(-1), { kind: "navigate", path: "/alerts/cases", query: {} });
  } finally {
    URL.createObjectURL = realCreate;
  }
});

test("the case list reads its cases first and the figures above it second", async () => {
  const { el, ctx, calls } = await openList({ listCases: async () => P("cases") });
  assert.deepEqual(ctx.calls.map((c) => c.name), ["listCases", "getCaseMetrics"]);
  assert.deepEqual(calls("getCaseMetrics")[0].args, [{ start: "-30d" }, { cancelKey: "case-metrics" }]);
  const figures = sectionOf(el, "Case figures");
  assert.ok(figures, "the figures have a block of their own");
  assert.ok(el.children.indexOf(figures) < el.children.indexOf(el.querySelector(".cases-filters")), "above the filters");
  assert.equal(rowsOf(el).length, 2);
  assert.deepEqual(a11yProblems(document), []);
});
