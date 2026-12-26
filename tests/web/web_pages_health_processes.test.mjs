// Settings, Health: the server processes on the data directory. What this process does,
// which one does the background work, and a note when more than one shares the
// directory. The single-process answer is the real server's (web/mock/GET_v1_status.json);
// the two-process answers are in the shape of src/trailgrep/server/role.py `status`.

import test from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { installDom, textOf, tick } from "./fakedom.mjs";
import { WEB, a11yProblems, fixture } from "./helpers.mjs";
import { mount } from "./payloads/alerts/pagekit.mjs";

const { document } = installDom();
const page = await import(join(WEB, "pages", "settings", "health.js"));
const HEALTH = fixture("GET_v1_health.json");
const STATUS = fixture("GET_v1_status.json");
const sectionOf = (el, title) => el.querySelectorAll("section").find((s) => textOf(s.querySelector("h2")) === title) || null;

const ROW = (id, role, host, pid, mine) => ({ id, role, host, pid, started_at: "2026-12-24T08:00:00.000000Z", seen_at: "2026-12-24T11:59:58.000000Z", this_process: Boolean(mine) });
const HOLDER = (id, host, pid, mine, age, live) => ({ id, host, pid, acquired_at: "2026-12-24T08:00:00.000000Z", renewed_at: "2026-12-24T11:59:58.000000Z", seconds_since_renewal: age, live, this_process: Boolean(mine) });
function two(role, mine, age, live) {
  const holder = HOLDER("h_aaaa", "siem-1.example.com", 4711, mine === "h_aaaa", age, live);
  return Object.assign({}, STATUS.process, {
    id: mine, role, holds_lease: mine === "h_aaaa", runs_background_work: mine === "h_aaaa",
    lease: { timeout_seconds: 30, renew_seconds: 5, holder },
    processes: [ROW("h_aaaa", "primary", "siem-1.example.com", 4711, mine === "h_aaaa"), ROW("h_bbbb", "standby", "siem-2.example.com", 4712, mine === "h_bbbb")],
  });
}

async function open(status, api) {
  const out = await mount(document, page, { path: "/settings/health", role: "admin", api: Object.assign({ getHealth: async () => HEALTH, getStatus: async () => status }, api || {}) });
  await tick(8);
  return out;
}

test("one process: its role in a sentence, and who does the background work", async () => {
  assert.ok(STATUS.process && Array.isArray(STATUS.process.processes), "the status route carries `process`");
  const t = await open(STATUS);
  const block = sectionOf(t.el, "Server processes");
  const role = STATUS.process.role;
  assert.ok(["primary", "standby", "api", "worker", "inactive"].includes(role), role);
  assert.match(textOf(block), /This process\s*(Working|Standby|API only|Worker|Not a server)\. This process /);
  if (!STATUS.process.lease.holder) assert.match(textOf(block), /Background work is done by\s*No process holds it/);
  assert.equal(block.querySelectorAll("table").length, 0, "no table for a single process");
  assert.equal(block.querySelectorAll(".notice").length, 0);
  assert.ok(sectionOf(t.el, "Parts"), "the health parts are still there");
  assert.deepEqual(a11yProblems(document), []);
});

test("two processes: the note, the table, and the one that holds the work", async () => {
  const standby = await open({ process: two("standby", "h_bbbb", 2.4, true) });
  const block = sectionOf(standby.el, "Server processes");
  assert.match(textOf(block), /2 server processes share this data directory\. Only one does the background work; the others stand by to take over\./);
  assert.match(textOf(block), /This process\s*Standby\. This process serves the API only\./);
  assert.match(textOf(block), /Background work is done by\s*siem-1\.example\.com, process 4711, heard from 2 s ago/);
  const rows = block.querySelectorAll('table[aria-label="Server processes on this data directory"] tbody tr[data-index]');
  assert.equal(rows.length, 2);
  assert.match(textOf(rows[0]), /^siem-1\.example\.com4711Working/);
  assert.match(textOf(rows[1]), /^siem-2\.example\.com \(this process\)4712Standby/);
  assert.deepEqual(a11yProblems(document), []);

  const primary = await open({ process: two("primary", "h_aaaa", 1, true) });
  assert.match(textOf(sectionOf(primary.el, "Server processes")), /This process\s*Working\..*Background work is done by\s*This process, heard from 1 s ago/);
  // A holder that stopped renewing: said, with when another process takes over.
  const stale = await open({ process: Object.assign(two("standby", "h_bbbb", 44, false), { error: "OperationalError: database is locked" }) });
  const late = sectionOf(stale.el, "Server processes");
  assert.match(textOf(late), /not heard from for 44 s: another process takes over after 30 s/);
  assert.match(textOf(late), /The hand-over state could not be read: OperationalError: database is locked/);
  assert.deepEqual(a11yProblems(document), []);
});

test("a status that cannot be read costs this block only", async () => {
  const t = await open(null, { getStatus: () => Promise.reject(new Error("down")) });
  assert.equal(Boolean(sectionOf(t.el, "Server processes")), false);
  assert.ok(sectionOf(t.el, "Parts"));
  assert.equal(page.processSection(undefined), null);
});

test("what the budget and deletions have to say is listed with its link; nothing to say, no block", async () => {
  assert.deepEqual(HEALTH.lifecycle, { items: [] }, "the health route carries `lifecycle.items`");
  const quiet = await open(STATUS);
  assert.equal(Boolean(sectionOf(quiet.el, "Budget and deletions")), false);

  // In the shape of src/trailgrep/lifecycle/budget.py and service.py `health_items`.
  const items = [
    { kind: "budget_exceeded", severity: "critical", title: "The monthly ingest budget is used up", detail: "512.4 GB of 500 GB ingested in 2026-12; 3 connections are paused until the month ends or the budget is raised", count: 1, since: "2026-12-22T09:00:00Z", link: { path: "/settings/usage", query: {} }, action: "Open usage" },
    { kind: "connection_cap", severity: "warning", title: "A connection reached its daily cap", detail: "con_0003: 20.1 GB of 20 GB today", count: 1, since: null, link: { path: "/connections/con_0003", query: {} }, action: "Open connection" },
    { kind: "deletion_stuck", severity: "warning", title: "A deletion in demo-cloud is not finishing", detail: "The events are still in the index after 2 days.", count: 1, since: "2026-12-21T10:00:00Z", link: { path: "/settings/indexes/demo-cloud", query: {} }, action: "Open index" },
  ];
  const t = await open(STATUS, { getHealth: async () => Object.assign({}, HEALTH, { lifecycle: { items } }) });
  const block = sectionOf(t.el, "Budget and deletions");
  const rows = block.querySelectorAll("li");
  assert.equal(rows.length, 3);
  assert.match(textOf(rows[0]), /The monthly ingest budget is used up\s*Critical\s*Open usage\s*512\.4 GB of 500 GB ingested in 2026-12; 3 connections are paused.*Since /);
  assert.equal(rows[0].querySelector("a").getAttribute("href"), "#/settings/usage");
  assert.match(textOf(rows[1]), /A connection reached its daily cap\s*Warning\s*Open connection\s*con_0003: 20\.1 GB of 20 GB today$/);
  assert.equal(rows[1].querySelector("a").getAttribute("href"), "#/connections/con_0003");
  assert.equal(rows[2].querySelector("a").getAttribute("href"), "#/settings/indexes/demo-cloud");
  assert.equal(page.lifecycleSection(t.ctx, undefined), null);
  assert.deepEqual(a11yProblems(document), []);
});
