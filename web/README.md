# Trailgrep web app

Plain HTML, CSS and JavaScript ES modules. No build step, no framework, no packages, no
CDN. Open `index.html` through the dev server and it runs. Read this file before adding a
page; the conventions here are what keep the app one product.

## Run it

```
python3 web/dev_server.py --demo                 # the real server, in this process, over throwaway demo data
python3 web/dev_server.py --demo --first-run     # the real server with an empty workspace and no administrator yet
python3 web/dev_server.py --mock                 # answers /v1/* from the fixtures in web/mock/
python3 web/dev_server.py --mock --first-run     # the fixtures, starting at first-run setup
python3 web/dev_server.py --api http://127.0.0.1:8280   # forward /v1/* to an API server that is already running
```

Add `--port 8290` (the default) or `--host` to change where it listens; choose one of
`--demo`, `--mock` and `--api`. Then open `http://127.0.0.1:8290/`.

**`--demo`** is the mode to build and review pages in. It starts `trailgrep.server` inside
the dev server, in a temporary data directory that is removed when it stops, and loads
the demo package: events of several source types, the shipped rules, alerts, cases, a
dashboard and one user per built-in role. Everything a page does is real: a write
changes what the next read answers, permissions and data scopes are the server's, and
an error is the server's own message. At start it prints what was loaded and how to sign
in (one password for the users of all five roles: admin, detection engineer, analyst,
reader and ingest). Nothing leaves the machine and nothing is kept.

**`--first-run`** (with `--demo` or `--mock`) starts with no administrator, so the app
opens at `#/setup`. With `--demo` this is a truly empty workspace: create the
administrator, then choose "Load demo data" (the server loads its demo while the page
shows the progress) or "Start empty". Starting empty is how to see every page's empty
state and Home's checklist, which the server ticks from real data as a source is
connected, events arrive, rules are turned on, a destination is added and a teammate is
invited.

**`--mock`** answers from the fixtures in `web/mock/`, which are captured from the real
server (`web/mockgen/build.py`). It is fast and needs nothing else, but it is a recording:
writes answer with the captured reply and do not change later reads. You are signed in
as the demo admin; the account menu has "Demo: view as role". Sign out to see the
sign-in page (any password except `wrong` signs in).

After a change on the server, bring the fixtures back in line and check them:

```
/usr/bin/python3 web/mockgen/build.py           # capture again and write web/mock/
/usr/bin/python3 web/mockgen/build.py --check   # exit 1 when a fresh capture differs from web/mock/
```

## Test it

```
cd <project root>
node --test tests/web/*.test.mjs             # JavaScript tests (Node's built-in runner, no packages)
/usr/bin/python3 -m pytest tests/web -q      # dev server, mock API, fixtures; also runs the node tests
```

| File in `tests/web/` | What it is |
|---|---|
| `web_<topic>.test.mjs` | A JavaScript test file. Only `*.test.mjs` files are run, each in its own process |
| `fakedom.mjs` | A small DOM with no HTML parser: `innerHTML`, a `style` attribute and `on*` attributes throw, so unsafe code fails its test. `installDom()`, `fire`, `key`, `type`, `findByText`, `textOf`, `tick`, `same` |
| `helpers.mjs` | `fixture(name)`, `makeCtx({api, me, query})` (a page context with recorded navigation), `fixtureApi()`, `fakeFetch()`, `a11yProblems(document)`, `startServer()` |
| `searchkit.mjs` | Opens the Search page over an in-memory backend |
| `appkit.mjs` | `boot(t, {hash, role, signedOut, firstRun, mock})`: runs the real `app.js` against the real server, in process and over demo data (`mock: true` for the fixtures instead; `firstRun: true` for an empty workspace) |
| `web_mock_bridge.py` | The dev server over standard input and output; this is how tests reach it without a socket |
| `test_web_*.py` | Python tests; `test_web_node.py` runs the JavaScript tests from pytest |

Test a page two ways: with `makeCtx` and a fake `api` for every state (loading, empty,
error, each role), and once through `boot()` so the route, the permissions and the mock
contract are exercised together. Finish each page test with
`assert.deepEqual(a11yProblems(document), [])`: it checks names, labels, ids and
references in the rendered tree. A test that starts a server must register
`t.after(() => server.close())` (`boot` does it), or a failure leaves Node waiting.

## File layout

| Path | What it holds |
|---|---|
| `index.html`, `app.js`, `theme-init.js` | The single page, the boot code, the pre-paint theme setter |
| `routes.js` | **The one place pages and navigation items are registered** |
| `lib/` | Pure logic, no DOM where possible: `router.js`, `state.js`, `api.js`, `endpoints.js`, `perms.js`, `time.js`, `format.js`, `listing.js`, `limits.js`, `safe.js`, `sort.js`, `scale.js`, `jsonview.js`, `dom.js`, `query/` (tokenizer, autocomplete, query editing) |
| `components/` | Functions that return DOM nodes. One import point: `components/index.js` |
| `shell/` | Navigation rail, top bar, global search, the not-found and no-access pages |
| `pages/<area>/` | One ES module per page, with its logic that needs no DOM in a `model.js` beside it: `home/`, `search/`, `alerts/` (the queue, one alert, `kit.js` with the helpers every page uses), `cases/`, `playbooks/` (list, one playbook, editor, one run, the block on the alert page), `detections/` (rules, packs, coverage, check past data, Sigma import, editor), `connections/` (list, catalog, the setup wizard, one connection), `entities/`, `dashboards/`, `reports/`, `compliance/`, `library/`, `settings/` (one file per section; `quote.js` is the cost calculator the connection wizard shares), `auth/` (`login.js`, `setup.js`), `dev/components.js` (the gallery) |
| `styles/` | `tokens.css` (the only file with raw colours), `base.css`, `layout.css`, `components.css`, `overlays.css`, `data.css`, `charts.css`, `pages.css`, and one `pages-<area>.css` per area |
| `mock/` | JSON fixtures named after their endpoint; see `mock/README.md`. Generated: do not edit by hand |
| `mockgen/` | The fixture generators. `/usr/bin/python3 web/mockgen/build.py` rewrites `mock/`; `--check` only compares |
| `dev_server.py`, `mock_api.py`, `mock_matcher.py`, `mock_query.py` | The dev server and the mock backend (roles, CSRF, lists, a small query engine over `mock/_events.json`) |

## Add a page

1. Create `web/pages/<area>/<name>.js` that exports `render(ctx)`.
2. Add one entry to `ROUTES` in `web/routes.js`, before any entry whose pattern would also match it (`/alerts/playbooks` comes before `/alerts/:id`).
3. Put the page's CSS in `web/styles/pages-<area>.css` and add a `<link>` for it in
   `index.html`. Use tokens, never raw colours.

```js
// web/pages/alerts/list.js
import { h } from "../../lib/dom.js";
import { table, skeleton, errorPanel, emptyState, severityPill } from "../../components/index.js";

export function render(ctx) {
  const body = h("div", null, skeleton({ kind: "table", rows: 8 }));
  const el = h("div", { class: "page" }, h("div", { class: "page-head" }, h("h1", null, "Alerts")), body);

  async function load() {
    try {
      const page = await ctx.api.listAlerts({ status: ctx.query.status || "open" }, { cancelKey: "alerts" });
      body.replaceChildren(page.items.length ? table({ columns, rows: page.items, rowKey: "id" }) : emptyState({
        title: "No open alerts", body: "Rules are watching.", action: { label: "See all alerts", href: ctx.href("/alerts", { status: "" }) },
      }));
    } catch (err) {
      if (err.cancelled) return;
      body.replaceChildren(errorPanel({ what: "Could not load alerts", error: err, onRetry: load }));
    }
  }
  load();
  return { el, update(next) { ctx = next; load(); }, destroy() { ctx.api.cancel("alerts"); } };
}
```

`render(ctx)` returns a DOM node, or `{el, update(ctx), destroy()}`:

- `update(ctx)` is called instead of a full re-render when only the query string changed
  (same route, same parameters). Without it the page is rendered again.
- `destroy()` runs when the user leaves: cancel requests, unsubscribe from the store,
  clear timers.
- A page may call `ctx.setQuery(...)` while it renders (Search writes its defaults to the
  URL). The app does not render the page a second time for that; it calls `update` once
  with the final URL after the page is mounted.
- When the URL changes both the page's own parameters and `start`/`end` (Back, a shared
  link), `update(ctx)` runs first and the global time range is set after it. A page that
  searches should read the range from `ctx.query` in `update` (`rangeFromQuery` in
  `lib/time.js`), so that the store subscription that follows sees nothing new and one
  request is sent, not two. `pages/search/index.js` is the worked example.
- A page with an editor and a result keeps apart what the editor holds and what gave the
  result on screen. Whatever is made from the result (its chart, a dashboard panel, an
  export, "Load more") uses the query and the time range that gave it, and says so when
  the editor holds another text: one that was typed and not run. A result that has left
  the screen, because an error or a live view stands in its place, is forgotten, so that
  nothing draws it again and nothing is made of it. In `pages/search` these are
  `resultQuery` and `editorMoved` (model.js) and `forgetResult` (index.js).

`ctx` holds: `params` (path parameters), `query` (query-string values), `path`, `route`,
`navigate(path, query)`, `replace(path, query)`, `setQuery(patch, {push})`,
`href(path, query)`, `api`, `store`, `can(permission)`, `session.signedIn(next)`,
`session.signOut()`.

Route entry: `{path, load, title, nav, permissions, layout, public}`. `permissions` is
"any of". A caller without them sees a page that names the missing permission. The API
refuses regardless; the UI only hides.

### Routes

| Route | Page | Needs |
|---|---|---|
| `#/login`, `#/setup` | Sign-in; first-run setup (bare layout, work signed out) | nothing |
| `#/` | Home | signed in |
| `#/search` | Search. Query string: `q`, `start`, `end`, `view=json`, `display=table`, `cols=a,b`, `event=<id>` | `query:run` |
| `#/dev/components` | Component gallery | signed in |
| `#/alerts`, `#/alerts/<id>` | The alert queue; one alert (parts withheld by a data scope say so) | `alerts:read` |
| `#/alerts/cases`, `#/alerts/cases/<id>` | Cases; one case | `cases:read` |
| `#/alerts/playbooks`, `/new`, `/<id>`, `/<id>/edit`, `/runs/<id>` | Playbooks with the off switch; the editor; one playbook (dry run, run); one run (approve, reject, cancel) | `settings:read` or `alerts:write`; the editor `settings:write`; a run `alerts:read` |
| `#/detections` (`?tab=rules\|packs\|coverage\|backtest\|import`), `/new`, `/<id>`, `/<id>/edit` | Rules, rule packs, coverage, check past data, Sigma import; the rule editor; one rule | `rules:read`; writing `rules:write` |
| `#/connections` (`?tab=connected\|catalog\|storage\|backfills`), `/new`, `/<id>` | Connections; the setup wizard; one connection | `connections:read` |
| `#/entities`, `#/entities/<kind>/<value>` | Entity search; one entity | `entities:read` |
| `#/dashboards`, `/<id>`, `/<id>/edit` | Dashboards; one dashboard; its editor | `dashboards:read`; writing `dashboards:write` |
| `#/dashboards/reports`, `/new`, `/<id>`, `/<id>/edit` | Scheduled reports; the form; one report with its runs | `dashboards:read`; writing `dashboards:write`; running `query:run` |
| `#/dashboards/compliance`, `/<id>` | Compliance packs; one pack with evidence for a period | `dashboards:read` |
| `#/library` (`?tab=queries\|lookups\|feeds\|threat-feeds`) | Saved queries, lookup tables, feeds, threat feeds | `dashboards:read` or `lookups:read` |
| `#/settings/users`, `/roles`, `/roles/<id>`, `/service-accounts`, `/api-keys`, `/sso`, `/sinks`, `/indexes`, `/indexes/<name>`, `/usage`, `/alert-sla`, `/entity-risk`, `/secrets`, `/audit`, `/health`, `/ai` | Settings, one section each; one index with its retention, deletions and legal hold | the section's permission (`/secrets`: `settings:write`) |

The table in `web/routes.js` is the source of truth. The API sends in-app links as
`{path, query}`; turn one into an `href` with `ctx.href(link.path, link.query)`.

`pages/placeholder.js` is no longer imported by any route and can be deleted.

## Router

Hash-based, so the app works from any static host. `#/search?q=errorCode%3A*&start=-24h&end=now`.

- Patterns: `/alerts/:id` (one segment), `/settings/*rest` (the remainder).
- `ctx.href("/alerts/" + id, {tab: "events"})` builds a link for an `<a href>`.
- `ctx.navigate(path, query)` adds a history entry; `ctx.replace` and `ctx.setQuery(patch)`
  do not (use them while the user types or drags).
- A URL that carries `start` (and `end`) sets the global time range, so a shared link
  opens on the same data. A page that wants its range in the URL calls
  `ctx.setQuery({start, end})` when the range changes.
- Pure helpers in `lib/router.js`: `parseHash`, `buildHash`, `buildPath`, `matchRoute`,
  `patchQuery`.

## Shared state

`lib/state.js` exports `store` with `get(key)`, `set(key, value)` and
`subscribe(key, fn)` (returns an unsubscribe function).

| Key | Value |
|---|---|
| `me` | `GET /v1/me`: `{user, workspace, roles, permissions, data_scope, csrf_token}`, or `null` signed out |
| `timeRange` | `{start, end}`; each side is relative (`-24h`, `now`) or RFC 3339. Send it to the API unchanged |
| `theme` | `system`, `light` or `dark` |
| `health` | The last `GET /v1/health`, read again every minute while someone is signed in. The timer is the page's and the session's (`app.js`): it stops at sign-out and when the page is put away, so a page that is gone asks for nothing |

Permissions: `import { can } from "../../lib/perms.js"` then `can("rules:write")` or
`can(["rules:write", "rules:promote"])` (any of); `ctx.can` is the same function. Hide
what the caller cannot do; do not show a disabled button with no explanation.
`roleNames(me)` gives the caller's roles as words.

Time: `lib/time.js` has `resolveRange(range, Date.now())`, `rangeLabel`, `validateRange`,
`chooseSpan`, `rangeAround`. Formatting: `lib/format.js` has `formatNumber`,
`formatCompact`, `formatBytes`, `formatGb`, `formatMoney`, `formatDuration`, `formatAge`.

## API client

`lib/api.js` exports `api` with one function per endpoint listed in `lib/endpoints.js`.

```js
const page = await api.listAlerts({ status: "open", severity: "high" });  // GET: payload is the query string
const alert = await api.getAlert(id);                                       // path parameters come first
await api.updateAlert(id, { status: "acknowledged" });                      // PATCH, POST, PUT: payload is the JSON body
const result = await api.runQuery({ query, start, end, limit: 200 }, { cancelKey: "search" });
```

- Auth is the session cookie; `api.setBearer(key)` switches to `Authorization: Bearer`.
- Writes send `X-CSRF-Token` (from `me.csrf_token`, or the `trailgrep_csrf` cookie).
- Errors reject with `ApiError`: `status`, `code`, `message`, `position`, `details`.
- `cancelKey`: a newer request with the same key aborts the older one, which rejects with
  `err.cancelled === true`. Always write `if (err.cancelled) return;` first.
- `{raw: true}` returns text (exports). `api.cancel(key)` aborts on `destroy()`.
- To add an endpoint: add a line to `endpoints.js` and a fixture to `mock/`. A test fails
  when either is missing.

### Lists

The server pages its lists: `{items, next, total}`, 50 rows unless `limit` asks for more
and never more than 500. A page that asks once and draws `items` shows the first page
under the name of the whole list, so a list is read with `everyPage` from
`lib/listing.js`:

```js
const read = await everyPage((query) => ctx.api.listApiKeys(query), { query: { limit: PAGE_ROWS }, from });
read.items      // every row that was read
read.complete   // false when the list did not end within MAX_PAGES pages
read.total      // how many rows there are
listCut(read, "API key", "API keys", { onMore: () => load(read) })   // null, or the notice "The first 20,000 of 31,400 API keys are shown." with "Load more"
```

- `from` is an earlier answer for the same list: reading goes on where it stopped.
- An answer that says `truncated: true` is never the end of a list: with a `next` it is
  followed, without one the list is not complete (`read.stuck`) and the page says so.
- `{enough: 100, gaps: true, key: (row) => row.id}` reads a screen at a time from a
  route whose page may hold no row and still have a `next` (the audit log): it stops
  once 100 rows were added, follows empty pages, and lists no row twice. `read.last` is
  the server's last answer, for what it says beside its rows (`note`).
- `{limit: 20, pages: 1}` reads the newest page only (the latest runs); the notice then
  offers the page after.
- The `loader` of `pages/settings/layout.js` and of `pages/connections/ui.js` draws the
  notice itself when it is given `rows: ["API key", "API keys"]`.
- A count in a heading or a status line is `read.total`, or says "Of the N shown".
- `tests/web/web_lists_whole.test.mjs` looks through the source: a request for a list
  that is not read with `everyPage` fails it until it is listed there with the reason.

The numbers that are a choice are in `lib/limits.js` and nowhere else: `PAGE_ROWS` (500
rows a page), `MAX_PAGES` (40 pages before a list stops and says so) and `REFRESH_MS`
(a live queue and the health mark ask again every 60 seconds). The server has no answer that tells the app
its settings (`GET /v1/me` carries the caller and the permissions), so they are constants;
change them there.

## Components

Import from `components/index.js`. Every function returns a DOM node; nodes with
behaviour carry a few methods, listed here. Build with `h(tag, props, ...children)` from
`lib/dom.js` (`s()` for SVG).

| Component | Usage |
|---|---|
| Button | `button({label: "Save", variant: "primary", icon: "save", onClick})`; variants `primary`, `secondary`, `ghost`, `danger`; `size: "sm"`; `href` makes a link; `.setBusy(true)` |
| Icon button | `iconButton({icon: "refresh", label: "Reload", onClick})` (label is required) |
| Segmented | `segmented({label: "View", value: "table", options: [{value: "table", label: "Table"}, {value: "json", label: "JSON"}], onChange})` |
| Input | `input({label: "Name", name: "name", value, hint, required, onInput})`; `.getValue()`, `.setValue(v)`, `.setError("Why it is wrong")`, `.control` |
| Textarea | `textarea({label, name, rows: 4, mono: true})` |
| Select | `select({label: "Severity", name: "severity", value: "high", options: [{value: "high", label: "High"}], onChange})` |
| Checkbox | `checkbox({label: "Backfill history", name: "backfill", checked, onChange})` |
| Combobox | `combobox({label: "Index", options: [{value, label, hint}], onSelect})` or `load: async (text) => options`; `allowCustom: true` accepts free text |
| Form | `form({fields: [input(...), select(...)], submitLabel: "Create", validate(values) { return {name: "Enter a name"}; }, async onSubmit(values) {}})`; shows field messages and the server's error |
| Tabs | `tabs({label: "Connection", active: "overview", tabs: [{id: "overview", label: "Overview", render: () => node}, {id: "rules", label: "Rules", count: 12, render}], onChange})`; `.select(id)` |
| Table | `table({columns: [{key: "name", label: "Name", sortable: true, render: (row) => node}, {key: "hits", label: "Hits", align: "right"}], rows, rowKey: "id", onRowClick, sort: {key: "hits", dir: "desc"}, height: 480})`; sticky header, client sort (or `onSort` for server sort), rows virtualised (10,000 rows scroll smoothly); `.setRows(rows)`, `.setColumns(cols)`, `.setVisible(keys)`, `.setSort(sort)` |
| Column picker | `columnPicker({columns: [{key, label}], visible: ["a", "b"], onChange(keys)})` then `tableEl.setVisible(keys)` |
| Pagination | `pagination({page: 1, pageSize: 50, total: 1240, onChange(page)})`; `.update({page, total})` |
| Modal | `modal({title: "Save query", body: node, footer: [button(...)], size: "md"})` opens at once; `.close()`; Escape and the close button work; focus is trapped and returned |
| Drawer | `drawer({title: "Event", body: node, width: 560})`; `.close()`, `.setBody(node)`, `.setTitle(text)` |
| Confirm | `await confirmDialog({title: "Pause rule?", body: "It stops raising alerts.", actionLabel: "Pause"})` resolves `true` or `false` |
| Confirm by typing | `confirmByTyping({title: "Delete connection", body: "Events already indexed stay searchable.", expected: connection.name, actionLabel: "Delete", onConfirm: async () => api.deleteConnection(id)})` |
| Toast | `toast("Saved")`, `toast("Could not save", {kind: "error"})`, `toast("Paused", {action: {label: "Undo", onClick}})` |
| Tooltip | `tooltip(el, "Text")` (hover and keyboard focus) |
| Popover and menu | `popover({anchor, content, label})`; `menuButton(buttonEl, () => [{label, onSelect}, "divider", {label, danger: true, onSelect}])` |
| Badge | `badge("staging", {tone: "info"})`; tones `neutral`, `info`, `ok`, `warn`, `danger`, `accent` |
| Severity pill | `severityPill("critical")` (word and bar glyph, not colour alone) |
| Status dot | `statusDot("quiet")`, `statusDot("ok", {label: "All systems normal"})`, `{hideLabel: true}` keeps the word for screen readers |
| Chip | `chip("user:alice", {onRemove})` |
| Empty state | `emptyState({title: "No data yet", body: "Connect a source to see events.", action: {label: "Connect a source", href: ctx.href("/connections")}})`; the action is required |
| Skeleton | `skeleton({lines: 3})`, `skeleton({kind: "chart", height: 160})`, `skeleton({kind: "table", rows: 8})` |
| Error panel | `errorPanel({what: "Could not load alerts", error: err, onRetry: load})`, or give `why` and `fix` yourself. It always shows what failed, why, and the fix |
| Notice | `notice("Results are partial: the scan limit was reached.", {tone: "warn"})` |
| Copy button | `copyButton(() => text, {label: "Copy query"})` |
| Code block | `codeBlock(text, {label: "Terraform", wrap: false})` (copy button included) |
| JSON tree | `jsonTree(event, {expandDepth: 1, onValueClick({path, value, event}) {}})`; collapsible, keyboard-reachable; clicking a value reports its field path |
| Key-value list | `kvList([{key: "Index", value: "main"}, {key: "ARN", value: arn, mono: true, copy: true}, {key: "Rule", value: "Root login", href}])` |
| Stepper | `stepper({steps: [{id: "choose", label: "Choose"}, {id: "authorize", label: "Authorize"}], current: "authorize", onSelect(id)})`; `.setCurrent(id)` |
| Time range picker | `timeRangePicker({value: {start: "-24h", end: "now"}, onChange(range)})`; `.setValue(range)`. The top bar already has the global one; use this only for a range that is not the global range |
| Query editor | `queryEditor({value, onChange(text), onRun(text), suggest: async (text, cursor) => items, rows: 3})`; `.setValue(text)`, `.setError({message, position})`, `.focus()` |

Charts (inline SVG, in `components/charts/`). Wrap one in `chartFrame` and pass
`tableData` to get the Chart / Table switch, the accessible twin of the chart. The switch
is named after the frame's `title`, so give each chart on a page its own title.

| Chart | Usage |
|---|---|
| Frame | `chartFrame({title: "Ingest", subtitle: "GB per day", chart: node, legend: [{label, color: "series-1"}], tableData: {columns, rows}})` |
| Histogram with brush | `histogram({buckets: [{t: ms, count}], spanSeconds: 3600, onBrush({startMs, endMs})})`; drag, or focus a bar and press Enter, to zoom; `.update({buckets, spanSeconds})`, `.setLoading(true)` |
| Line or area | `timeChart({series: [{name: "p95", points: [[ms, value]]}], area: true, yFormat: formatNumber})` |
| Stacked bars | `stackedBars({categories: ["Mon", "Tue"], series: [{name: "CloudTrail", values: [3, 5]}], palette: "categorical", valueFormat})`; `palette: "severity"` for ordered severities |
| Sparkline | `sparkline([3, 5, 2, 8], {label: "Events per hour, last 24 hours"})` |
| Top N | `topN({items: [{label: "alice", value: 42, href}], valueFormat: formatNumber})` |
| Heat grid | `heatGrid({rows: ["Mon"], cols: ["00"], values: [[4]], label: "Alerts by hour"})` |
| Stat tile | `statTile({label: "Events today", value: "1.2M", hint: "7-day average 1.1M", spark: [..]})` |

Chart rules (from the dataviz method the charts were built with): series colours are the
fixed slots `series-1` to `series-8` in order, never cycled (a ninth series is "Other");
ordered categories such as severity use the one-hue `ramp-1` to `ramp-5`; one y-axis per
chart; two or more series always get a legend; every chart has a table view; values are
in text colours, never the series colour.

See every component live at `#/dev/components`.

## Rules

**Safety.** Log data is attacker-controlled.

- Never build HTML from strings. No `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
  `document.write`, `eval` or `new Function`. A test scans `web/` for them.
- Text goes in through `h()` children or `textContent`. URLs from data go through
  `safeUrl()` (`h()` does this for `href` and `src`): `javascript:` and `data:` are dropped.
- The server sends `Content-Security-Policy: default-src 'none'; script-src 'self';
  style-src 'self'; ...`. So: no inline `<script>`, no inline `style=""` attribute, no
  `<style>` element. Set dynamic sizes with `el.style.setProperty(...)` (allowed) or
  `h(tag, {style: {width: "40px"}})`, which does the same.

**Accessibility.**

- Every interactive element is reachable by Tab and shows the focus ring. Never remove
  the outline. Use `<button>` and `<a href>`, not clickable `<div>`s.
- Icon-only controls need a label (`iconButton` enforces it). Inputs need a `label`.
- Nothing is conveyed by colour alone: status has a shape and a word, severity a glyph
  and a word, charts a legend and a table view.
- Text tokens meet WCAG AA (4.5:1) on every surface in both themes. Use `--text`,
  `--text-2`, `--text-3` for text and never a series colour.
- Loading: show a `skeleton` on first load; on reload keep the old content and dim it
  (`.is-stale`). Errors: `errorPanel`. Nothing to show: `emptyState` with the next action.
- Announce results of actions with `toast` (the container is an `aria-live` region).

**Style.**

- Colours, spacing, radii and type sizes come from `styles/tokens.css`. No raw hex
  anywhere else. Light and dark both come from tokens; test both.
- Works down to a 1024px-wide laptop: below 1088px the rail shows icons only.
- Class names are flat and prefixed by component (`btn-primary`, `table-head`). Page CSS
  is prefixed by area (`home-`, `search-`).
- Product name is `Trailgrep` everywhere. Sentence case for headings and buttons.
- Files stay small: about 400 lines at most. Split by responsibility.

## Search and landing screens

Home docks the same search box and time picker used by the header on every other page.
Press `/` outside a field to focus it. A suggestion fills the box so you can inspect or edit
the query before pressing Enter or the arrow. An ingest-only role gets page navigation
in the header and no query suggestions. Desktop navigation can collapse to icons. The
preference lives in `trailgrep.rail` in the browser and works for the current session
when storage is unavailable.

Home uses a chart, warning and clock icon for its query suggestions. Sign-in shares
the local illustration in `styles/art/` with the public homepage. The additional
generated illustrations on the product and use-case pages stay out of the app bundle. No
third-party fonts, image hosts or analytics are needed.

To preview the public landing page and a real sign-in together, start the seeded
demo and the website in separate terminals from the repository root.

```sh
PYTHONPATH=src python3 web/dev_server.py --demo --port 8290
python3 site/build.py --serve --port 8000 --app-url http://127.0.0.1:8290/
```

Open `http://127.0.0.1:8000/` and select **Sign in**. Use the disposable demo
credentials printed by the server. A new, empty workspace still opens first-admin
setup. An existing session goes straight to Home. For a deployed site, pass the
HTTPS root of your own workspace to `--app-url`. Without a workspace URL the
public header links to the quick start. Never point a published site at a demo.

To review the flow, run the empty demo first and visit setup at a narrow width.
Then start the seeded demo, open an example on Home, change its time window, run it,
and return Home. Check that the search control appears once, that the time window
survives, and that light, dark, collapsed and expanded navigation remain usable.
