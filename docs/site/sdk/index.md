---
title: Python SDK
description: Call the Trailgrep API from Python with one client that needs only the standard library - run queries, page through lists, handle errors, and find the example notebooks.
order: 10
---

# Python SDK

`trailgrep.sdk` is a Python client of the Trailgrep API. Use it in scripts, scheduled jobs and
notebooks: to pull query results into your own code, to ship detection rules from a
pipeline, or to work alerts in bulk. It uses only the Python standard library, so there
is nothing extra to install.

```python
from trailgrep.sdk import Client

client = Client("https://trailgrep.example.com", api_key="tgk_your_key")

rows = client.query(
    "@index=cloudtrail eventName=ConsoleLogin | stats count() as attempts by sourceIPAddress",
    start="-24h")
for row in rows:
    print(row["sourceIPAddress"], row["attempts"])
```

> **Note** The SDK is tested without sockets: against a scripted transport, and in one
> process against a data directory with a stand-in for the search engine. The HTTP
> transport is tested with a stand-in for the network call. No test ran the SDK against
> a server on a real port. The code on this page is compiled by a test; the code on the
> [worked examples](examples.md) page is run by one.

## Install

The SDK is part of the `trailgrep` package and needs Python 3.9 or later.

```bash
python3 -m pip install -e .
```

## Connect

```python
import os

from trailgrep.sdk import Client

# Explicit:
client = Client("https://trailgrep.example.com", api_key="tgk_your_key")

# From the environment: TRAILGREP_API_URL and TRAILGREP_API_KEY.
os.environ["TRAILGREP_API_URL"] = "https://trailgrep.example.com"
os.environ["TRAILGREP_API_KEY"] = "tgk_your_key"
client = Client()
```

| Argument | Meaning |
|---|---|
| `base_url` | The server. Without it `TRAILGREP_API_URL` is used, then `http://127.0.0.1:8280` |
| `api_key` | An API key. Without it `TRAILGREP_API_KEY` is used |
| `transport` | A callable that replaces HTTP. See Transports below |
| `timeout` | Seconds to wait for a response over HTTP. Default 60 |

Create a key with `trailgrep keys create` or in the web app. The roles of the key decide
what the client may do. See [API keys](../admin/api-keys.md).

A person can sign in with a password instead of a key. `client.login(username, password)`
starts a session and uses it for every later call, also when the client has an API key,
and `client.logout()` ends it. For an
account with two-step sign-in, pass `code=` with the six digits from the authenticator.
The methods that act on your own account need a session, because the server refuses
them for an API key: `client.auth.change_password`, `client.auth.revoke_other_sessions`
and the `client.auth.mfa_*` methods.

```python
from trailgrep.sdk import Client

client = Client("https://trailgrep.example.com")
client.login("dana", "the password of dana", code="123456")
print(client.auth.mfa_status()["enabled"])
client.logout()
```

## Queries

`client.query(text, start, end, limit, index=None)` runs a query, waits, and returns
`Rows`: a list of dictionaries with a few extra attributes.

| Attribute | Meaning |
|---|---|
| `columns` | The column names in order, for a query that ends in a table. `None` for events |
| `meta` | The metadata of the result: `matched`, `scanned`, `partial`, `more`, `indexes`, `notes` and the timings. `meta["matched"]` is `None` when a `head` in the query had its rows before every event was checked; `meta["at_least"]` is then how many had matched. See [Read `meta`](../query/performance.md#read-meta) |
| `is_table` | `True` when the rows are table rows, `False` when they are events |
| `more` | `True` when the result is cut: more rows match than were returned |
| `partial` | `True` when the rows were made from part of the events that match: the search stopped early |
| `indexes` | The indexes the query searched |
| `notes` | What the server had to say about the result, as sentences |

`start` and `end` take RFC 3339 text, epoch seconds, or relative forms such as `-24h`
and `now`. `start="all"` means from the first event. `limit` is the most events to
return and defaults to 100. `index` limits the search to one index, a pattern such as
`aws-*`, or a list of them; without it the query searches the indexes it names, or every
index the key may read.

`limit` and `max_rows` count rows of the result. They do not shorten what a stage is
computed over: `stats`, `timechart`, `sort` and the other stages run over every event
that matches, and the rows are cut after that. `... | stats count()` with one row asked
for is the count of every matching event.

A search can also stop before it has read every matching event, at a scan limit for
example. A result made from part of the events is not the answer: a count is short, a
group can be missing, and a sorted list need not hold the rows that belong at its top.
The server marks such a result `partial`, and the SDK does not return it as if it were
whole. `client.query`, `client.query_iter` and `client.query.histogram` raise `ApiError`
with the code `incomplete_result` and the status 0. The message carries what the server
said, and the details hold `partial` (true), `rows` and `notes`. Asking for few rows
does not change this, since one row of a short count is as wrong as many. Pass
`allow_partial=True` to get the result as it is, with `.partial` true and the reason in
`.notes`. `client.query.run(...)` checks nothing: read `meta.partial` yourself there.

```python
from trailgrep.sdk import ApiError, Client

client = Client()
try:
    rows = client.query("eventName=ConsoleLogin | stats count() as n", start="-30d")
    print("logins:", rows[0]["n"])
except ApiError as error:
    if error.code != "incomplete_result":
        raise
    print("not counted:", " ".join(error.details["notes"]))
```

For a result too large for one response, `client.query_iter(text, start, end)` runs the
query as a background job and yields rows page by page. If you stop iterating early, the
job is cancelled. A job keeps a limited number of rows. When the job does not hold every
row that matches, the iterator yields the rows it holds and then raises `ApiError` with
the code `incomplete_result`, so a loop never takes a cut result for a whole one. Pass
`max_rows` to ask for the first rows only: that many rows then end the loop without an
error. Rows of a `partial` result are a different case. The error is raised before the
first of them is yielded, whatever `max_rows` is, so code that takes one row and leaves
does not leave with a wrong number. Keep the object `query_iter` returns to read, after
its last row or after the error, `.more` (whether rows that match are missing),
`.partial` (whether the rows were made from part of the events), `.notes` (what the
server said about the result) and `.job_id`.

```python
from trailgrep.sdk import Client

client = Client()
total = 0
for event in client.query_iter("@index=cloudtrail errorCode=*", start="-7d"):
    total += 1
print(total)
```

`client.query.run(...)` returns the result object exactly as the API sends it, and
`client.query.validate(text)` checks a query without running it.
`client.query.export(text, format="csv")` returns the whole result as the bytes of a CSV
or JSON lines file. The bytes carry what the server said about the file before its first
row: `.more` is `True` when the file is cut and `None` when the server could not tell,
and `.note` says what to do. A file that holds the first rows of the whole answer is
returned that way. A file whose rows were made from part of the events that match is
not: `export` raises `incomplete_result` for it, as `client.query` does, unless you pass
`allow_partial=True`, and `.partial` is then `True`. A download that the server breaks
off part way raises
`ApiError` with the code `incomplete_response`, and no bytes are returned. See
[Export a result](../query/saved-and-jobs.md#export-a-result).

`client.query.follow(text, index=None, last=0)` yields the events that match a filter as
they arrive. It asks the server again and again, waits between two calls for as long as
the server says, and does not end by itself: leave the loop to stop it, or pass
`polls=N` to end after that many calls. The filter has no stages. `client.query.tail(...)`
is one such call, for code that keeps the cursor itself.

```python
from trailgrep.sdk import Client

client = Client()
for event in client.query.follow("eventName=ConsoleLogin", index="cloudtrail", polls=30):
    print(event["_time"], event.get("sourceIPAddress"))
```

A tail can leave events out: more arrived in one second than one call reads, or the tail
fell too far behind and began again at the newest events. The answer says so (`skipped`,
`reset`), and `follow` does not go on as if nothing were missing. It raises `ApiError`
with the code `incomplete_result` before the events of that answer are yielded, because
the hole lies before them. A search finds what was left out. Pass `allow_partial=True`
for a tail that goes on through such answers, as a tail on a screen does.

## Groups of methods

Every operation of the API is a method on a group of the client. The names follow the
API: `list`, `get`, `create`, `update`, `delete`, plus the actions of each resource.

| Group | Covers |
|---|---|
| `client.query` | Run, validate, histogram, export, follow new events, background jobs, history |
| `client.indexes` | Indexes and their fields; retention, legal hold and deleting matching events |
| `client.sources`, `client.connections` | Source types and configured connections, with the records a connection could not use |
| `client.intake` | The catalogue of ways to send logs in, and syslog listeners |
| `client.storage_accounts`, `client.index_rules`, `client.collect_rules`, `client.backfills` | Where files come from and how they are indexed |
| `client.rules`, `client.rule_packs` | Detection rules: validate, test, sync, promote, backtest one rule or many, exceptions; rule packs |
| `client.alerts`, `client.cases`, `client.sinks` | Alerts with their metrics and response targets, cases with their metrics, and alert destinations |
| `client.playbooks` | Response playbooks, the templates that ship with the product, and runs |
| `client.entities` | Entity search with risk scores, entity pages and timelines |
| `client.lookups` | Lookup tables |
| `client.threat_feeds` | Threat-intelligence feeds: the built-in ones and feeds of your own, test, refresh |
| `client.saved_queries`, `client.dashboards`, `client.reports` | Saved work |
| `client.compliance` | Compliance evidence packs |
| `client.keys`, `client.users`, `client.roles`, `client.settings` | Administration |
| `client.service_accounts` | Service accounts and their keys |
| `client.secrets` | Which key each stored secret is under, and re-encrypting them after a key change |
| `client.sso_connections`, `client.scim_tokens`, `client.sessions` | Sign-in administration |
| `client.auth` | Your own account: password, sessions and two-step sign-in |
| `client.audit`, `client.usage`, `client.health` | The audit log, usage with the cost quote and the ingest budget, and health |
| `client.agent` | The AI analyst |
| `client.demo` | The demo data |

The client itself has `status()`, `healthz()`, `readyz()`, `me()`, `home()` and `push()` for a push
receiver. A test compares the SDK with the routes of the API: every route has a method,
apart from browser sign-in, the MCP endpoint, SCIM, and the receivers that speak another
protocol (Splunk HEC, OTLP and the Elasticsearch bulk API), which have their own clients.

For anything else, `client.request(method, path, query, body)` sends one request and
returns the parsed JSON.

Two methods answer with a result where you might expect an error. `refresh` and `test`
of `client.threat_feeds` return `ok: False` with the reason in `error` when the feed's
server cannot be reached or the feed cannot be parsed. That is the feed's failure, not
the API's, so there is no `ApiError`:

```python
from trailgrep.sdk import Client

client = Client()

feed = client.threat_feeds.add_preset("cisa_kev")
print(feed["status"], feed["indicators"]["total"])

tried = client.threat_feeds.test({"type": "plain",
                                  "url": "https://feeds.example.com/blocklist.txt"})
if tried["ok"]:
    client.threat_feeds.create({"name": "blocklist", "type": "plain",
                                "url": "https://feeds.example.com/blocklist.txt",
                                "interval_seconds": 1800})
else:
    print("not added:", tried["error"])

done = client.threat_feeds.refresh("cisa_kev")
print(done["ok"], done["error"], (done["result"] or {}).get("total"))
```

A feed is fetched once as it is created, so read `status` and `last_error` of what
`create` and `add_preset` return. `client.threat_feeds.delete(name)` stops the fetching
and keeps the lookup table. [Threat feeds](../ingestion/threat-feeds.md) lists the
fields. `client.demo.remove()` returns what was removed as `removed`, what stays behind
with the reason as `left`, and one sentence that says both as `line`.

## Lists and paging

A `list` method returns one page as the API sends it: `{"items": [...], "next": cursor}`.
Pass `cursor=page["next"]` to get the following page. An `iter` method does that for you
and yields the items one by one.

```python
from trailgrep.sdk import Client

client = Client()

page = client.alerts.list(status="open", limit=50)
print(len(page["items"]), page["next"])

for alert in client.alerts.iter(status="open", severity="high"):
    print(alert["id"], alert["title"])

newest = list(client.rules.iter(limit=10, status="active"))
```

`iter(limit=N)` stops after `N` items. `client.paginate(path, query)` does the same for
any list endpoint.

An `iter` method yields the items and keeps nothing else of an answer, so it does not
end quietly on a list that is not whole. It reads on for as long as the server gives a
cursor, also from a page that holds no item, and it raises `ApiError` with the code
`incomplete_result` in three cases:

| The server says | What it means | When the error is raised |
|---|---|---|
| `partial` on a page | The page was made from part of the data: a read stopped at a limit, or a field held more values than the list reads | Before an item of that page is yielded |
| `truncated`, `more`, `incomplete` or `cut` on the last page | Items are missing and there is no cursor to read them with | After the last item |
| A cursor it gave before | The list cannot be read to its end | After the items of that page |

`limit=N` reached is your own cut and raises nothing. `client.paginate`,
`client.entities.iter`, `client.entities.iter_timeline` and `client.audit.iter` take
`allow_partial=True` to yield what there is and end without an error. A `list` method
returns the page as the API sends it, with these keys in it, and checks nothing.

`client.audit.iter(...)` reads the audit log to its end in this way. The server looks at
a limited number of waiting events in one read, so a page can hold no event and still
have a `next`. An empty `items` from `client.audit.list(...)` says that the log has no
such event only when `truncated` is false.

`client.entities.search(...)` is such a list. It takes `kind`, `q`, `sort` (`events`,
`alerts` or `risk`), `min_risk`, `limit` and `cursor`, and `client.entities.iter(...)`
follows the pages. `client.entities.kinds()` lists the kinds the server knows. Each item
has `risk` when the key may read alerts: a score from 0 to 100, a level and the reasons.
The list marks itself `partial` when entities can be missing from it or its figures
were made from part of the data, and `capped` and `notes` say what was cut.
`client.entities.iter(...)` raises for such a list; shorten the time range, type a search
text, or pass `allow_partial=True`. `client.entities.iter_timeline(kind, value)` yields
an entity's events and raises in the same way when the read stopped at the scan limit.

```python
from trailgrep.sdk import Client

client = Client()
for entity in client.entities.iter(kind="user", sort="risk", min_risk=50, limit=20):
    print(entity["value"], entity["risk"]["score"], entity["risk"]["level"])
```

## Data lifecycle

The methods behind `trailgrep index retention`, `hold`, `release` and `delete-events` are
on `client.indexes`, and the ingest budget is on `client.usage`.

```python
from trailgrep.sdk import Client

client = Client()

# Keep the events of an index for a year. A shorter period removes events, so the
# server asks for the name of the index in `confirm`.
client.indexes.update("cloudtrail", retention_days=365)

# Legal hold: nothing is removed or deleted until it is released.
client.indexes.place_legal_hold("cloudtrail", "Preserve for matter M-42", reference="M-42")
client.indexes.release_legal_hold("cloudtrail", "Matter M-42 closed")

# Delete matching events in two steps: count first, then confirm that count.
preview = client.indexes.delete_events("cloudtrail", "userIdentity.userName=carol",
                                       start="-30d")
if preview["count"]:
    client.indexes.delete_events(
        "cloudtrail", "userIdentity.userName=carol", start=preview["start"],
        end=preview["end"], reason="Erasure request ER-7", dry_run=False,
        confirm=preview["count"])

# The ingest budget of a calendar month.
client.usage.set_budget(monthly_gb=300, on_exceed="notify")
print(client.usage.budget()["state"])
```

`delete_events` is a dry run unless you pass `dry_run=False`. The second call sends the
range of the preview and its count; the server refuses when a different number of events
matches by then. [Data lifecycle](../admin/data-lifecycle.md) explains what each call
does to the data.

## Errors

A call that the server refuses raises `ApiError`. So does a server that cannot be
reached. It is the only exception type the SDK raises for a failed call.

| Attribute | Meaning |
|---|---|
| `status` | The HTTP status, or 0 when no response arrived or it broke off part way |
| `code` | The error code of the API, for example `invalid_query`, `not_found` or `forbidden` |
| `message` | One sentence that says what went wrong. `str(err)` is the same text |
| `details` | Every other field of the error, for example `position`, `field` or `needs`. They are also attributes: `err.position` |
| `method`, `path` | The request that failed |

```python
from trailgrep.sdk import ApiError, Client

client = Client()
try:
    client.rules.promote("aws.console-password-guessing")
except ApiError as err:
    if err.status == 404:
        print("no such rule")
    elif err.status == 403:
        print("this key may not promote rules:", err.message)
    else:
        raise
```

The SDK does not retry. A request that fails is reported once, and your code decides
what to do.

## Transports

A transport is how requests reach the API. It is a callable:

```python
def transport(method, path, query, body, headers):
    """Return (status, response headers, body as bytes)."""
    return 200, {"content-type": "application/json"}, b"{}"
```

Three are useful.

- **HTTP.** The default. `Client(base_url, api_key)` builds a `UrllibTransport`.
- **In one process.** `LocalTransport(app)` hands each request to the router of an app in
  the same process, as a system administrator, with no server and no socket. The `trailgrep`
  command uses it when you give no `--api-url`. `LocalTransport(app, authenticate=True)`
  checks the key or the session of each request as a server would, which is what a test
  of sign-in needs.
- **Your own.** A test passes a function and checks what the client sends. See
  [the last worked example](examples.md).

```python
from trailgrep.sdk import Client, LocalTransport
from trailgrep.server import App
from trailgrep.server.config import load_config

config = load_config({}, None, {"data_dir": "./trailgrep-data", "scheduler": False})
app = App(config)
try:
    client = Client(transport=LocalTransport(app))
    print(client.status()["status"])
finally:
    app.close()
```

> **Warning** `LocalTransport` skips authentication on purpose: whoever can open the
> data directory already holds the data. Do not expose a process that uses it to people
> who should not have administrator rights.

## Notebooks

The `notebooks/` folder of the repository holds three Jupyter notebooks that use only
the SDK and the standard library.

| Notebook | What it shows |
|---|---|
| `01-first-search.ipynb` | Connect, see what is stored, run a query, count and group, find the fields worth searching, read an error, and page through a large result |
| `02-cloudtrail-threat-hunt.ipynb` | A hunt through CloudTrail in eight steps: failed console sign-ins by address, whether the address got in, everything it did, persistence, denied calls, keeping the evidence, and a summary |
| `03-detection-backtest.ipynb` | Turn the hunt into a detection rule: validate it, run its inline tests, backtest it over stored events, tune it and compare, and save it as a staging rule |

Set `TRAILGREP_API_URL` and `TRAILGREP_API_KEY`, open a notebook in Jupyter, and run it from
top to bottom. The notebooks are generated from `notebooks/build.py`, which keeps them
reviewable as plain Python:

```bash
python3 notebooks/build.py
python3 notebooks/build.py --check
```

> **Note** A test compiles every code cell and runs each notebook against invented
> CloudTrail events with a stand-in for the search engine. The notebooks were not opened
> in Jupyter while writing this page, and Jupyter is not a dependency of Trailgrep.

## Related

- [Worked examples](examples.md).
- [The command line](../cli/index.md) does the same jobs from a terminal.
- [Query syntax](../query/index.md).
