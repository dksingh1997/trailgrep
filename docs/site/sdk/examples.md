---
title: SDK worked examples
description: Copy working Python for the common jobs - run a query, page through a large result, ship and backtest a detection rule, work alerts, keep a lookup table up to date, check past data against every rule, and preview a deletion.
order: 20
---

# SDK worked examples

Each example on this page is a complete piece of Python that uses only `trailgrep.sdk` and
the standard library. They build on each other from top to bottom: the first one makes
the `client` that the others use.

> **Note** A test runs every example on this page, in order, and compares what it prints
> with the output shown. The test runs them in one process against a data directory
> with 26 invented CloudTrail events and a stand-in for the search engine, and it plays
> the detection scheduler between the examples. The examples were not run over HTTP
> against a server, and the `tgk_your_key` key is a placeholder.

## Connect

```python
from trailgrep.sdk import ApiError, Client

client = Client("https://trailgrep.example.com", api_key="tgk_your_key")
print(client.status()["status"])
```

```text
ok
```

Leave both arguments out to read `TRAILGREP_API_URL` and `TRAILGREP_API_KEY` from the
environment.

## Run a query and read a table

`client.query` runs a query and returns its rows as a list of dictionaries. For a query
that ends in a table, `columns` holds the column names in order.

```python
rows = client.query(
    "@index=cloudtrail eventName=ConsoleLogin "
    "| stats count() as attempts by sourceIPAddress "
    "| sort -attempts",
    start="-12h")

for row in rows:
    print(row["sourceIPAddress"], row["attempts"])
print(rows.columns)
print(rows.meta["matched"], "events matched")
```

```text
203.0.113.50 5
198.51.100.9 2
198.51.100.7 1
['sourceIPAddress', 'attempts']
8 events matched
```

## Read events

A query without a table stage returns events. Each row is one event, with nested fields
as nested dictionaries.

```python
events = client.query("@index=cloudtrail errorCode=AccessDenied", start="-12h", limit=2)

print(events.is_table)
for event in events:
    print(event["_time"], event["eventName"], event["userIdentity"]["userName"])
```

```text
False
2026-12-24T07:06:00Z GetSecretValue bob
2026-12-24T07:05:00Z StopLogging bob
```

## Page through a large result

`query_iter` runs the query as a background job and yields rows one page at a time, so a
result of millions of rows never sits in memory at once. Here it writes a CSV file with
the standard library.

```python
import csv
import os
import tempfile

path = os.path.join(tempfile.gettempdir(), "console-logins.csv")
written = 0
with open(path, "w", newline="") as handle:
    writer = csv.writer(handle)
    writer.writerow(["time", "address", "user", "outcome"])
    for event in client.query_iter("@index=cloudtrail eventName=ConsoleLogin", start="-12h"):
        writer.writerow([event["_time"], event["sourceIPAddress"],
                         event["userIdentity"]["userName"],
                         event["responseElements"]["ConsoleLogin"]])
        written += 1

print(written, "rows written")
with open(path) as handle:
    print(handle.readline().strip())
    print(handle.readline().strip())
```

```text
8 rows written
time,address,user,outcome
2026-12-24T07:00:00Z,203.0.113.50,bob,Success
```

## Handle errors

Every refused call raises `ApiError`. It carries the HTTP status, the error code of the
API, the message, and any extra fields of the error as attributes.

```python
try:
    client.query("@index=cloudtrail | nosuchstage")
except ApiError as err:
    print(err.status, err.code)
    print(err.position)
    print(str(err)[:40])

try:
    client.indexes.get("no-such-index")
except ApiError as err:
    print(err.status, err.code, err.method, err.path)
```

```text
400 invalid_query
20
unknown stage `nosuchstage`; the stages 
404 not_found GET /v1/indexes/no-such-index
```

## Check a detection rule before you save it

A rule is YAML text. `rules.validate` checks it, and `rules.test` runs its inline tests,
both without saving anything.

```python
RULE = """
id: aws.repeated-access-denied
name: Repeated access denied for one user
description: One IAM user is denied three times or more in a day.
severity: medium
status: staging
query: >-
  @index=cloudtrail errorCode=AccessDenied
  | stats count() as denied by userIdentity.userName
  | where denied >= 3
window: 24h
every: 1h
tags: [attack.t1087]
tests:
  - name: three denials for one user raise an alert
    now: "2026-12-24T10:00:00Z"
    events:
      - {_time: "2026-12-24T09:10:00Z", errorCode: AccessDenied, userIdentity: {userName: bob}}
      - {_time: "2026-12-24T09:20:00Z", errorCode: AccessDenied, userIdentity: {userName: bob}}
      - {_time: "2026-12-24T09:30:00Z", errorCode: AccessDenied, userIdentity: {userName: bob}}
    expect: {alerts: 1}
  - name: one denial raises nothing
    now: "2026-12-24T10:00:00Z"
    events:
      - {_time: "2026-12-24T09:10:00Z", errorCode: AccessDenied, userIdentity: {userName: carol}}
    expect: {alerts: 0}
"""

checked = client.rules.validate(RULE)
print("valid:", checked["valid"])

tested = client.rules.test(RULE)
for test in tested["tests"]:
    print("PASS" if test["passed"] else "FAIL", test["name"])
```

```text
valid: True
PASS three denials for one user raise an alert
PASS one denial raises nothing
```

## Backtest, save and enable a rule

`rules.backtest` runs a rule over history without raising anything. Pass `rule=` to try
text that is not saved yet.

```python
report = client.rules.backtest("aws.repeated-access-denied", start="-24h", end="now",
                               rule=RULE)
print("would raise", report["would_raise"], "alert(s) from",
      report["events_scanned"], "events")

saved = client.rules.create(RULE)
print(saved["id"], saved["status"])

active = client.rules.promote("aws.repeated-access-denied")
print(active["status"])
```

```text
would raise 1 alert(s) from 3 events
aws.repeated-access-denied staging
active
```

A rule in `staging` records what it finds and raises no alerts. `promote` makes it
active; the server refuses when an inline test of the rule fails.

## Work the alerts

After the scheduler has run the rule, the alert is there. `alerts.iter` follows the
pages of the list for you.

```python
for alert in client.alerts.iter(status="open", severity="medium"):
    print(alert["rule_id"], "-", alert["title"])
    detail = client.alerts.get(alert["id"])
    print(len(detail["sample_events"]), "sample events")
    client.alerts.acknowledge(alert["id"], note="Looking at bob's session.")

print([alert["status"] for alert in client.alerts.iter(rule_id="aws.repeated-access-denied")])
```

```text
aws.repeated-access-denied - Repeated access denied for one user
3 sample events
['acknowledged']
```

## Keep a lookup table up to date

`lookups.put` creates a table or replaces its content. Send rows as a list of
dictionaries, or the text of a CSV file as `data`. The first column is the key unless
you name another.

```python
table = client.lookups.put("vips", rows=[
    {"user": "alice", "team": "finance"},
    {"user": "bob", "team": "platform"},
    {"user": "carol", "team": "legal"},
], description="People whose accounts get extra attention")
print(table["name"], table["rows"], "rows, version", table["version"])

rows = client.query(
    "@index=cloudtrail eventName=ConsoleLogin "
    "| lookup vips user as userIdentity.userName output team "
    "| stats count() as logins by team",
    start="-12h")
for row in rows:
    print(row["team"], row["logins"])
```

```text
vips 3 rows, version 1
finance 1
legal 2
platform 5
```

## Check past data against every rule

`rules.backtest_all` runs the backtest of many rules over one range and says which of
them would have fired. With no selection it checks every active rule. Nothing is written
unless you pass `open_alerts=True`.

```python
check = client.rules.backtest_all(start="-24h")
print(check["state"], "-", check["summary"]["rules_run"], "rule(s) checked,",
      check["summary"]["rules_fired"], "would have fired")
for row in check["rules"]:
    print(row["rule_id"], row["would_raise"])
```

```text
done - 1 rule(s) checked, 1 would have fired
aws.repeated-access-denied 1
```

Select rules with `rule_ids`, `pack_ids`, `source_types` or `severity`. A check that
takes longer than `wait_seconds` comes back with `state` `running` and an `id`; read it
later with `rules.backtest_job(id)`.

## Preview a deletion and place a legal hold

`indexes.delete_events` is a dry run unless you say otherwise: it counts the events that
match a filter and deletes nothing. A legal hold blocks every deletion until it is
released.

```python
preview = client.indexes.delete_events("cloudtrail", "userIdentity.userName=carol",
                                       start="-12h")
print(preview["count"], "events would be deleted")

held = client.indexes.place_legal_hold("cloudtrail", "Preserve for matter M-42",
                                       reference="M-42")
print(held["legal_hold"]["on"], held["legal_hold"]["reference"])
try:
    client.indexes.delete_events("cloudtrail", "userIdentity.userName=carol", start="-12h")
except ApiError as err:
    print(err.status, err.code)

released = client.indexes.release_legal_hold("cloudtrail", "Matter M-42 closed")
print(released["legal_hold"]["on"])
```

```text
4 events would be deleted
True M-42
409 legal_hold
False
```

To delete, call it again with `dry_run=False`, a `reason`, the `start` and `end` of the
preview, and `confirm=preview["count"]`. The [SDK overview](index.md) shows the call.

## Test your own code without a server

`Client` takes a `transport`: any callable that receives the method, the path, the query
parameters, the JSON body and the headers, and returns the status, the response headers
and the body as bytes. A test passes its own and no socket is opened.

```python
import json


def fake_transport(method, path, query, body, headers):
    assert (method, path) == ("GET", "/v1/alerts")
    page = {"items": [{"id": "alr_1", "title": "Example alert"}], "next": None}
    return 200, {"content-type": "application/json"}, json.dumps(page).encode("utf-8")


offline = Client(transport=fake_transport, api_key="tgk_test")
print([alert["title"] for alert in offline.alerts.iter(status="open")])
```

```text
['Example alert']
```

## Related

- [The SDK overview](index.md) lists the groups of methods and the notebooks.
- [Query syntax](../query/index.md).
- [Writing rules](../detections/writing-rules.md).
