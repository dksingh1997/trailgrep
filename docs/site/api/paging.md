---
title: Paging
description: Read a list from the Trailgrep API page by page with limit and cursor, and write a loop that reads all of it.
order: 30
---

# Paging

A list endpoint returns one page at a time. You say how many items you want with
`limit` and ask for the page after the last one with the `next` value of the answer.
This page describes the shape every list shares and the few endpoints that differ.

## The shortest example

```bash
curl "http://127.0.0.1:8280/v1/alerts?limit=2" -H "Authorization: Bearer $API_KEY"
```

The server code held three alerts. The answer had two of them and a cursor (the items
are left out here):

```json
{
  "items": ["..."],
  "next": "eyJrIjoiYWxlcnRzIiwibyI6ImRlc2MiLCJzIjoyLCJmIjoiNDQxMzZmYTM1NWIzIn0",
  "total": 3
}
```

Send the cursor back to get the following page:

```bash
curl "http://127.0.0.1:8280/v1/alerts?limit=2&cursor=eyJrIjoiYWxlcnRzIiwibyI6ImRlc2MiLCJzIjoyLCJmIjoiNDQxMzZmYTM1NWIzIn0" \
  -H "Authorization: Bearer $API_KEY"
```

That answer had the third alert and `"next": null`. A `next` of null means that you
have read everything.

## The shape of a list

| Key | Meaning |
|---|---|
| `items` | The records of this page |
| `next` | The cursor for the following page, or null on the last page |
| `total` | How many records match in all. Not every list has it |

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `limit` | 50 | Items in a page. A value above the maximum, 500 on most lists, is lowered to the maximum without an error. A value below 1 is refused |
| `cursor` | none | The `next` value of the previous answer. Leave it out for the first page |

```json
{
  "error": {
    "code": "invalid_request",
    "message": "`limit` must be at least 1.",
    "field": "limit"
  }
}
```

## Rules for cursors

- **A cursor is opaque.** Its content differs between endpoints and can change between
  versions. Do not build one and do not read one.
- **Keep the filters the same.** A cursor belongs to the list it came from: the same
  endpoint, the same filters and the same order. Sent with other filters, or damaged,
  it is refused:

```json
{
  "error": {
    "code": "invalid_resource",
    "message": "cursor is not valid",
    "field": "cursor"
  }
}
```

- **Start again when a cursor is refused.** Call without `cursor` and read from the
  first page.
- **Do not store a cursor for later.** Use it to finish one pass over a list.

Most lists are ordered newest first. Records created while you read can therefore
appear on the first page and not on the page you are reading; you will not see a
record twice on the lists that page by a position in the order (alerts, cases, the
audit log). Lists that page by a count, such as rules, can repeat or skip an item when
records are added or removed during the pass. Rules change rarely; read that list
again if exactness matters.

Alerts and cases page by a position with every filter and for every caller: with
`tag` or `sla`, and when your role limits the data you may read. A record that leaves
the list while you read it (an alert you acknowledged in a list of open alerts, a case
that was deleted) moves no other record, so a pass that follows `next` to the end has
seen every record that stayed, once.

## Read a whole list

```python
import json
import urllib.request


def read_all(base, path, key, params=""):
    """Yield every item of a list endpoint."""
    cursor = None
    while True:
        url = "%s%s?limit=500%s" % (base, path, params)
        if cursor:
            url += "&cursor=" + cursor
        request = urllib.request.Request(url, headers={"Authorization": "Bearer " + key})
        with urllib.request.urlopen(request) as response:
            page = json.load(response)
        for item in page["items"]:
            yield item
        cursor = page.get("next")
        if not cursor:
            return
```

> **Note** This function was not run against a listening server. It follows the
> answers shown above, which are real.

## Endpoints that differ

| Endpoint | Difference |
|---|---|
| `GET /v1/dashboards`, `GET /v1/saved-queries`, `GET /v1/reports`, `GET /v1/playbooks` | Also take `offset`, a count of items to skip. `next` is the following offset |
| `GET /v1/query/jobs/{id}` | Pages the rows of a finished job with `offset` and `limit`; the default page is 100 rows and the maximum 10,000 |
| `GET /v1/audit` | Pages with `cursor`. The answer also carries `truncated`, `sources` and `note`, which say where the events were read from. Read until `truncated` is false: a page can hold no event and still have a `next` |
| `GET /v1/cases`, for a caller whose role limits the data | Cases are checked one by one, and one call reads up to 5,000 of them to fill its page (`TRAILGREP_CASES_SCOPE_SCAN`, from 100 to 1,000,000). A page can then hold fewer cases than `limit`, or none, and still have a `next`: read until `next` is null. `total` counts the cases you may see among the newest 5,000 that match; when more match, the answer also carries `"partial": true` and a `note` |
| `GET /v1/playbook-runs` and `GET /v1/playbooks/{id}/runs`, for a caller whose role limits the data | Runs are checked one by one, and one call reads up to 5,000 of them to fill its page (`TRAILGREP_PLAYBOOK_RUNS_SCOPE_SCAN`, from 100 to 1,000,000). A page can then hold fewer runs than `limit`, or none, and still have a `next`: read until `next` is null. `total` counts the runs you may see among the newest 5,000 that match; when more match, the answer also carries `"partial": true` and a `note` |
| `POST /v1/query` | Not paged. A query returns up to its `limit`; for more rows, start a job or export. See [Query and analysis](../query/index.md) |
| `GET /v1/dashboards/builtin`, `GET /v1/rule-packs`, `GET /v1/health/sources` | Return everything in one answer with `"next": null` |

The [reference](reference/index.md) lists the query parameters of every endpoint.

## Limits

- There is no way to ask for a page by number, except on the endpoints that take
  `offset`.
- `total` is counted for each call. On a very long list, do not call only to read it.
- The order of a list is fixed for most endpoints. Only the lists that take `sort`
  can be ordered differently.
- A list returns whole records. There is no parameter that selects fields.
