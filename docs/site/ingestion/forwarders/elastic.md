---
title: Elasticsearch-compatible
description: Point Filebeat, Logstash, Fluent Bit or Vector at Trailgrep as if it were Elasticsearch. Takes bulk index and create requests.
order: 64
---

# Elasticsearch-compatible

Some tools can only send to Elasticsearch. For them Trailgrep answers the part of the
Elasticsearch API that sending needs: the bulk endpoint, and the few questions a client
asks before it uses it.

```text
/v1/collect/elastic/{receiver_id}
```

That is the address to give the tool where it asks for an Elasticsearch host.
`{receiver_id}` is the `receiver.id` of a [push connection](../http-push.md), and the
token is that connection's token. Create the connection with the source type
`custom:json`.

It is a way in and nothing more. Nothing can be searched, changed or deleted through
it.

## The shortest example

```bash
printf '%s\n' '{"index":{"_index":"logs"}}' \
    '{"message":"hello from curl","user":"alice"}' \
  | curl -sS -X POST 'https://<host>/v1/collect/elastic/<receiver_id>/_bulk' \
      -H 'Authorization: Bearer <token>' \
      -H 'Content-Type: application/x-ndjson' \
      --data-binary @-
```

```json
{"took":3,"errors":false,"items":[{"index":{"_index":"logs","_id":"eafd8853d218-0","_version":1,"result":"created","_shards":{"total":1,"successful":1,"failed":0},"_seq_no":0,"_primary_term":1,"status":201}}]}
```

The event:

```json
{
  "message": "hello from curl",
  "user": "alice",
  "elastic": {"index": "logs"}
}
```

The request was sent to the server code in a test harness, not over a network.

## Settings to paste

Filebeat, and the other Beats:

```yaml
output.elasticsearch:
  hosts: ["https://<host>:443"]
  path: "/v1/collect/elastic/<receiver_id>"
  api_key: "trailgrep:<token>"

setup.template.enabled: false
setup.ilm.enabled: false
```

The two `setup` lines stop the Beat from loading an index template and a lifecycle
policy. `api_key` is `<any id>:<token>`; the Beat encodes it.

Logstash:

```text
output {
  elasticsearch {
    hosts => ["https://<host>/v1/collect/elastic/<receiver_id>"]
    user => "trailgrep"
    password => "<token>"
    data_stream => "false"
    manage_template => false
    ilm_enabled => false
  }
}
```

Fluent Bit:

```ini
[OUTPUT]
    Name               es
    Match              *
    Host               <host>
    Port               443
    Path               /v1/collect/elastic/<receiver_id>
    HTTP_User          trailgrep
    HTTP_Passwd        <token>
    Index              logs
    Suppress_Type_Name On
    Compress           gzip
    Tls                On
```

Vector:

```toml
[sinks.trailgrep_es]
type = "elasticsearch"
inputs = ["<your source or transform>"]
endpoints = ["https://<host>/v1/collect/elastic/<receiver_id>"]
mode = "bulk"
compression = "gzip"
bulk.index = "logs"
auth.strategy = "basic"
auth.user = "trailgrep"
auth.password = "<token>"
```

## The index name

A bulk request names an index for every document. Here that name does **not** choose
where the event goes: the connection does, like for every other way in. The name is
kept on the event as `elastic.index`, so you can still search and route by it. An `_id`
the client sent is kept as `elastic.id`. A document that already has an `elastic` object
keeps its own values.

The document's own fields are the event. `@timestamp` is read as the event's time.

## The token

| Header | What the token is |
|---|---|
| `Authorization: ApiKey <base64 of id:key>` | The key. The id may be anything |
| Basic authentication | The password. The user name may be anything |
| `Authorization: Bearer <token>` | The token itself |

Every call needs it, the questions before sending included.

## What is answered

| Call | Answer |
|---|---|
| `POST /_bulk`, `POST /{index}/_bulk` (and `PUT`) | Stores the documents of `index` and `create` actions. gzip is accepted |
| `GET /` and `HEAD /` | Name, version and tagline, as Elasticsearch gives them |
| `GET /_cluster/health` | `green` |
| `GET /_license` | An active basic license |
| `GET /_xpack` | Says that index lifecycle management is not available |
| Reads of templates, lifecycle policies, data streams, aliases and pipelines | 200 with `{}` |
| Writes to the same | `{"acknowledged": true}`, and nothing changes |
| Any other read | 404 with a message that says what the endpoint is for |
| Any other write | 400 with the same message |

Every answer carries the header `X-Elastic-Product: Elasticsearch`, which newer clients
require.

## Answers to a bulk request

The answer has Elasticsearch's shape: `took`, `errors` and one entry in `items` per
action, in order. A bulk request is answered with 200 even when single documents
failed; look at `errors` and at each item's `status`.

| Item `status` | When |
|---|---|
| 201 | The document was stored |
| 400 | The action is `update` or `delete`; the document is not a JSON object, is empty, or is larger than 1 MB. `error.reason` says which. A document [nested too deep](../formats.md) is reported as one that is not valid JSON |

Clients drop a document that got a 400 and do not send it again, which is what you want
for a document that can never be accepted.

The whole request is refused when it is not bulk syntax (400), has no usable token
(401), holds more than 50,000 actions or more than 32 MB after decompression (413), or
when the connection is paused or storage cannot take the events (503 with
`Retry-After`; clients send the request again). These errors have Elasticsearch's error
shape too, with the sentence that says what to change in `error.reason`.

Two answers come from the server before this endpoint sees the request, and have the
API's own error body: 413 for a body over the server's size limit, and 429 with
`Retry-After` for a sender over the request rate limit.

## What each client checks

Read from the source code of each client in December 2026:

| Client | Before it sends | In the bulk answer |
|---|---|---|
| Beats | `GET /` for the version, `GET /_license` for an active license | HTTP 200, then each item's `status` |
| Logstash | `HEAD /`, then `GET /` for a version of 7.0 or later and the product header, then `GET /_license` | Each item's `status`: 400 is dropped, 429 and 503 are sent again |
| Fluent Bit | Nothing | HTTP 200 or 201, then the text `"errors":false` |
| Vector | `GET /` for the version, `GET /_cluster/health` | The text `"errors":true` |

The version this endpoint reports is 8.19.0. Because of it clients send no document
types, which were removed in Elasticsearch 8.

## What is not there

- No search, no reading documents back, no index management.
- No `update` and no `delete` actions, and no single-document endpoints
  (`/{index}/_doc`). Use `_bulk`.
- No ingest pipelines. A `pipeline` parameter is ignored.

## What was tested

The bulk syntax, the answers and the calls in the table above are tested with requests
built by hand to look like the ones each client sends. None of this was run against
Filebeat, Logstash, Fluent Bit or Vector; the settings above were written from their
documentation and source.
