---
title: "Intake"
description: "Endpoints of the intake route module."
order: 33
---

# Intake

This page lists the 18 endpoints that `trailgrep/api/routes/intake.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

[Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/intake/endpoints` | `connections:read` | List the ways to send logs in, with settings to paste into each forwarder. |
| `GET` | `/v1/intake/listeners` | `connections:read` | List the syslog listeners with their status and counters. |
| `POST` | `/v1/intake/listeners` | `connections:write` | Create a syslog listener bound to the receiver of a push connection. |
| `GET` | `/v1/intake/listeners/{id}` | `connections:read` | Read one syslog listener: its settings, status and counters. |
| `PUT` | `/v1/intake/listeners/{id}` | `connections:write` | Replace a syslog listener's settings. |
| `DELETE` | `/v1/intake/listeners/{id}` | `connections:write` | Delete a syslog listener and close its socket. |
| `POST` | `/v1/collect/otlp/{receiver_id}/v1/logs` | The receiver's own token | Receive OTLP/HTTP logs as protobuf or JSON. |
| `POST` | `/v1/collect/otlp/v1/logs` | The receiver's own token | Receive OTLP/HTTP logs as protobuf or JSON. |
| `GET` | `/v1/collect/elastic/{receiver_id}` | The receiver's own token | Answer an Elasticsearch client's first question: the name and version. |
| `GET` | `/v1/collect/elastic/{receiver_id}/_cluster/health` | The receiver's own token | Answer an Elasticsearch client's cluster health check. |
| `POST` | `/v1/collect/elastic/{receiver_id}/_bulk` | The receiver's own token | Receive an Elasticsearch bulk request. |
| `POST` | `/v1/collect/elastic/{receiver_id}/{index}/_bulk` | The receiver's own token | Receive an Elasticsearch bulk request. |
| `PUT` | `/v1/collect/elastic/{receiver_id}/_bulk` | The receiver's own token | Receive an Elasticsearch bulk request. |
| `PUT` | `/v1/collect/elastic/{receiver_id}/{index}/_bulk` | The receiver's own token | Receive an Elasticsearch bulk request. |
| `GET` | `/v1/collect/elastic/{receiver_id}/{rest:path}` | The receiver's own token | Answer the calls Elasticsearch clients make while they set up (license, templates, lifecycle policies). |
| `POST` | `/v1/collect/elastic/{receiver_id}/{rest:path}` | The receiver's own token | Answer the calls Elasticsearch clients make while they set up (license, templates, lifecycle policies). |
| `PUT` | `/v1/collect/elastic/{receiver_id}/{rest:path}` | The receiver's own token | Answer the calls Elasticsearch clients make while they set up (license, templates, lifecycle policies). |
| `DELETE` | `/v1/collect/elastic/{receiver_id}/{rest:path}` | The receiver's own token | Answer the calls Elasticsearch clients make while they set up (license, templates, lifecycle policies). |

## GET /v1/intake/endpoints

List the ways to send logs in, with settings to paste into each forwarder. `?receiver_id=` fills a receiver into the URLs and `?listener_id=` a syslog listener's port and protocol; the token is always a placeholder.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `receiver_id` | query | text | Optional |
| `listener_id` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/intake/endpoints" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/intake/listeners

List the syslog listeners with their status and counters.

- Permission: `connections:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/intake/listeners" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/intake/listeners

Create a syslog listener bound to the receiver of a push connection. Answers 409 when the port is taken.

- Permission: `connections:write`.
- Audit action: `intake_listener.create`.

The handler passes the whole body to the service.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/intake/listeners" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/intake/listeners/{id}

Read one syslog listener: its settings, status and counters.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/intake/listeners/id_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/intake/listeners/{id}

Replace a syslog listener's settings. Disabling it closes its socket.

- Permission: `connections:write`.
- Audit action: `intake_listener.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/intake/listeners/id_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/intake/listeners/{id}

Delete a syslog listener and close its socket.

- Permission: `connections:write`.
- Audit action: `intake_listener.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/intake/listeners/id_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/collect/otlp/{receiver_id}/v1/logs

Receive OTLP/HTTP logs as protobuf or JSON. Answers in the request's encoding: an ExportLogsServiceResponse, with a partial success when records were rejected.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `receiver_id` | path | text | Required. For example `example` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/collect/otlp/example/v1/logs" \
  -H "Authorization: Bearer $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/collect/otlp/v1/logs

Receive OTLP/HTTP logs as protobuf or JSON. Answers in the request's encoding: an ExportLogsServiceResponse, with a partial success when records were rejected.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

The handler passes the whole body to the service.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/collect/otlp/v1/logs" \
  -H "Authorization: Bearer $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/collect/elastic/{receiver_id}

Answer an Elasticsearch client's first question: the name and version.

- Permission: The receiver's own token.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `receiver_id` | path | text | Required. For example `example` |

```bash
curl \
  "http://127.0.0.1:8280/v1/collect/elastic/example"
```

## GET /v1/collect/elastic/{receiver_id}/_cluster/health

Answer an Elasticsearch client's cluster health check.

- Permission: The receiver's own token.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `receiver_id` | path | text | Required. For example `example` |

```bash
curl \
  "http://127.0.0.1:8280/v1/collect/elastic/example/_cluster/health"
```

## POST /v1/collect/elastic/{receiver_id}/_bulk

Receive an Elasticsearch bulk request. Index and create actions are stored; every action gets its own status in the answer.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `receiver_id` | path | text | Required. For example `example` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/collect/elastic/example/_bulk" \
  -H "Authorization: Bearer $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/collect/elastic/{receiver_id}/{index}/_bulk

Receive an Elasticsearch bulk request. Index and create actions are stored; every action gets its own status in the answer.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `receiver_id` | path | text | Required. For example `example` |
| `index` | path | text | Required. For example `example` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/collect/elastic/example/example/_bulk" \
  -H "Authorization: Bearer $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## PUT /v1/collect/elastic/{receiver_id}/_bulk

Receive an Elasticsearch bulk request. Index and create actions are stored; every action gets its own status in the answer.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `receiver_id` | path | text | Required. For example `example` |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/collect/elastic/example/_bulk" \
  -H "Authorization: Bearer $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## PUT /v1/collect/elastic/{receiver_id}/{index}/_bulk

Receive an Elasticsearch bulk request. Index and create actions are stored; every action gets its own status in the answer.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `receiver_id` | path | text | Required. For example `example` |
| `index` | path | text | Required. For example `example` |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/collect/elastic/example/example/_bulk" \
  -H "Authorization: Bearer $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/collect/elastic/{receiver_id}/{rest:path}

Answer the calls Elasticsearch clients make while they set up (license, templates, lifecycle policies). Nothing is stored.

- Permission: The receiver's own token.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `receiver_id` | path | text | Required. For example `example` |
| `rest` | path | text | Required. For example `example` |

```bash
curl \
  "http://127.0.0.1:8280/v1/collect/elastic/example/example"
```

## POST /v1/collect/elastic/{receiver_id}/{rest:path}

Answer the calls Elasticsearch clients make while they set up (license, templates, lifecycle policies). Nothing is stored.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `receiver_id` | path | text | Required. For example `example` |
| `rest` | path | text | Required. For example `example` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/collect/elastic/example/example" \
  -H "Authorization: Bearer $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## PUT /v1/collect/elastic/{receiver_id}/{rest:path}

Answer the calls Elasticsearch clients make while they set up (license, templates, lifecycle policies). Nothing is stored.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `receiver_id` | path | text | Required. For example `example` |
| `rest` | path | text | Required. For example `example` |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/collect/elastic/example/example" \
  -H "Authorization: Bearer $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/collect/elastic/{receiver_id}/{rest:path}

Answer the calls Elasticsearch clients make while they set up (license, templates, lifecycle policies). Nothing is stored.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `receiver_id` | path | text | Required. For example `example` |
| `rest` | path | text | Required. For example `example` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/collect/elastic/example/example" \
  -H "Authorization: Bearer $RECEIVER_TOKEN"
```
