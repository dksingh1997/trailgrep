---
title: "Auth0 logs"
description: "Connect Auth0 logs to Trailgrep as source type auth0:logs, check a sample event and its normalized fields, and start from three example queries."
order: 20
---

# Auth0 logs

Auth0 tenant log events from a log stream (`auth0:logs`).

Events of this source type are stored with `_type` set to `auth0:logs`. It is listed under Identity in the [source catalog](index.md).

## How logs arrive

- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `data.date` and `date` that holds a time.

## Set up

1. In the Auth0 dashboard open **Monitoring > Streams** and create a stream of type
   **Custom Webhook**.
2. In Trailgrep create a push receiver of type `auth0:logs` and copy its URL and token.
3. In the stream settings paste the receiver URL as the payload URL, put
   `Bearer <token>` in the authorization token field, and choose the content format
   **JSON Lines**.
4. Leave the event filter empty to send everything, or pick categories if you want to
   reduce volume.
5. Save, then use Auth0's **Health** tab for the stream to confirm deliveries succeed.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "log_id": "90020261220102400111222333444555666777888999000111",
  "data": {
    "date": "2026-12-20T10:24:00.118Z",
    "type": "s",
    "description": "",
    "connection": "Username-Password-Authentication",
    "connection_id": "con_ExAmPlE0000001",
    "client_id": "ExampleClientId0000000000000001",
    "client_name": "Example Customer Portal",
    "ip": "198.51.100.24",
    "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "details": {
      "prompts": [],
      "completedAt": 1797764640118,
      "elapsedTime": null
    },
    "hostname": "example-tenant.eu.auth0.com",
    "user_id": "auth0|64a0b1c2d3e4f5a6b7c8d9e0",
    "user_name": "alice@example.com",
    "strategy": "auth0",
    "strategy_type": "database",
    "location_info": {
      "country_code": "IE",
      "city_name": "Dublin",
      "time_zone": "Europe/Dublin",
      "continent_code": "EU"
    },
    "log_id": "90020261220102400111222333444555666777888999000111",
    "tenant_name": "example-tenant"
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.message` | `Wrong email or password.`, `User (bob@example.com) attempted to login too many times....` |
| `ecs.event.action` | `s`, `fp`, `limit_wc` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `auth0` |
| `ecs.resource.name` | `Example Customer Portal` |
| `ecs.resource.type` | `application` |
| `ecs.source.geo.country_iso_code` | `IE`, `NL` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com` |
| `ecs.user.id` | `auth0\|64a0b1c2d3e4f5a6b7c8d9e0`, `auth0\|64a0b1c2d3e4f5a6b7c8d9e1` |
| `ecs.user.name` | `alice@example.com`, `bob@example.com` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebK...`, `python-requests/2.31.0` |

## Example queries

Count `limit_wc` events by `data.ip`.

```query
_type=auth0:logs data.type=limit_wc | stats count() by data.ip
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=auth0:logs ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=auth0:logs ecs.user.name="bob@example.com" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
