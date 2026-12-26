---
title: "Okta System Log"
description: "Connect Okta System Log to Trailgrep as source type okta:system, check a sample event and its normalized fields, and start from three example queries."
order: 20
---

# Okta System Log

Okta System Log events (`okta:system`).

Events of this source type are stored with `_type` set to `okta:system`. It is listed under Identity in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `published`.

## Set up

1. Sign in to the Okta admin console as a super admin or a read-only admin. The System
   Log can be read with the read-only admin role, so prefer a dedicated service user
   that holds only that role.
2. Go to **Security > API > Tokens** and create a token. Copy it once; Okta does not
   show it again. The token inherits the permissions of the user who created it.
3. In Trailgrep add a pull source of type `okta:system`. Enter the Okta domain (for example
   `example.okta.com`, without `https://`) and the token.
4. Trailgrep polls the System Log every few minutes and keeps its place between polls. The
   first poll reads the last 24 hours.
5. Okta rate limits the log endpoint per organization. If other tools read the same
   log, expect Trailgrep to wait when the limit is reached.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "uuid": "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f",
  "published": "2026-12-20T10:02:11.314Z",
  "eventType": "user.session.start",
  "version": "0",
  "severity": "INFO",
  "legacyEventType": "core.user_auth.login_success",
  "displayMessage": "User login to Okta",
  "actor": {
    "id": "00u1abcdEFGHijklm5d7",
    "type": "User",
    "alternateId": "alice@example.com",
    "displayName": "Alice Example",
    "detailEntry": null
  },
  "client": {
    "userAgent": {
      "rawUserAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "os": "Mac OS X",
      "browser": "CHROME"
    },
    "zone": "null",
    "device": "Computer",
    "id": null,
    "ipAddress": "198.51.100.24",
    "geographicalContext": {
      "city": "Dublin",
      "state": "Leinster",
      "country": "Ireland",
      "postalCode": "D02",
      "geolocation": {
        "lat": 53.3331,
        "lon": -6.2489
      }
    }
  },
  "outcome": {
    "result": "SUCCESS",
    "reason": null
  },
  "target": null,
  "transaction": {
    "type": "WEB",
    "id": "Zf3kq1example0001aaaa",
    "detail": {}
  },
  "debugContext": {
    "debugData": {
      "requestId": "Zf3kq1example0001aaaa",
      "requestUri": "/api/v1/authn",
      "url": "/api/v1/authn?"
    }
  },
  "authenticationContext": {
    "authenticationProvider": null,
    "credentialProvider": null,
    "credentialType": null,
    "issuer": null,
    "externalSessionId": "102exampleSessionId0001",
    "interface": null,
    "authenticationStep": 0
  },
  "securityContext": {
    "asNumber": 64496,
    "asOrg": "example broadband",
    "isp": "example broadband",
    "domain": "example.net",
    "isProxy": false
  },
  "request": {
    "ipChain": [
      {
        "ip": "198.51.100.24",
        "geographicalContext": {
          "city": "Dublin",
          "state": "Leinster",
          "country": "Ireland",
          "postalCode": "D02",
          "geolocation": {
            "lat": 53.3331,
            "lon": -6.2489
          }
        },
        "version": "V4",
        "source": null
      }
    ]
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `INVALID_CREDENTIALS` |
| `ecs.event.action` | `user.session.start`, `user.authentication.auth_via_mfa`, `group.user_membership.add` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `okta` |
| `ecs.resource.name` | `Okta Verify`, `Production Admins` |
| `ecs.resource.type` | `AuthenticatorEnrollment`, `UserGroup` |
| `ecs.source.geo.country_iso_code` | `IE`, `NL` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80`, `198.51.100.77` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com`, `admin@example.com` |
| `ecs.user.id` | `00u1abcdEFGHijklm5d7`, `00u2bcdeFGHIjklmn6e8`, `00u4defgHIJKlmnop8g0` |
| `ecs.user.name` | `alice@example.com`, `bob@example.com`, `admin@example.com` |
| `ecs.user.target.name` | `bob@example.com` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebK...`, `python-requests/2.31.0` |

## Example queries

Count `user.session.start` events by `client.ipAddress`.

```query
_type=okta:system eventType=user.session.start | stats count() by client.ipAddress
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=okta:system ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=okta:system ecs.user.name="admin@example.com" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
