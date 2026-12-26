---
title: "AWS WAF logs"
description: "Connect AWS WAF logs to Trailgrep as source type aws:waf, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# AWS WAF logs

AWS WAF web ACL traffic logs (`aws:waf`).

Events of this source type are stored with `_type` set to `aws:waf`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `gzip`: files are gzip-compressed.
- **Event time**: read from `timestamp`.
- **Default key pattern**: `(^|/)AWSLogs/\d{12}/WAFLogs/[^/]+/[^/]+/\d{4}/\d{2}/\d{2}/\d{2}/\d{2}/[^/]+\.log\.gz$`. Object keys that do not match are skipped.

## Set up

1. Create an S3 bucket whose name starts with `aws-waf-logs-`. AWS WAF only delivers to
   buckets with that prefix.
2. In the AWS console open **WAF & Shield > Web ACLs**, choose the web ACL, and under
   **Logging and metrics** enable logging with that bucket as the destination.
3. Redact the fields you do not want stored, for example the `authorization` and
   `cookie` headers.
4. Optionally add a logging filter that keeps only `BLOCK`, `CAPTCHA` and `CHALLENGE`
   requests; logging every allowed request is expensive on a busy site.
5. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
6. In Trailgrep add an S3 source of type `aws:waf` with the bucket and the prefix that
   contains `AWSLogs/`.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "timestamp": 1797764400000,
  "formatVersion": 1,
  "webaclId": "arn:aws:wafv2:eu-west-1:111122223333:regional/webacl/example-web-acl/a1b2c3d4-5678-90ab-cdef-EXAMPLE11111",
  "terminatingRuleId": "Default_Action",
  "terminatingRuleType": "REGULAR",
  "action": "ALLOW",
  "terminatingRuleMatchDetails": [],
  "httpSourceName": "ALB",
  "httpSourceId": "111122223333-app/example-alb/0a1b2c3d4e5f6071",
  "ruleGroupList": [],
  "rateBasedRuleList": [],
  "nonTerminatingMatchingRules": [],
  "requestHeadersInserted": null,
  "responseCodeSent": null,
  "httpRequest": {
    "clientIp": "198.51.100.24",
    "country": "IE",
    "headers": [
      {
        "name": "Host",
        "value": "app.example.com"
      },
      {
        "name": "User-Agent",
        "value": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
      },
      {
        "name": "Accept",
        "value": "application/json"
      }
    ],
    "uri": "/api/v1/orders",
    "args": "page=2",
    "httpVersion": "HTTP/2.0",
    "httpMethod": "GET",
    "requestId": "1-6765a1f0-0a1b2c3d4e5f607182930a1b"
  },
  "ja3Fingerprint": "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.cloud.region` | `eu-west-1` |
| `ecs.error.code` | `AWS-AWSManagedRulesSQLiRuleSet` |
| `ecs.event.action` | `ALLOW`, `BLOCK` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `wafv2.amazonaws.com` |
| `ecs.http.request.method` | `GET` |
| `ecs.http.response.status_code` | `403` |
| `ecs.resource.name` | `arn:aws:wafv2:eu-west-1:111122223333:regional/webacl/exam...` |
| `ecs.resource.type` | `AWS::WAFv2::WebACL` |
| `ecs.source.geo.country_iso_code` | `IE`, `NL` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.url.domain` | `app.example.com` |
| `ecs.url.path` | `/api/v1/orders` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebK...`, `sqlmap/1.8.4#stable (https://sqlmap.org)` |

## Example queries

Count `ALLOW` events by `httpRequest.clientIp`.

```query
_type=aws:waf action=ALLOW | stats count() by httpRequest.clientIp
```

Count client and server errors by path.

```query
_type=aws:waf ecs.http.response.status_code>=400 | stats count() by ecs.url.path | sort -count
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=aws:waf ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
