---
title: "AWS CloudFront access logs"
description: "Connect AWS CloudFront access logs to Trailgrep as source type aws:cloudfront, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# AWS CloudFront access logs

Amazon CloudFront standard access logs (`aws:cloudfront`).

Events of this source type are stored with `_type` set to `aws:cloudfront`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `text`: plain text, one event per line.
- **Compression** `gzip`: files are gzip-compressed.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`. A header line in a file, when there is one, names the fields for the rest of that file.
- **Event time**: read from `timestamp`.
- **Default key pattern**: `(^|/)E[A-Z0-9]{6,}\.\d{4}-\d{2}-\d{2}-\d{2}\.[0-9A-Za-z]+\.gz$`. Object keys that do not match are skipped.

## Set up

1. In the CloudFront console open the distribution and choose **Logging > Standard
   log destinations > Add > Amazon S3**. Pick the bucket and a prefix such as
   `cloudfront/`. For standard logging (legacy) the bucket needs ACLs enabled, because
   CloudFront writes the files through the `awslogsdelivery` account.
2. Leave cookie logging off unless you need the cookies in your logs.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `aws:cloudfront` with the bucket and the prefix.
5. CloudFront delivers files several times an hour; some records arrive up to a day
   late. Search by event time, not by the time a file was delivered.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
2019-12-04	21:02:31	LAX1	392	192.0.2.100	GET	d111111abcdef8.cloudfront.net	/index.html	200	-	Mozilla/5.0%20(Windows%20NT%2010.0;%20Win64;%20x64)%20AppleWebKit/537.36%20(KHTML,%20like%20Gecko)%20Chrome/78.0.3904.108%20Safari/537.36	-	-	Hit	SOX4xwn4XV6Q4rgb7XiVGOHms_BGlTAC4KyHmureZmBNrjGdRLiNIQ==	d111111abcdef8.cloudfront.net	https	23	0.001	-	TLSv1.2	ECDHE-RSA-AES128-GCM-SHA256	Hit	HTTP/2.0	-	-	11040	0.001	Hit	text/html	78	-	-
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "date": "2019-12-04",
  "time": "21:02:31",
  "x_edge_location": "LAX1",
  "sc_bytes": 392,
  "c_ip": "192.0.2.100",
  "cs_method": "GET",
  "cs_host": "d111111abcdef8.cloudfront.net",
  "cs_uri_stem": "/index.html",
  "sc_status": 200,
  "cs_user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/78.0.3904.108 Safari/537.36",
  "x_edge_result_type": "Hit",
  "x_edge_request_id": "SOX4xwn4XV6Q4rgb7XiVGOHms_BGlTAC4KyHmureZmBNrjGdRLiNIQ==",
  "x_host_header": "d111111abcdef8.cloudfront.net",
  "cs_protocol": "https",
  "cs_bytes": 23,
  "time_taken": "0.001",
  "ssl_protocol": "TLSv1.2",
  "ssl_cipher": "ECDHE-RSA-AES128-GCM-SHA256",
  "x_edge_response_result_type": "Hit",
  "cs_protocol_version": "HTTP/2.0",
  "c_port": 11040,
  "time_to_first_byte": "0.001",
  "x_edge_detailed_result_type": "Hit",
  "sc_content_type": "text/html",
  "sc_content_len": 78,
  "timestamp": "2019-12-04T21:02:31Z"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.provider` | `aws` |
| `ecs.error.code` | `OriginDnsError` |
| `ecs.event.action` | `GET` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `cloudfront.amazonaws.com` |
| `ecs.http.request.method` | `GET` |
| `ecs.http.response.status_code` | `200`, `502` |
| `ecs.resource.name` | `d111111abcdef8.cloudfront.net` |
| `ecs.resource.type` | `AWS::CloudFront::Distribution` |
| `ecs.source.ip` | `192.0.2.100`, `192.0.2.200` |
| `ecs.source.port` | `11040`, `25260`, `12644` |
| `ecs.url.domain` | `d111111abcdef8.cloudfront.net`, `www.example.com` |
| `ecs.url.path` | `/index.html`, `/favicon.ico`, `/` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537...`, `curl/7.55.1` |

## Example queries

Count `GET` events by `c_ip`.

```query
_type=aws:cloudfront cs_method=GET | stats count() by c_ip
```

Count client and server errors by path.

```query
_type=aws:cloudfront ecs.http.response.status_code>=400 | stats count() by ecs.url.path | sort -count
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=aws:cloudfront ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
