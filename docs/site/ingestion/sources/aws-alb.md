---
title: "AWS Application Load Balancer access logs"
description: "Connect AWS Application Load Balancer access logs to Trailgrep as source type aws:alb, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# AWS Application Load Balancer access logs

Application Load Balancer access logs (`aws:alb`).

Events of this source type are stored with `_type` set to `aws:alb`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `text`: plain text, one event per line.
- **Compression** `gzip`: files are gzip-compressed.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`.
- **Event time**: the first of `time` and `request_creation_time` that holds a time.
- **Default key pattern**: `(^|/)AWSLogs/\d{12}/elasticloadbalancing/[^/]+/\d{4}/\d{2}/\d{2}/\d{12}_elasticloadbalancing_[^/_]+_app\.[^/]+\.log\.gz$`. Object keys that do not match are skipped.

## Set up

1. In the EC2 console open **Load balancers**, select the Application Load Balancer and
   choose **Attributes > Edit**. Under **Monitoring** turn on **Access logs** and enter
   the S3 bucket and an optional prefix.
2. The bucket must be in the load balancer's Region and needs a bucket policy that lets
   Elastic Load Balancing write to it: the service principal
   `logdelivery.elasticloadbalancing.amazonaws.com`, or in older Regions the Elastic
   Load Balancing account of that Region.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `aws:alb` with the bucket and the prefix that
   contains `AWSLogs/`.
5. Each load balancer node writes a file every five minutes. The key pattern matches
   Application Load Balancers only; Network Load Balancer files (`_net.`) have a
   different format and are skipped.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
https 2018-07-02T22:23:00.186641Z app/my-loadbalancer/50dc6c495c0c9188 192.168.131.39:2817 10.0.0.1:80 0.086 0.048 0.037 200 200 0 57 "GET https://www.example.com:443/ HTTP/1.1" "curl/7.46.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 arn:aws:elasticloadbalancing:us-east-2:111122223333:targetgroup/my-targets/73e2d6bc24d8a067 "Root=1-58337281-1d84f3d73c47ec4e58577259" "www.example.com" "arn:aws:acm:us-east-2:111122223333:certificate/12345678-1234-1234-1234-1234567890ab" 1 2018-07-02T22:22:48.364000Z "authenticate,forward" "-" "-" "10.0.0.1:80" "200" "-" "-" TID_1234abcd5678ef90 "m.example.com" "-" "TransformSuccess"
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "type": "https",
  "time": "2018-07-02T22:23:00.186641Z",
  "elb": "app/my-loadbalancer/50dc6c495c0c9188",
  "request_processing_time": "0.086",
  "target_processing_time": "0.048",
  "response_processing_time": "0.037",
  "elb_status_code": 200,
  "target_status_code": 200,
  "received_bytes": 0,
  "sent_bytes": 57,
  "request": "GET https://www.example.com:443/ HTTP/1.1",
  "user_agent": "curl/7.46.0",
  "ssl_cipher": "ECDHE-RSA-AES128-GCM-SHA256",
  "ssl_protocol": "TLSv1.2",
  "target_group_arn": "arn:aws:elasticloadbalancing:us-east-2:111122223333:targetgroup/my-targets/73e2d6bc24d8a067",
  "trace_id": "Root=1-58337281-1d84f3d73c47ec4e58577259",
  "domain_name": "www.example.com",
  "chosen_cert_arn": "arn:aws:acm:us-east-2:111122223333:certificate/12345678-1234-1234-1234-1234567890ab",
  "matched_rule_priority": 1,
  "request_creation_time": "2018-07-02T22:22:48.364000Z",
  "actions_executed": "authenticate,forward",
  "target_port_list": "10.0.0.1:80",
  "target_status_code_list": "200",
  "conn_trace_id": "TID_1234abcd5678ef90",
  "transformed_host": "m.example.com",
  "request_transform_status": "TransformSuccess",
  "client_ip": "192.168.131.39",
  "client_port": 2817,
  "target_ip": "10.0.0.1",
  "target_port": 80,
  "request_method": "GET",
  "request_url": "https://www.example.com:443/",
  "request_protocol": "HTTP/1.1"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.cloud.region` | `us-east-2` |
| `ecs.destination.ip` | `10.0.0.1`, `10.0.0.66` |
| `ecs.destination.port` | `80`, `9000` |
| `ecs.error.code` | `LambdaInvalidResponse` |
| `ecs.event.action` | `GET` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `elasticloadbalancing.amazonaws.com` |
| `ecs.http.request.method` | `GET` |
| `ecs.http.response.status_code` | `200`, `502` |
| `ecs.resource.name` | `app/my-loadbalancer/50dc6c495c0c9188` |
| `ecs.resource.type` | `AWS::ElasticLoadBalancingV2::LoadBalancer` |
| `ecs.source.ip` | `192.168.131.39`, `10.0.1.252` |
| `ecs.source.port` | `2817`, `48160` |
| `ecs.url.domain` | `www.example.com`, `10.0.2.105` |
| `ecs.url.path` | `/` |
| `ecs.user_agent.original` | `curl/7.46.0` |

## Example queries

Count `GET` events by `client_ip`.

```query
_type=aws:alb request_method=GET | stats count() by client_ip
```

Count client and server errors by path.

```query
_type=aws:alb ecs.http.response.status_code>=400 | stats count() by ecs.url.path | sort -count
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=aws:alb ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
