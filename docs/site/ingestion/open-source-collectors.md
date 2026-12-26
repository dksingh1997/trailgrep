---
title: Open-source collectors
description: Bring a source in with Vector, Fluent Bit, the OpenTelemetry Collector, Winlogbeat, Grove, rsyslog or rclone, with a configuration generated for your deployment, and see which route is recommended for every source type.
order: 12
---

# Open-source collectors

Trailgrep does not try to own an integration for every product that writes logs. It
speaks the protocols that open-source collectors already speak, it reads buckets, and
for every source type it gives you a ready configuration for a collector that points at
your deployment. Read this page to choose the collector for a source and to see what
Trailgrep recommends for each of the 81 source types.

## The shortest example

Ask the server how to bring Suricata's EVE log in:

```bash
curl -H "Authorization: Bearer $API_KEY" \
  "http://127.0.0.1:8280/v1/sources/suricata:eve/recipes"
```

The answer lists the recipes, the recommended one first. It is shortened here: `text`
holds the configuration and `steps` the instructions.

```json
{
  "source_type": "suricata:eve",
  "total": 4,
  "recommended": "vector",
  "items": [
    {
      "id": "vector",
      "tool_name": "Vector",
      "licence": "MPL-2.0",
      "kind": "collector",
      "route": "Splunk HEC endpoint of a push connection",
      "lands_on": "push",
      "available": true,
      "recommended": true,
      "language": "yaml",
      "text": "...",
      "steps": [
        "..."
      ],
      "docs_url": "https://vector.dev/docs/reference/configuration/sinks/splunk_hec_logs/"
    }
  ]
}
```

The `text` of that first recipe is a complete Vector configuration. The only thing left
to fill in is the token of the push connection that the first step creates:

```yaml
# Vector: Suricata EVE to Trailgrep over Splunk HEC.
sources:
  logs:
    type: file
    include:
    - /var/log/suricata/eve.json
    read_from: end
transforms:
  events:
    type: remap
    inputs:
    - logs
    source: . = parse_json!(.message)
sinks:
  trailgrep:
    type: splunk_hec_logs
    inputs:
    - events
    endpoint: http://<host>:8280
    default_token: <token>
    encoding:
      codec: json
    timestamp_key: ''
    compression: gzip
    acknowledgements:
      indexer_acknowledgements_enabled: false
```

`?receiver_id=` fills the receiver of a push connection into the two endpoints that
need one. The token is always the placeholder `<token>`: Trailgrep keeps only a hash of
it. The call needs the `connections:read` permission.

## The order of preference

For every source type Trailgrep recommends the first of these that works:

1. **The vendor's own delivery.** Many services write their logs to a bucket or post
   them to an endpoint themselves: CloudTrail, VPC Flow Logs, Logpush, log sinks,
   diagnostic settings, audit log streaming, webhooks. Nothing runs on your side and
   nobody maintains integration code.
2. **An open-source collector that sends to a protocol endpoint.** The collector runs
   where the logs are and sends them over Splunk HEC, the Elasticsearch bulk API, OTLP
   or syslog to a [push connection](http-push.md). See [Forwarders](forwarders/index.md)
   for the endpoints.
3. **An open-source collector that writes files to a bucket** that Trailgrep reads as a
   [bucket connection](storage/index.md). This is the route for logs that must stay
   whole files and for collectors whose only output is storage.
4. **Trailgrep's built-in collector**, as the fallback. See
   [API pull collectors](api-pull.md).

The reason is maintenance. A vendor's API changes, its limits change, and every
built-in collector has to follow. The collectors on this page are maintained by
projects whose whole work is collecting, they already run in most environments, and
they speak protocols that do not change with a vendor's release. Trailgrep's part is
then small and stable: the endpoints, and a parser for each source type.

## The tools

| Tool | Licence | What it is good at | Lands on |
|---|---|---|---|
| The vendor's own delivery | none: a feature of the vendor's service | Services that write their logs to a bucket or post them to an endpoint themselves: CloudTrail, VPC Flow Logs, Logpush, log sinks, diagnostic settings, audit log streaming, webhooks. | A bucket connection, or HTTP push |
| Vector | MPL-2.0 | Log files and journald on hosts, Kubernetes pod logs, syslog, Kafka and S3 with SQS. Sends to Splunk HEC, HTTP, Elasticsearch and object storage. | Splunk HEC; a bucket through its storage sinks |
| Fluent Bit | Apache-2.0 | A small agent for hosts, containers and Windows. Tails files, reads journald and the Windows event log. Sends to Splunk HEC, HTTP, Elasticsearch and OTLP. | Splunk HEC |
| OpenTelemetry Collector (contrib) | Apache-2.0 | One agent for logs next to metrics and traces: files, journald, the Windows event log, Kubernetes events and objects, syslog, Kafka. Sends OTLP over HTTP and Splunk HEC. | Splunk HEC for a source type with its own parser; OTLP for `custom:json` |
| Winlogbeat (OSS build) | Apache-2.0 | Windows event log channels, in the field layout Trailgrep's Windows source types read. Sends to the Elasticsearch bulk API. Use the build whose name ends in -oss: the default build is under the Elastic License. | The Elasticsearch bulk endpoint |
| Grove | MPL-2.0 | Audit logs of SaaS products that offer only an API: Okta, GitHub, Google Workspace, Slack, 1Password, Atlassian, Snowflake and more. Writes gzip files of JSON lines to S3 or a local folder. | A bucket connection |
| rsyslog | GPL-3.0, with parts under LGPL-3.0 and Apache-2.0 | Already on most Linux hosts. Forwards what the host and its applications log to a syslog listener over TCP or TLS. | A syslog listener |
| rclone | MIT | Copies whole files to S3, Cloud Storage or Azure Blob Storage. For logs that must stay whole files, such as Zeek logs with their header and CSV exports. | A bucket connection |
| Trailgrep built-in collector | Apache-2.0 | The fallback for a vendor that has only an API and no open-source collector Trailgrep can take files from. Every built-in collector is beta. | A pull connection |

Filebeat and Logstash are not in the table because no recipe needs them. Both can send
to the Elasticsearch-compatible endpoint; see
[Elasticsearch-compatible](forwarders/elastic.md). Use the builds whose name ends in
`-oss`: the default builds of the Beats are under the Elastic License, which is not an
open-source licence.

## One worked example per tool

Every block below is the `text` of a recipe as the server returns it when it does not
know its public address, so the host is the placeholder `<host>`. On your deployment
the address is filled in.

### Vector

A file of plain lines needs no transform. Linux auditd, recipe `vector`:

```yaml
# Vector: Linux auditd to Trailgrep over Splunk HEC.
sources:
  logs:
    type: file
    include:
    - /var/log/audit/audit.log
    read_from: end
sinks:
  trailgrep:
    type: splunk_hec_logs
    inputs:
    - logs
    endpoint: http://<host>:8280
    default_token: <token>
    encoding:
      codec: text
    timestamp_key: ''
    compression: gzip
    acknowledgements:
      indexer_acknowledgements_enabled: false
```

### Fluent Bit

A file of JSON lines is parsed, so that each line becomes the event itself. osquery
results, recipe `fluent_bit`:

```yaml
# Fluent Bit: osquery results to Trailgrep over Splunk HEC.
service:
  flush: 5
parsers:
- name: json
  format: json
pipeline:
  inputs:
  - name: tail
    tag: trailgrep.osquery-results
    path: /var/log/osquery/osqueryd.results.log
    db: /var/lib/fluent-bit/trailgrep-osquery-results.db
    parser: json
  outputs:
  - name: splunk
    match: trailgrep.*
    host: <host>
    port: 8280
    tls: false
    splunk_token: <token>
    splunk_send_raw: false
    compress: gzip
```

### OpenTelemetry Collector

The Kubernetes audit log, recipe `otel_collector`. The Splunk HEC exporter is used, not
OTLP: an OTLP log record reaches Trailgrep wrapped in `body` and `attributes`, and a
source type with its own parser reads the event itself.

```yaml
# OpenTelemetry Collector (contrib): Kubernetes audit log to Trailgrep over Splunk HEC.
receivers:
  filelog:
    include:
    - /var/log/kubernetes/audit/audit.log
    start_at: end
    include_file_name: false
    operators:
    - type: json_parser
      parse_to: body
exporters:
  splunk_hec/trailgrep:
    token: <token>
    endpoint: http://<host>:8280/services/collector/event
service:
  pipelines:
    logs:
      receivers:
      - filelog
      exporters:
      - splunk_hec/trailgrep
```

For `custom:json` there is also the recipe `otel_collector_otlp`, which takes any log
pipeline of the collector (journald, Kubernetes events and objects, the Windows event
log) over OTLP; see [OpenTelemetry](forwarders/opentelemetry.md).

### Winlogbeat

The Windows Security channel, recipe `winlogbeat`. Trailgrep's Windows source types read
Winlogbeat's field layout, so it is the only agent offered for them.

```yaml
# Winlogbeat: Windows Security event log to Trailgrep.
winlogbeat.event_logs:
- name: Security
output.elasticsearch:
  hosts:
  - http://<host>:8280
  path: /v1/collect/elastic/<receiver_id>
  api_key: trailgrep:<token>
setup.template.enabled: false
setup.ilm.enabled: false
```

### Grove

Grove collects audit logs from products that offer only an API and writes them to a
bucket as gzip files of JSON lines. GitHub's audit log, recipe `grove`:

```bash
# Grove: collect GitHub audit log and write it to a bucket that Trailgrep reads.
mkdir -p grove/config grove/cache
cat > grove/config/github-audit.json <<'EOF'
{
  "name": "github-audit",
  "connector": "github_audit_log",
  "identity": "<the identity this connector asks for>",
  "key": "<the API credential>"
}
EOF
export GROVE_CONFIG_HANDLER=local_file
export GROVE_CONFIG_LOCAL_FILE_PATH="$PWD/grove/config/"
export GROVE_CACHE_HANDLER=local_file
export GROVE_CACHE_LOCAL_FILE_PATH="$PWD/grove/cache/"
export GROVE_OUTPUT_HANDLER=aws_s3
export GROVE_OUTPUT_AWS_S3_BUCKET="example-logs-bucket"
export GROVE_OUTPUT_AWS_S3_BUCKET_REGION="us-east-1"
grove
```

Trailgrep then reads the prefix `logs/github_audit_log/` as a bucket connection of the
type `github:audit`. The step that creates the connection sets `key_regex` to
`\.json\.gz$`. Without it the connection would wait for files named the way GitHub's
own audit log streaming names them and skip every file Grove writes.

### rsyslog

A host's syslog to a [syslog listener](forwarders/syslog.md), recipe `rsyslog` of
`syslog:rfc5424`:

```bash
sudo tee /etc/rsyslog.d/60-trailgrep.conf >/dev/null <<'EOF'
# /etc/rsyslog.d/60-trailgrep.conf
action(type="omfwd" target="<host>" port="5514" protocol="tcp"
       TCP_Framing="octet-counted"
       template="RSYSLOG_SyslogProtocol23Format"
       queue.type="LinkedList" queue.size="10000"
       action.resumeRetryCount="-1")
EOF
sudo systemctl restart rsyslog
```

### rclone

Zeek logs start with a header that names their columns, so they must arrive as whole
files. Recipe `rclone` of `zeek:conn`:

```bash
# rclone: copy finished Zeek connection log files to a bucket that Trailgrep reads.
# Run it from cron or a systemd timer, for example every five minutes.
REMOTE="logs"                 # a remote made with: rclone config
BUCKET="example-logs-bucket"
rclone copy "/opt/zeek/logs" "$REMOTE:$BUCKET/zeek/" --include "conn.*.log.gz" --min-age 2m
```

### The vendor's own delivery

Nothing to run: the recipe is the body of the bucket connection, and its steps are the
ones to take in the vendor's console. AWS CloudTrail, recipe `vendor_bucket`:

```json
{
  "source_type": "aws:cloudtrail",
  "method": "s3",
  "name": "AWS CloudTrail",
  "storage_account": {
    "bucket": "<bucket name>",
    "region": "<bucket region>",
    "role_arn": "<RoleArn output of the stack>",
    "external_id": "<external_id from POST /v1/storage-accounts/link>",
    "queue_url": "<QueueUrl output of the stack, or leave out>"
  },
  "prefix": "<key prefix, or empty for the whole bucket>"
}
```

## The recommended route for every source type

Of the 81 source types, 28 are recommended to arrive by the vendor's own delivery,
31 by an open-source collector and 22 by the built-in collector.
This table is written by `trailgrep.connections.recipes.coverage_markdown()` and a test
compares the two, so it cannot fall behind the code.

| Source type | Recommended | Lands on | Also works | Waiting for the source type |
|---|---|---|---|---|
| `1password:events` | Grove | Bucket | Trailgrep built-in collector | - |
| `apache:access` | Vector | Bucket | - | - |
| `atlassian:audit` | Grove | Bucket | Trailgrep built-in collector | - |
| `auth0:logs` | The vendor's own delivery | HTTP push | - | - |
| `aws:alb` | The vendor's own delivery | Bucket | - | - |
| `aws:cloudfront` | The vendor's own delivery | Bucket | - | - |
| `aws:cloudtrail` | The vendor's own delivery | Bucket | - | - |
| `aws:cloudwatch` | The vendor's own delivery | Bucket | - | - |
| `aws:config` | The vendor's own delivery | Bucket | - | - |
| `aws:ecs` | The vendor's own delivery | Bucket | - | - |
| `aws:eksaudit` | The vendor's own delivery | Bucket | - | - |
| `aws:guardduty` | The vendor's own delivery | Bucket | - | - |
| `aws:lambda` | The vendor's own delivery | Bucket | - | - |
| `aws:rdsaudit` | The vendor's own delivery | Bucket | - | - |
| `aws:route53resolver` | The vendor's own delivery | Bucket | - | - |
| `aws:s3access` | The vendor's own delivery | Bucket | - | - |
| `aws:securityhub` | The vendor's own delivery | Bucket | - | - |
| `aws:tgwflow` | The vendor's own delivery | Bucket | - | - |
| `aws:vpcflow` | The vendor's own delivery | Bucket | - | - |
| `aws:waf` | The vendor's own delivery | Bucket | - | - |
| `azure:activity` | The vendor's own delivery | Bucket | - | - |
| `azure:signin` | The vendor's own delivery | Bucket | - | - |
| `cloudflare:dns` | The vendor's own delivery | Bucket | - | - |
| `cloudflare:http` | The vendor's own delivery | Bucket | - | - |
| `crowdstrike:events` | Trailgrep built-in collector | API pull | The vendor's own delivery | - |
| `crowdstrike:fdr` | The vendor's own delivery | Bucket | - | - |
| `custom:csv` | rclone | Bucket | - | - |
| `custom:json` | Vector | Splunk HEC | Fluent Bit, OpenTelemetry Collector (contrib) | - |
| `custom:text` | Vector | Bucket | - | - |
| `duo:admin` | Trailgrep built-in collector | API pull | - | - |
| `duo:auth` | Trailgrep built-in collector | API pull | - | - |
| `entra:audit` | Trailgrep built-in collector | API pull | - | - |
| `entra:signin` | Trailgrep built-in collector | API pull | The vendor's own delivery | - |
| `falco:alerts` | Vector | Splunk HEC | Fluent Bit, OpenTelemetry Collector (contrib) | - |
| `fastly:http` | The vendor's own delivery | Bucket | - | - |
| `gcp:audit` | The vendor's own delivery | Bucket | - | - |
| `gcp:vpcflow` | The vendor's own delivery | Bucket | - | - |
| `github:audit` | The vendor's own delivery | Bucket | Grove, Trailgrep built-in collector | - |
| `gitlab:audit` | Trailgrep built-in collector | API pull | - | - |
| `google:alerts` | Grove | Bucket | Trailgrep built-in collector | - |
| `google:workspace` | Grove | Bucket | Trailgrep built-in collector | - |
| `jamf:audit` | Trailgrep built-in collector | API pull | - | - |
| `jamf:inventory` | Trailgrep built-in collector | API pull | - | - |
| `k8s:audit` | Vector | Splunk HEC | Fluent Bit, OpenTelemetry Collector (contrib) | - |
| `lacework:alerts` | Trailgrep built-in collector | API pull | - | - |
| `lacework:audit` | Trailgrep built-in collector | API pull | - | - |
| `linux:auditd` | Vector | Splunk HEC | Fluent Bit, OpenTelemetry Collector (contrib) | - |
| `m365:audit` | Trailgrep built-in collector | API pull | - | - |
| `nginx:access` | Vector | Bucket | - | - |
| `notion:audit` | The vendor's own delivery | HTTP push | - | - |
| `okta:system` | Grove | Bucket | Trailgrep built-in collector | - |
| `openai:audit` | Trailgrep built-in collector | API pull | - | - |
| `osquery:results` | Vector | Splunk HEC | Fluent Bit, OpenTelemetry Collector (contrib) | - |
| `ossec:alerts` | Vector | Splunk HEC | Fluent Bit, OpenTelemetry Collector (contrib) | - |
| `sentinelone:activities` | Trailgrep built-in collector | API pull | - | - |
| `sentinelone:threats` | Trailgrep built-in collector | API pull | - | - |
| `slack:audit` | Grove | Bucket | Trailgrep built-in collector | - |
| `snowflake:access` | Trailgrep built-in collector | API pull | - | - |
| `snowflake:login` | Grove | Bucket | Trailgrep built-in collector | - |
| `snowflake:query` | Grove | Bucket | Trailgrep built-in collector | - |
| `sophos:alerts` | Trailgrep built-in collector | API pull | - | - |
| `sophos:events` | Trailgrep built-in collector | API pull | - | - |
| `sublime:audit` | Trailgrep built-in collector | API pull | - | - |
| `sublime:messages` | Trailgrep built-in collector | API pull | - | - |
| `suricata:eve` | Vector | Splunk HEC | Fluent Bit, OpenTelemetry Collector (contrib) | - |
| `syslog:rfc3164` | Vector | Splunk HEC | Fluent Bit, OpenTelemetry Collector (contrib), rsyslog | - |
| `syslog:rfc5424` | rsyslog | Syslog listener | - | - |
| `tailscale:audit` | Trailgrep built-in collector | API pull | - | - |
| `tailscale:network` | Trailgrep built-in collector | API pull | - | - |
| `teleport:audit` | Vector | Splunk HEC | Fluent Bit, OpenTelemetry Collector (contrib) | - |
| `wazuh:alerts` | Vector | Splunk HEC | Fluent Bit, OpenTelemetry Collector (contrib) | - |
| `windows:defender` | Winlogbeat (OSS build) | Elasticsearch bulk | - | - |
| `windows:security` | Winlogbeat (OSS build) | Elasticsearch bulk | - | - |
| `windows:sysmon` | Winlogbeat (OSS build) | Elasticsearch bulk | - | - |
| `wiz:audit` | Trailgrep built-in collector | API pull | - | - |
| `wiz:issues` | The vendor's own delivery | HTTP push | Trailgrep built-in collector | - |
| `zeek:conn` | rclone | Bucket | - | - |
| `zeek:dns` | rclone | Bucket | - | - |
| `zeek:http` | rclone | Bucket | - | - |
| `zeek:notice` | rclone | Bucket | - | - |
| `zeek:ssl` | rclone | Bucket | - | - |

"Also works" lists the other tools with a recipe that works today. "Waiting for the
source type" lists tools that collect the source but end at a kind of connection the
source type refuses. No recipe is in that state today, so the column is empty.

## Source types that are pulled from an API

A recipe can be used when the source type accepts the kind of connection the recipe
ends at. A source type that Trailgrep pulls from an API also accepts a bucket
connection when its records are JSON objects that need no line parser. The built-in
collector stores the vendor's records unchanged, as gzip files of JSON lines, and an
index rule of the source type reads them. A file that holds the same records, one
object per line, is therefore read by the same parser, whoever wrote it. This holds
for 29 source types. Each of them says so on its [source page](sources/index.md), in
the line "Files instead of the API" under "How logs arrive".

That is why Grove is recommended for Okta, Google Workspace, the Google Workspace
Alert Center, Slack, 1Password, Atlassian and Snowflake login and query history, and
the built-in collector is the last recipe in their list. The built-in collector still
works for them: a pull connection needs nothing to run on your side.

The 22 source types that are recommended to use the built-in collector are those for
which no open-source collector is known to us that reads their API, and none is named
here on a guess. 20 of them accept a bucket connection all the same. If you run a
collector of your own for one of them, have it write every record the API returns as
one JSON object on a line of its own, unchanged, and create a bucket connection with
the source type and `"method": "s3"`. A record that is wrapped in another object, or
that lost the field with its time, is indexed but shows up as a warning on the
connection; see [Source health](source-health.md).

The other two refuse a bucket connection, because the vendor exports the same logs to
storage as another source type with other field names. Microsoft Entra sign-in logs
can be exported with a diagnostic setting and read as `azure:signin`, and CrowdStrike
events can be delivered by Falcon Data Replicator and read as `crowdstrike:fdr`. The
refusal names the other type:

```text
CrowdStrike Falcon Event Streams cannot be connected by `s3`. The files that CrowdStrike writes to a bucket are not these records: they are CrowdStrike Falcon Data Replicator, the source type crowdstrike:fdr. To read such a bucket, send "source_type": "crowdstrike:fdr" with "method": "s3". Use pull (Trailgrep calls the vendor's API) instead: send "method": "pull". `use` in this answer is a body to start from, and GET /v1/sources?q=crowdstrike:events lists the fields of each way.
```

Their recipes list that export as a second way. Its field names and rules are those of
the other type, so it is listed and never recommended.

A recipe that ends at a connection the source type refuses is still returned, with
`available` false and the reason in `unavailable_reason`.

## What was checked

None of these configurations was run against the tool it is for: nothing could be
installed where this page was written. The option names were read from each tool's
public documentation in December 2026:

| Tool | Checked against |
|---|---|
| Vector | Reference pages of vector.dev as published in December 2026: file source, remap transform, splunk_hec_logs and aws_s3 sinks. The pages name no version. |
| Fluent Bit | docs.fluentbit.io manual, 5.1 series: tail input, splunk output, YAML configuration and its parsers section. |
| OpenTelemetry Collector (contrib) | Component READMEs on the main branch in December 2026: filelog receiver, json_parser operator, splunk_hec exporter, OTLP/HTTP exporter. |
| Winlogbeat (OSS build) | Winlogbeat reference, 9.x: winlogbeat.event_logs and the Elasticsearch output. |
| Grove | Grove 1.6.0 documentation and its pyproject.toml on the main branch: connector names, configuration documents, the aws_s3 and local_file outputs. |
| rsyslog | The omfwd action is the one of Trailgrep's syslog forwarder page; it was not checked again for this page. |
| rclone | rclone copy command page as published in December 2026: the command, --include and --min-age. |

What the collectors send was tested from Trailgrep's side with requests built by hand:
a Splunk HEC event whose `event` is a line of text reaches the source type as that
line, and one whose `event` is a JSON object reaches it as that object.

Three things were not confirmed in the documentation and rest on reading the tools'
source or on memory:

- That the OpenTelemetry Collector's Splunk HEC exporter sends a log body that was
  parsed into a map as a JSON object.
- That the `json_parser` operator accepts `parse_to: body`. Its page documents the
  field and shows no example with that value.
- The name of rsyslog's classic forwarding template, `RSYSLOG_TraditionalForwardFormat`,
  used for `syslog:rfc3164`.

## Limits

- A recipe is a starting point. Paths are the defaults of each product; check them
  against your hosts.
- The recipes cover one source type each. A collector that ships several logs needs
  the parts of several recipes in one configuration, and one push connection per
  source type.
- Grove's connector documents hold only the four fields every connector needs. What
  `identity` holds differs by connector; read the connector's page.
- The Grove recipes write to Amazon S3. Grove also has a local folder output; it has
  no output for Cloud Storage or Azure Blob Storage.
- No Grove run was read to learn which folders it puts between the connector's name and
  a file. The `key_regex` of the GitHub recipe accepts every `.json.gz` file under the
  prefix, so it does not depend on those folders.
- No file that Grove wrote was read by Trailgrep. That each line is the vendor's record
  with one object named `_grove` added rests on Grove's documentation. The test for
  this route writes such files by hand: the records are indexed with the source
  type's fields, and the added object is kept as `src_grove`, because a field of a
  record may not start with an underscore.
- For the 29 pulled source types that accept files, the test reads files of the sample
  records that the built-in collectors are tested with. No file written by another
  collector was available.
- The bucket recipes of Vector use its Amazon S3 sink. Vector has sinks of the same
  shape for Cloud Storage and Azure Blob Storage, which were not checked.
- Streams are not covered. A collector that writes to Kafka or Kinesis is read by a
  [stream connection](streams/index.md).
- The SDK returns the recipes with `sources.recipes()`. The command line does not list
  them yet.
