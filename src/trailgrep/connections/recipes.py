"""Collector recipes: the open-source way to bring each source type in.

Trailgrep does not want to own an integration per vendor. It speaks the protocols that
open-source collectors already speak (Splunk HEC, OTLP, the Elasticsearch bulk API,
syslog, HTTP push) and reads buckets. A recipe says, for one source type, which tool
collects it and gives a configuration for that tool that points at this deployment.

    TOOLS                        the tools: name, licence, home page, what each is good at
    recipes_for(source_type)     the recipes of one source type, the recommended one first
    coverage()                   the recommended route of every source type in the catalog
    coverage_markdown()          the same as a table, for the documentation page
    answer(source_type, ...)     the reply of GET /v1/sources/{id}/recipes

Order of preference, for every source type:

    1. the vendor's own delivery to a bucket or an endpoint: nothing to run
    2. an open-source collector on your side, sending to a protocol endpoint
    3. an open-source collector that writes files to a bucket Trailgrep reads
    4. Trailgrep's built-in API collector: the fallback

Exactly one recipe is `recommended`: the first in that order that works today. A recipe
works today when the source type accepts the kind of connection the recipe ends at
(`lands_on`). A source type that is pulled from an API also accepts a bucket connection
when its records can be read from files of JSON (`trailgrep.sources.reads_files`), so
an open-source collector that writes those records to a bucket keeps the source type's
parser and comes before the built-in collector. A recipe that ends at a connection the
source type refuses is listed with `available: false` and the reason.

Addresses and tokens come from `trailgrep.intake.endpoints` and `.senders`, so a recipe
and the settings shown for a connection never disagree. A token is a placeholder
unless the caller passes one.

The option names were read from each tool's public documentation in December 2026 (see
`TOOLS[...]["checked"]`). No configuration was run against the tool itself.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

import yaml

from trailgrep.collect import COLLECTORS
from trailgrep.intake import endpoints
from trailgrep.sources import SourceType, get_source, list_sources

from .catalog import (default_storage_type, did_you_mean, method_details, methods_of,
                      suggest, vendor_of)
from .errors import ConnectionsError, bad
from .senders import sender_settings

LANGUAGES = ("yaml", "toml", "ini", "json", "hcl", "shell")
#: What a recipe is: something you run, something the vendor does, or Trailgrep itself.
KINDS = ("collector", "vendor", "built_in")
DOCS_PAGE = "docs/site/ingestion/open-source-collectors.md"

TOOLS: Dict[str, Dict[str, Any]] = {
    "vendor": {
        "name": "The vendor's own delivery",
        "licence": "Not software you run: a feature of the vendor's service",
        "home": DOCS_PAGE,
        "good_at": "Services that write their logs to a bucket or post them to an "
                   "endpoint themselves: CloudTrail, VPC Flow Logs, Logpush, log sinks, "
                   "diagnostic settings, audit log streaming, webhooks.",
        "checked": "The steps are the ones of Trailgrep's own source guides.",
        "open_source": False,
    },
    "vector": {
        "name": "Vector",
        "licence": "MPL-2.0",
        "home": "https://vector.dev",
        "good_at": "Log files and journald on hosts, Kubernetes pod logs, syslog, Kafka "
                   "and S3 with SQS. Sends to Splunk HEC, HTTP, Elasticsearch and "
                   "object storage.",
        "checked": "Reference pages of vector.dev as published in December 2026: file "
                   "source, remap transform, splunk_hec_logs and aws_s3 sinks. The pages "
                   "name no version.",
        "open_source": True,
    },
    "fluent_bit": {
        "name": "Fluent Bit",
        "licence": "Apache-2.0",
        "home": "https://fluentbit.io",
        "good_at": "A small agent for hosts, containers and Windows. Tails files, reads "
                   "journald and the Windows event log. Sends to Splunk HEC, HTTP, "
                   "Elasticsearch and OTLP.",
        "checked": "docs.fluentbit.io manual, 5.1 series: tail input, splunk output, "
                   "YAML configuration and its parsers section.",
        "open_source": True,
    },
    "otel_collector": {
        "name": "OpenTelemetry Collector (contrib)",
        "licence": "Apache-2.0",
        "home": "https://opentelemetry.io/docs/collector/",
        "good_at": "One agent for logs next to metrics and traces: files, journald, the "
                   "Windows event log, Kubernetes events and objects, syslog, Kafka. "
                   "Sends OTLP over HTTP and Splunk HEC.",
        "checked": "Component READMEs on the main branch in December 2026: filelog "
                   "receiver, json_parser operator, splunk_hec exporter, OTLP/HTTP "
                   "exporter.",
        "open_source": True,
    },
    "winlogbeat": {
        "name": "Winlogbeat (OSS build)",
        "licence": "Apache-2.0",
        "home": "https://www.elastic.co/beats/winlogbeat",
        "good_at": "Windows event log channels, in the field layout Trailgrep's Windows "
                   "source types read. Sends to the Elasticsearch bulk API. Use the "
                   "build whose name ends in -oss: the default build is under the "
                   "Elastic License.",
        "checked": "Winlogbeat reference, 9.x: winlogbeat.event_logs and the "
                   "Elasticsearch output.",
        "open_source": True,
    },
    "grove": {
        "name": "Grove",
        "licence": "MPL-2.0",
        "home": "https://github.com/hashicorp-forge/grove",
        "good_at": "Audit logs of SaaS products that offer only an API: Okta, GitHub, "
                   "Google Workspace, Slack, 1Password, Atlassian, Snowflake and more. "
                   "Writes gzip files of JSON lines to S3 or a local folder.",
        "checked": "Grove 1.6.0 documentation and its pyproject.toml on the main branch: "
                   "connector names, configuration documents, the aws_s3 and local_file "
                   "outputs.",
        "open_source": True,
    },
    "rsyslog": {
        "name": "rsyslog",
        "licence": "GPL-3.0, with parts under LGPL-3.0 and Apache-2.0",
        "home": "https://www.rsyslog.com",
        "good_at": "Already on most Linux hosts. Forwards what the host and its "
                   "applications log to a syslog listener over TCP or TLS.",
        "checked": "The omfwd action is the one of Trailgrep's syslog forwarder page; it "
                   "was not checked again for this page.",
        "open_source": True,
    },
    "rclone": {
        "name": "rclone",
        "licence": "MIT",
        "home": "https://rclone.org",
        "good_at": "Copies whole files to S3, Cloud Storage or Azure Blob Storage. For "
                   "logs that must stay whole files, such as Zeek logs with their header "
                   "and CSV exports.",
        "checked": "rclone copy command page as published in December 2026: the "
                   "command, --include and --min-age.",
        "open_source": True,
    },
    "trailgrep": {
        "name": "Trailgrep built-in collector",
        "licence": "Apache-2.0",
        "home": "docs/site/ingestion/api-pull.md",
        "good_at": "The fallback for a vendor that has only an API and no open-source "
                   "collector Trailgrep can take files from. Every built-in collector is "
                   "beta.",
        "checked": "Part of Trailgrep.",
        "open_source": True,
    },
}

ROUTES = {
    "bucket": "Bucket connection (S3, Cloud Storage, Azure Blob Storage or a folder)",
    "hec": "Splunk HEC endpoint of a push connection",
    "http": "HTTP push endpoint of a push connection",
    "otlp": "OTLP/HTTP logs endpoint of a push connection",
    "elastic": "Elasticsearch bulk endpoint of a push connection",
    "syslog": "Syslog listener bound to a push connection",
    "pull": "Pull connection: Trailgrep calls the vendor's API",
}
ROUTE_SHORT = {"bucket": "Bucket", "hec": "Splunk HEC", "http": "HTTP push", "otlp": "OTLP",
               "elastic": "Elasticsearch bulk", "syslog": "Syslog listener",
               "pull": "API pull"}
#: The kind of connection each route ends at.
_LANDS_ON = {"bucket": "s3", "hec": "push", "http": "push", "otlp": "push",
             "elastic": "push", "syslog": "push", "pull": "pull"}
_METHOD_WORDS = {"s3": "bucket", "pull": "API pull", "push": "push", "stream": "stream"}
_RECEIVER_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")

# -- what is collected where ------------------------------------------------------------

#: Vendors that write these logs to object storage themselves.
_VENDOR_BUCKET_PREFIXES = ("aws", "azure", "cloudflare", "gcp", "fastly")
_VENDOR_BUCKET_IDS = ("crowdstrike:fdr", "github:audit")

#: Files of JSON lines on a host: the path the product writes by default.
JSON_FILES = {
    "custom:json": "/var/log/app/*.json",
    "falco:alerts": "/var/log/falco/events.json",
    "k8s:audit": "/var/log/kubernetes/audit/audit.log",
    "osquery:results": "/var/log/osquery/osqueryd.results.log",
    "ossec:alerts": "/var/ossec/logs/alerts/alerts.json",
    "suricata:eve": "/var/log/suricata/eve.json",
    "teleport:audit": "/var/lib/teleport/log/events.log",
    "wazuh:alerts": "/var/ossec/logs/alerts/alerts.json",
}
#: Files of plain lines on a host, for source types that also accept a push.
TEXT_FILES = {
    "linux:auditd": "/var/log/audit/audit.log",
    "syslog:rfc3164": "/var/log/syslog",
}
#: Files of plain lines for source types that are read from a bucket only.
BUCKET_TEXT_FILES = {
    "apache:access": "/var/log/apache2/access.log",
    "custom:text": "/var/log/app/*.log",
    "nginx:access": "/var/log/nginx/access.log",
}
#: Logs that must arrive as whole files: `(folder, file name pattern)`.
WHOLE_FILES = {
    "custom:csv": ("/var/exports", "*.csv"),
    "zeek:conn": ("/opt/zeek/logs", "conn.*.log.gz"),
    "zeek:dns": ("/opt/zeek/logs", "dns.*.log.gz"),
    "zeek:http": ("/opt/zeek/logs", "http.*.log.gz"),
    "zeek:notice": ("/opt/zeek/logs", "notice.*.log.gz"),
    "zeek:ssl": ("/opt/zeek/logs", "ssl.*.log.gz"),
}
WINDOWS_CHANNELS = {
    "windows:defender": "Microsoft-Windows-Windows Defender/Operational",
    "windows:security": "Security",
    "windows:sysmon": "Microsoft-Windows-Sysmon/Operational",
}
#: Grove connector names, as its pyproject.toml registers them.
GROVE_CONNECTORS = {
    "1password:events": "onepassword_events_audit",
    "atlassian:audit": "atlassian_audit_events",
    "github:audit": "github_audit_log",
    "google:alerts": "gsuite_alerts",
    "google:workspace": "gsuite_activities",
    "okta:system": "okta_system_log",
    "slack:audit": "slack_audit_logs",
    "snowflake:login": "snowflake_login_history",
    "snowflake:query": "snowflake_query_history",
}
# What every file Grove writes ends in, whatever folders it puts in front of the name.
GROVE_KEY_REGEX = r"\.json\.gz$"
_GROVE_ALSO = {
    "1password:events": "1Password has three feeds. Add a second and a third document "
                        "with the connectors onepassword_events_signinattempts and "
                        "onepassword_events_itemusages to collect all of them.",
    "google:workspace": "Set `operation` in the document to the Workspace application "
                        "whose activity you want, and add one document per application.",
}
#: A pulled source type whose vendor can also export the same logs to storage, where
#: they are another source type with its own field names. The source type says so
#: itself (`SourceType.files_instead`), and a bucket connection for it is refused.
SEE_ALSO = {source.id: source.files_instead for source in list_sources()
            if source.files_instead}
_FILE_HINTS = {
    "custom:json": "Change the path to the files your application writes, one JSON "
                   "object per line.",
    "custom:text": "Change the path to the files your application writes.",
    "falco:alerts": "In falco.yaml set `json_output: true`, turn on `file_output` and "
                    "set its `filename` to the path below.",
    "k8s:audit": "The path is the value of the API server's `--audit-log-path`.",
    "linux:auditd": "In /etc/audit/auditd.conf set `log_format = ENRICHED` if you can.",
    "osquery:results": "Run osqueryd with `--logger_plugin=filesystem`.",
    "suricata:eve": "In suricata.yaml enable the `eve-log` output with `filetype: "
                    "regular`.",
    "syslog:rfc3164": "Debian and Ubuntu write /var/log/syslog; Red Hat and its "
                      "relatives write /var/log/messages. Add /var/log/auth.log or "
                      "/var/log/secure for logins.",
    "teleport:audit": "The path is the default file audit log of the Auth Service.",
    "wazuh:alerts": "The file is on the Wazuh manager, not on the agents.",
    "ossec:alerts": "Turn on `<jsonout_output>yes</jsonout_output>` in ossec.conf.",
}


# -- this deployment --------------------------------------------------------------------


class _Target(object):
    """Where this deployment takes logs in. Read once from the intake endpoint helpers,
    so every recipe uses the addresses the connection pages show."""

    def __init__(self, public_url: Optional[str], token: Optional[str],
                 receiver_id: Optional[str]):
        doors = endpoints.catalog(public_url, receiver_id)
        where = endpoints._Where(public_url)  # the same reading of the URL as the doors
        self.base: str = doors["base_url"]
        self.doors = {door["id"]: door for door in doors["items"]}
        self.host, self.port, self.tls = where.host, where.port, where.tls
        self.token = token or endpoints.TOKEN
        self.token_included = token is not None
        self.receiver = receiver_id or endpoints.RECEIVER
        self.push = sender_settings(self.base, self.receiver, self.token)

    def snippet(self, door: str, ident: str) -> str:
        """A forwarder snippet of one door, with the token filled in when known."""
        for found in self.doors[door]["snippets"]:
            if found["id"] == ident:
                return found["text"].replace(endpoints.TOKEN, self.token)
        raise KeyError("%s/%s" % (door, ident))


def _yaml(document: Dict[str, Any], *comment: str) -> str:
    """A YAML document with comment lines above it. Built from a dict, so it parses."""
    body = yaml.safe_dump(document, sort_keys=False, default_flow_style=False, width=1000)
    return "\n".join(["# %s" % (line,) for line in comment] + [body.rstrip("\n")])


def _json(document: Any) -> str:
    return json.dumps(document, indent=2, sort_keys=False)


def _slug(source_id: str) -> str:
    return source_id.replace(":", "-").replace("_", "-")


def _made(ident: str, tool: str, title: str, route: str, language: str, text: str,
          steps: List[str], docs_url: str, note: Optional[str] = None,
          source_type: Optional[str] = None, recommendable: bool = True) -> Dict[str, Any]:
    return {"id": ident, "tool": tool, "title": title, "route": route,
            "language": language, "text": text, "steps": steps, "docs_url": docs_url,
            "note": note, "source_type": source_type, "recommendable": recommendable}


# -- the Trailgrep side of a recipe -----------------------------------------------------


def _push_step(source: SourceType, target: _Target, needs_receiver: bool = False) -> str:
    body = json.dumps({"source_type": source.id, "method": "push", "name": source.title})
    step = ("Create a push connection for %s: POST %s/v1/connections with %s."
            % (source.title, target.base, body))
    if target.token_included:
        step += " The token of your connection is already in the configuration."
    else:
        step += (" The answer shows the token once; put it where the configuration says "
                 "%s." % (endpoints.TOKEN,))
    if needs_receiver and target.receiver == endpoints.RECEIVER:
        step += (" Put the `receiver.id` of the answer where the configuration says %s."
                 % (endpoints.RECEIVER,))
    return step


def _bucket_step(source: SourceType, target: _Target, prefix: str,
                 key_regex: Optional[str] = None) -> str:
    """`key_regex` is for a tool that names its files in another way than the source
    type expects: without it the connection would skip every file the tool writes."""
    fields = "\"source_type\": \"%s\", \"method\": \"s3\", \"prefix\": \"%s\"" % (
        source.id, prefix)
    why = ""
    if key_regex is not None:
        fields += ", \"key_regex\": %s" % (json.dumps(key_regex),)
        why = (" Keep `key_regex`: without it the connection reads only files named the "
               "way %s's own delivery names them, and skips these." % (vendor_of(source.id),))
    return ("Create a bucket connection for %s: POST %s/v1/storage-accounts/link with the "
            "bucket returns what creates a read-only role, then POST %s/v1/connections "
            "with {%s} and the storage account.%s GET %s/v1/sources/%s shows every field."
            % (source.title, target.base, target.base, fields, why, target.base, source.id))


def _confirm_step(source: SourceType, target: _Target) -> str:
    return ("Confirm that events arrive: search for _type=\"%s\", or read GET "
            "%s/v1/connections/<connection id>/health." % (source.id, target.base))


def _path_steps(source: SourceType, path: str) -> List[str]:
    steps = []
    if source.id in _FILE_HINTS:
        steps.append(_FILE_HINTS[source.id])
    if not source.id.startswith("custom:"):
        steps.append("Check the path. %s is the usual place of %s; change it if yours "
                     "differs." % (path, source.title))
    return steps


# -- collectors that send to a protocol endpoint ----------------------------------------


def _vector_hec(source: SourceType, target: _Target, path: str,
                as_json: bool) -> Dict[str, Any]:
    document: Dict[str, Any] = {
        "sources": {"logs": {"type": "file", "include": [path], "read_from": "end"}}}
    feeds = "logs"
    if as_json:
        # One JSON object per line becomes the event itself, as the source type expects.
        document["transforms"] = {"events": {"type": "remap", "inputs": ["logs"],
                                             "source": ". = parse_json!(.message)"}}
        feeds = "events"
    # The text codec sends the line alone, which Trailgrep reads as `message`. An empty
    # `timestamp_key` leaves a field named timestamp in the event, where the source
    # type looks for it, and sends no reading time in its place.
    document["sinks"] = {"trailgrep": {
        "type": "splunk_hec_logs", "inputs": [feeds], "endpoint": target.base,
        "default_token": target.token,
        "encoding": {"codec": "json" if as_json else "text"}, "timestamp_key": "",
        "compression": "gzip",
        "acknowledgements": {"indexer_acknowledgements_enabled": False}}}
    steps = [_push_step(source, target)] + _path_steps(source, path) + [
        "Save the configuration as /etc/vector/vector.yaml, or add its parts to the one "
        "you have, and restart Vector.",
        _confirm_step(source, target)]
    return _made("vector", "vector", "Vector: tail the file and send it over Splunk HEC",
                 "hec", "yaml",
                 _yaml(document, "Vector: %s to Trailgrep over Splunk HEC." % (source.title,)),
                 steps,
                 "https://vector.dev/docs/reference/configuration/sinks/splunk_hec_logs/")


def _fluent_bit_hec(source: SourceType, target: _Target, path: str,
                    as_json: bool) -> Dict[str, Any]:
    tail: Dict[str, Any] = {"name": "tail", "tag": "trailgrep.%s" % (_slug(source.id),),
                            "path": path,
                            "db": "/var/lib/fluent-bit/trailgrep-%s.db" % (_slug(source.id),)}
    document: Dict[str, Any] = {"service": {"flush": 5}}
    if as_json:
        document["parsers"] = [{"name": "json", "format": "json"}]
        tail["parser"] = "json"
    else:
        tail["key"] = "message"     # the name Trailgrep reads a plain line from
    document["pipeline"] = {
        "inputs": [tail],
        "outputs": [{"name": "splunk", "match": "trailgrep.*", "host": target.host,
                     "port": target.port, "tls": target.tls,
                     "splunk_token": target.token, "splunk_send_raw": False,
                     "compress": "gzip"}]}
    steps = [_push_step(source, target)] + _path_steps(source, path) + [
        "Save the configuration as /etc/fluent-bit/fluent-bit.yaml and start Fluent Bit "
        "with `fluent-bit -c /etc/fluent-bit/fluent-bit.yaml`. The folder of the `db` "
        "file must exist.",
        _confirm_step(source, target)]
    return _made("fluent_bit", "fluent_bit",
                 "Fluent Bit: tail the file and send it over Splunk HEC", "hec", "yaml",
                 _yaml(document,
                       "Fluent Bit: %s to Trailgrep over Splunk HEC." % (source.title,)),
                 steps, "https://docs.fluentbit.io/manual/pipeline/outputs/splunk")


def _otel_hec(source: SourceType, target: _Target, path: str,
              as_json: bool) -> Dict[str, Any]:
    filelog: Dict[str, Any] = {"include": [path], "start_at": "end",
                               "include_file_name": False}
    if as_json:
        filelog["operators"] = [{"type": "json_parser", "parse_to": "body"}]
    document = {
        "receivers": {"filelog": filelog},
        "exporters": {"splunk_hec/trailgrep": {
            "token": target.token, "endpoint": target.doors["splunk_hec"]["url"]}},
        "service": {"pipelines": {"logs": {"receivers": ["filelog"],
                                           "exporters": ["splunk_hec/trailgrep"]}}}}
    steps = [_push_step(source, target)] + _path_steps(source, path) + [
        "Save the configuration and start the contrib distribution with `otelcol-contrib "
        "--config <file>`. The core distribution has neither of the two components.",
        _confirm_step(source, target)]
    note = ("The Splunk HEC exporter is used, not OTLP, because an OTLP log record "
            "reaches Trailgrep wrapped in `body` and `attributes` and this source type "
            "reads the event itself.")
    if as_json:
        note += (" That the exporter sends a parsed body as a JSON object was read from "
                 "its source, not from its README.")
    return _made("otel_collector", "otel_collector",
                 "OpenTelemetry Collector: filelog receiver to the Splunk HEC exporter",
                 "hec", "yaml",
                 _yaml(document, "OpenTelemetry Collector (contrib): %s to Trailgrep over "
                                 "Splunk HEC." % (source.title,)),
                 steps, "https://github.com/open-telemetry/opentelemetry-collector-contrib/"
                        "tree/main/exporter/splunkhecexporter", note=note)


def _otlp(source: SourceType, target: _Target) -> Dict[str, Any]:
    steps = [_push_step(source, target, needs_receiver=True),
             "Point your OpenTelemetry SDKs or other collectors at this collector's OTLP "
             "receiver, or put any other log receiver in the pipeline: journald, "
             "Kubernetes events and objects, the Windows event log.",
             "Save the configuration and start the collector with `otelcol-contrib "
             "--config <file>`.",
             _confirm_step(source, target)]
    return _made("otel_collector_otlp", "otel_collector",
                 "OpenTelemetry Collector: any log pipeline over OTLP/HTTP", "otlp", "yaml",
                 "# OpenTelemetry Collector: logs to Trailgrep over OTLP/HTTP.\n"
                 + target.snippet("otlp", "otel_collector"), steps,
                 "https://github.com/open-telemetry/opentelemetry-collector/tree/main/"
                 "exporter/otlphttpexporter",
                 note="Each log record becomes one event with `body`, `attributes` and "
                      "`resource`. Collectors from 2026 on also know this exporter as "
                      "otlp_http.")


def _winlogbeat(source: SourceType, target: _Target) -> Dict[str, Any]:
    channel = WINDOWS_CHANNELS[source.id]
    document: Dict[str, Any] = {"winlogbeat.event_logs": [{"name": channel}]}
    # The output is the one the Elasticsearch-compatible door shows for every Beat.
    document.update(yaml.safe_load(target.snippet("elastic", "filebeat")))
    steps = [_push_step(source, target, needs_receiver=True),
             "Install the Winlogbeat build whose name ends in -oss on the Windows host. "
             "Reading the Security channel needs an account that may read it; the "
             "service runs as Local System by default.",
             "Save the configuration as winlogbeat.yml in the Winlogbeat folder and "
             "start the service.",
             _confirm_step(source, target)]
    return _made("winlogbeat", "winlogbeat",
                 "Winlogbeat: the %s channel to the Elasticsearch-compatible endpoint"
                 % (channel,), "elastic", "yaml",
                 _yaml(document, "Winlogbeat: %s to Trailgrep." % (source.title,)), steps,
                 "https://www.elastic.co/guide/en/beats/winlogbeat/current/"
                 "configuration-winlogbeat-options.html",
                 note="Trailgrep's Windows source types read Winlogbeat's field layout "
                      "(`winlog.event_id`, `winlog.event_data`). Other agents name the "
                      "fields differently and are not offered here.")


def _rsyslog(source: SourceType, target: _Target) -> Dict[str, Any]:
    door = target.doors["syslog"]
    conf = target.snippet("syslog", "rsyslog")
    if source.id == "syslog:rfc3164":
        conf = conf.replace("RSYSLOG_SyslogProtocol23Format",
                            "RSYSLOG_TraditionalForwardFormat")
    text = "\n".join(["sudo tee /etc/rsyslog.d/60-trailgrep.conf >/dev/null <<'EOF'", conf,
                      "EOF", "sudo systemctl restart rsyslog"])
    port = door["address"].rsplit(":", 1)[-1]
    listener = json.dumps({"name": source.title, "protocol": door["protocol"],
                           "port": int(port), "receiver_id": target.receiver})
    steps = [_push_step(source, target),
             "Create a syslog listener bound to that connection: POST "
             "%s/v1/intake/listeners with %s. Limit who may send with its `allow` list."
             % (target.base, listener),
             "Run the commands on every host that should forward its log. They write one "
             "file and restart rsyslog.",
             _confirm_step(source, target)]
    return _made("rsyslog", "rsyslog", "rsyslog: forward to a Trailgrep syslog listener",
                 "syslog", "shell", text, steps, "https://www.rsyslog.com/doc/",
                 note="Syslog carries no token. The listener's allow list and, on a "
                      "network that is not yours, protocol tls decide who may send.")


# -- collectors that write files to a bucket --------------------------------------------


def _vector_bucket(source: SourceType, target: _Target, path: str) -> Dict[str, Any]:
    prefix = "%s/" % (_slug(source.id),)
    document = {
        "sources": {"logs": {"type": "file", "include": [path], "read_from": "end"}},
        "sinks": {"bucket": {
            "type": "aws_s3", "inputs": ["logs"], "bucket": "<bucket name>",
            "region": "<bucket region>", "key_prefix": prefix + "date=%F/",
            "compression": "gzip", "encoding": {"codec": "text"},
            "framing": {"method": "newline_delimited"}}}}
    steps = _path_steps(source, path) + [
        "Put your bucket and its region in. Vector signs in to AWS the usual way: an "
        "instance role, or the environment variables of an access key that may call "
        "s3:PutObject on the prefix.",
        "Save the configuration as /etc/vector/vector.yaml and restart Vector. It "
        "writes a gzip file of unchanged lines every five minutes.",
        _bucket_step(source, target, prefix),
        _confirm_step(source, target)]
    return _made("vector_bucket", "vector",
                 "Vector: tail the file and write it to a bucket Trailgrep reads",
                 "bucket", "yaml",
                 _yaml(document, "Vector: %s to a bucket that Trailgrep reads."
                       % (source.title,)),
                 steps, "https://vector.dev/docs/reference/configuration/sinks/aws_s3/",
                 note="Vector has sinks of the same shape for Cloud Storage "
                      "(gcp_cloud_storage) and Azure Blob Storage (azure_blob).")


def _rclone(source: SourceType, target: _Target) -> Dict[str, Any]:
    folder, pattern = WHOLE_FILES[source.id]
    prefix = "zeek/" if source.id.startswith("zeek:") else "%s/" % (_slug(source.id),)
    text = "\n".join([
        "# rclone: copy finished %s files to a bucket that Trailgrep reads." % (source.title,),
        "# Run it from cron or a systemd timer, for example every five minutes.",
        "REMOTE=\"logs\"                 # a remote made with: rclone config",
        "BUCKET=\"example-logs-bucket\"",
        "rclone copy \"%s\" \"$REMOTE:$BUCKET/%s\" --include \"%s\" --min-age 2m"
        % (folder, prefix, pattern)])
    steps = [
        "Create an rclone remote for your storage with `rclone config`, and set REMOTE and "
        "BUCKET in the commands.",
        "Check the folder and the pattern. %s is the default; files newer than two "
        "minutes are left for the next run, so a file is copied once it is complete."
        % (folder,),
        "Run the command from a timer. It copies only files the bucket does not have "
        "yet and keeps their names.",
        _bucket_step(source, target, prefix),
        _confirm_step(source, target)]
    note = ("These logs must arrive as whole files: every file starts with the header "
            "that names its columns, so a collector that ships single lines would lose "
            "it.")
    if source.id.startswith("zeek:"):
        note += " The five Zeek source types can share the zeek/ prefix."
    return _made("rclone", "rclone", "rclone: copy whole files to a bucket Trailgrep reads",
                 "bucket", "shell", text, steps,
                 "https://rclone.org/commands/rclone_copy/", note=note)


def _grove(source: SourceType, target: _Target) -> Dict[str, Any]:
    connector = GROVE_CONNECTORS[source.id]
    document = {"name": _slug(source.id), "connector": connector,
                "identity": "<the identity this connector asks for>",
                "key": "<the API credential>"}
    prefix = "logs/%s/" % (connector,)
    text = "\n".join([
        "# Grove: collect %s and write it to a bucket that Trailgrep reads." % (source.title,),
        "mkdir -p grove/config grove/cache",
        "cat > grove/config/%s.json <<'EOF'" % (_slug(source.id),),
        _json(document),
        "EOF",
        "export GROVE_CONFIG_HANDLER=local_file",
        "export GROVE_CONFIG_LOCAL_FILE_PATH=\"$PWD/grove/config/\"",
        "export GROVE_CACHE_HANDLER=local_file",
        "export GROVE_CACHE_LOCAL_FILE_PATH=\"$PWD/grove/cache/\"",
        "export GROVE_OUTPUT_HANDLER=aws_s3",
        "export GROVE_OUTPUT_AWS_S3_BUCKET=\"example-logs-bucket\"",
        "export GROVE_OUTPUT_AWS_S3_BUCKET_REGION=\"us-east-1\"",
        "grove"])
    steps = [
        "Install Grove where it can reach the vendor's API and your bucket: `pip install "
        "grove` in a virtual environment (Python 3.10 or later).",
        "Fill in `identity` and `key` of the configuration document as the page of the "
        "%s connector says, and set the bucket and its region." % (connector,),
        "Run the commands. Grove keeps its place in the cache folder and writes gzip "
        "files of JSON lines under %s<identity>/." % (prefix,),
        # A source type with a key pattern of its own expects the names of the vendor's
        # delivery. Grove's names differ, so the connection is told to read Grove's files.
        _bucket_step(source, target, prefix,
                     key_regex=GROVE_KEY_REGEX if source.key_regex else None),
        _confirm_step(source, target)]
    if source.id in _GROVE_ALSO:
        steps.insert(2, _GROVE_ALSO[source.id])
    return _made("grove", "grove", "Grove: collect the audit log and write it to a bucket",
                 "bucket", "shell", text, steps,
                 "https://hashicorp-forge.github.io/grove/configuration.html",
                 note="Grove adds its own bookkeeping object to every event. For "
                      "production keep the credential in one of Grove's secret backends, "
                      "not in the document.")


# -- the vendor's own delivery, and the fallback ----------------------------------------


def _vendor_writes_bucket(source_id: str) -> bool:
    return (source_id in _VENDOR_BUCKET_IDS
            or source_id.split(":", 1)[0] in _VENDOR_BUCKET_PREFIXES)


def _vendor_bucket(source: SourceType, target: _Target,
                   shown_for: Optional[SourceType] = None) -> Dict[str, Any]:
    detail = method_details(source, "s3")
    kind = default_storage_type(source.id)
    storage = [found for found in detail["storage_types"] if found["type"] == kind][0]
    steps = list(storage["prepare"]) + [
        "Check the body with POST %s/v1/connections/test, then create the connection "
        "with POST %s/v1/connections and the same body." % (target.base, target.base),
        _confirm_step(source, target)]
    note = None
    if shown_for is not None:
        note = ("These are the same logs exported to storage. They arrive as the source "
                "type %s, with that type's field names and rules, not as %s."
                % (source.id, shown_for.id))
    return _made("vendor_bucket" if shown_for is None else "vendor_export", "vendor",
                 "%s writes the logs to %s; Trailgrep reads them there"
                 % (vendor_of(source.id), storage["label"]),
                 "bucket", "json", _json(storage["request"]), steps,
                 "docs/site/ingestion/storage/index.md", note=note,
                 source_type=source.id if shown_for is not None else None,
                 recommendable=shown_for is None)


def _vendor_posts(source: SourceType) -> bool:
    """True when the source's own guide says how the vendor posts to a push receiver.
    A source that is only delivered as files has the same guide for both ways."""
    if "s3" not in source.connection:
        return True
    return any("push receiver" in step for step in method_details(source, "push")["prepare"])


def _vendor_push(source: SourceType, target: _Target) -> Dict[str, Any]:
    webhook = target.push["senders"]["webhook"]
    hec = target.push["senders"]["splunk_hec"]
    document = {"url": webhook["url"], "method": webhook["method"],
                "headers": webhook["headers"],
                "splunk_hec": {"url": hec["url"], "token": hec["token"]}}
    steps = [_push_step(source, target, needs_receiver=True)]
    steps += method_details(source, "push")["prepare"]
    steps.append(_confirm_step(source, target))
    return _made("vendor_push", "vendor",
                 "%s posts the events to a Trailgrep endpoint" % (vendor_of(source.id),),
                 "http", "json", _json(document), steps,
                 "docs/site/ingestion/http-push.md",
                 note="Use `url` and the header for a webhook, or the `splunk_hec` pair "
                      "where the vendor offers a Splunk HTTP Event Collector "
                      "destination.")


def _built_in(source: SourceType, target: _Target) -> Dict[str, Any]:
    detail = method_details(source, "pull")
    steps = list(detail["prepare"]) + [
        "Check the body with POST %s/v1/connections/test, then create the connection "
        "with POST %s/v1/connections and the same body." % (target.base, target.base),
        _confirm_step(source, target)]
    return _made("built_in", "trailgrep",
                 "Trailgrep's built-in collector polls the %s API" % (vendor_of(source.id),),
                 "pull", "json", _json(detail["request"]), steps,
                 "docs/site/ingestion/api-pull.md",
                 note="The fallback: Trailgrep maintains this integration itself, and "
                      "every built-in collector is beta.")


# -- one source type ---------------------------------------------------------------------


def _candidates(source: SourceType, target: _Target) -> List[Dict[str, Any]]:
    """Every recipe of a source type, in the order of preference."""
    sid = source.id
    methods = methods_of(source)
    found: List[Dict[str, Any]] = []
    if "s3" in methods and _vendor_writes_bucket(sid):
        found.append(_vendor_bucket(source, target))
    if sid in WINDOWS_CHANNELS:
        found.append(_winlogbeat(source, target))
    if sid == "syslog:rfc5424":
        found.append(_rsyslog(source, target))
    path = JSON_FILES.get(sid) or TEXT_FILES.get(sid)
    if path:
        as_json = sid in JSON_FILES
        found += [_vector_hec(source, target, path, as_json),
                  _fluent_bit_hec(source, target, path, as_json),
                  _otel_hec(source, target, path, as_json)]
        if sid == "custom:json":
            found.append(_otlp(source, target))
        if sid == "syslog:rfc3164":
            found.append(_rsyslog(source, target))
        found.append(_vector_bucket(source, target, path))
    if sid in BUCKET_TEXT_FILES:
        found.append(_vector_bucket(source, target, BUCKET_TEXT_FILES[sid]))
    if sid in WHOLE_FILES:
        found.append(_rclone(source, target))
    hosted = path or sid in WINDOWS_CHANNELS or sid.startswith("syslog:")
    if "push" in methods and not hosted and _vendor_posts(source):
        found.append(_vendor_push(source, target))
    if sid in GROVE_CONNECTORS:
        found.append(_grove(source, target))
    if sid in SEE_ALSO:
        other = get_source(SEE_ALSO[sid])
        if other is not None:
            found.append(_vendor_bucket(other, target, shown_for=source))
    if sid in COLLECTORS:
        found.append(_built_in(source, target))
    return found


def _availability(source: SourceType, recipe: Dict[str, Any]) -> Optional[str]:
    """None when the recipe works today, else why it does not."""
    lands_on = _LANDS_ON[recipe["route"]]
    landing = get_source(recipe["source_type"]) if recipe["source_type"] else source
    allowed = methods_of(landing) if landing is not None else []
    if lands_on in allowed:
        return None
    return ("%s accepts only %s connections today, so Trailgrep refuses the %s "
            "connection this recipe ends at. Until the source type accepts it, files "
            "written by this collector can be indexed as custom:json, without this "
            "source type's field names and rules."
            % (source.title, " and ".join(_METHOD_WORDS[name] for name in allowed
                                          if name != "stream") or "no",
               _METHOD_WORDS[lands_on]))


def _missing(source_id: Any) -> ConnectionsError:
    return ConnectionsError(
        "There is no source type with the id %s.%s GET /v1/sources lists them, and ?q= "
        "searches by name, id or vendor." % (source_id, did_you_mean(source_id)),
        "not_found", 404, suggestions=suggest(source_id) or None)


def recipes_for(source_type: str, public_url: Optional[str] = None,
                token: Optional[str] = None,
                receiver_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """The ways to bring one source type in, the recommended one first.

    public_url: where senders reach this deployment; None leaves `<host>` in the text.
    token: the token of a push connection, when the caller has just created one. It is
        put into the configurations; without it they carry `<token>`.
    receiver_id: the receiver of a push connection; without it the two endpoints that
        need one carry `<receiver_id>`.

    Each entry has `id`, `tool`, `tool_name`, `title`, `licence`, `home`, `kind`
    (collector, vendor or built_in), `route` and `route_id` (where the data lands),
    `lands_on` (the connection method), `source_type` (the type the connection has),
    `available` with `unavailable_reason`, `recommended` (true for exactly one),
    `language`, `text`, `steps`, `note`, `docs_url` and `token_included`.

    Raises a 404 `ConnectionsError` for an id the catalog does not have.
    """
    source = get_source(source_type) if isinstance(source_type, str) else None
    if source is None:
        raise _missing(source_type)
    target = _Target(public_url, token, receiver_id)
    entries: List[Dict[str, Any]] = []
    for recipe in _candidates(source, target):
        tool = TOOLS[recipe["tool"]]
        reason = _availability(source, recipe)
        kind = {"vendor": "vendor", "trailgrep": "built_in"}.get(recipe["tool"], "collector")
        entries.append({
            "id": recipe["id"], "tool": recipe["tool"], "tool_name": tool["name"],
            "title": recipe["title"], "licence": tool["licence"], "home": tool["home"],
            "kind": kind, "route": ROUTES[recipe["route"]], "route_id": recipe["route"],
            "lands_on": _LANDS_ON[recipe["route"]],
            "source_type": recipe["source_type"] or source.id,
            "available": reason is None, "unavailable_reason": reason,
            "recommended": False, "_recommendable": recipe["recommendable"],
            "language": recipe["language"], "text": recipe["text"],
            "steps": recipe["steps"], "note": recipe["note"],
            "docs_url": recipe["docs_url"],
            "token_included": target.token_included and target.token in recipe["text"],
        })
    usable = [entry for entry in entries if entry["available"] and entry["_recommendable"]]
    chosen = (usable or entries)[0]
    chosen["recommended"] = True
    for entry in entries:
        del entry["_recommendable"]
    entries.sort(key=lambda entry: not entry["recommended"])  # stable: the rest keep order
    return entries


def answer(source_type: str, public_url: Optional[str] = None,
           receiver_id: Optional[str] = None) -> Dict[str, Any]:
    """The reply of `GET /v1/sources/{id}/recipes`. The token is always a placeholder:
    the server keeps only its hash."""
    if receiver_id is not None and not _RECEIVER_ID.match(receiver_id):
        raise bad("`receiver_id` must be the id of a push connection's receiver, such as "
                  "cr_01J...; leave it out for configurations with a placeholder.",
                  field="receiver_id")
    items = recipes_for(source_type, public_url, None, receiver_id)
    used = []
    for item in items:
        if item["tool"] not in used:
            used.append(item["tool"])
    return {"source_type": get_source(source_type).id, "items": items, "next": None,
            "total": len(items),
            "recommended": items[0]["id"],
            "tools": {name: dict(TOOLS[name]) for name in used},
            "placeholders": dict(endpoints.PLACEHOLDERS),
            "docs": DOCS_PAGE}


# -- every source type ------------------------------------------------------------------


def coverage(public_url: Optional[str] = None) -> List[Dict[str, Any]]:
    """The recommended route of every source type in the catalog, sorted by id.

    Each row has `source_type`, `title`, `category`, `tool`, `tool_name`, `kind`,
    `route`, `route_id`, `alternatives` (the tool names of the other recipes that work
    today) and `waiting` (the tool names of recipes that cannot be used until the source
    type accepts their kind of connection).
    """
    rows = []
    for source in sorted(list_sources(), key=lambda found: found.id):
        entries = recipes_for(source.id, public_url)
        first = entries[0]
        rows.append({
            "source_type": source.id, "title": source.title, "category": source.category,
            "tool": first["tool"], "tool_name": first["tool_name"], "kind": first["kind"],
            "route": first["route"], "route_id": first["route_id"],
            "alternatives": _names(entry for entry in entries[1:] if entry["available"]
                                   and entry["tool"] != first["tool"]),
            "waiting": _names(entry for entry in entries[1:] if not entry["available"]),
        })
    return rows


def _names(entries: Any) -> List[str]:
    found: List[str] = []
    for entry in entries:
        if entry["tool_name"] not in found:
            found.append(entry["tool_name"])
    return found


def coverage_markdown() -> str:
    """`coverage()` as the Markdown table of the documentation page. A test compares the
    page with this text, so the two cannot drift."""
    lines = ["| Source type | Recommended | Lands on | Also works | Waiting for the source "
             "type |", "|---|---|---|---|---|"]
    for row in coverage():
        lines.append("| `%s` | %s | %s | %s | %s |" % (
            row["source_type"], row["tool_name"], ROUTE_SHORT[row["route_id"]],
            ", ".join(row["alternatives"]) or "-", ", ".join(row["waiting"]) or "-"))
    return "\n".join(lines)


def coverage_summary() -> Dict[str, int]:
    """How many source types are recommended to arrive by each kind of route."""
    counts: Dict[str, int] = {kind: 0 for kind in KINDS}
    for row in coverage():
        counts[row["kind"]] += 1
    return counts


__all__ = ["DOCS_PAGE", "KINDS", "LANGUAGES", "ROUTES", "ROUTE_SHORT", "TOOLS", "answer",
           "coverage",
           "coverage_markdown", "coverage_summary", "recipes_for"]
