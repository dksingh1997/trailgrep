"""The catalog: every source type, how it connects and what the setup flow asks for.

Built from the source registry (`trailgrep.sources`) and the collector registry
(`trailgrep.collect`), so a source or collector added there appears here without a change.
What those registries do not know (the vendor's name, where a credential is created,
which permission it needs) comes from the small tables below, with a fallback that is
derived from the collector's own field hints.
"""

from __future__ import annotations

import fnmatch
import os
import re
import threading
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

from trailgrep.collect import COLLECTORS
from trailgrep.sources import SourceType, get_source, list_sources, reads_files

from . import guide

METHODS = ("s3", "pull", "push", "stream")
METHOD_LABELS = {"s3": "S3", "pull": "API pull", "push": "push", "stream": "stream"}
SETUP_MINUTES = {"s3": 10, "pull": 5, "push": 3, "stream": 10}
RUNNING_COST = {
    "s3": "Nothing is called on the vendor's side. Trailgrep reads the notification queue, or "
          "lists the prefix once a minute without one; AWS bills those S3 and SQS requests "
          "to the bucket's account.",
    "pull": "One API request per page of events, once a minute by default. Trailgrep waits "
            "when the vendor asks it to slow down.",
    "push": "Nothing is polled. The sender decides how much arrives.",
    "stream": "One read per shard or partition per tick; the stream's owner pays for reads.",
}

VENDORS = {
    "1password": "1Password", "apache": "Apache", "atlassian": "Atlassian",
    "auth0": "Okta (Auth0)", "aws": "Amazon Web Services", "azure": "Microsoft",
    "cloudflare": "Cloudflare", "crowdstrike": "CrowdStrike", "custom": "Custom",
    "duo": "Cisco Duo", "entra": "Microsoft", "falco": "Falco", "fastly": "Fastly",
    "gcp": "Google Cloud", "github": "GitHub", "gitlab": "GitLab", "google": "Google",
    "jamf": "Jamf", "k8s": "Kubernetes", "lacework": "Lacework", "linux": "Linux",
    "m365": "Microsoft", "nginx": "nginx", "notion": "Notion", "okta": "Okta",
    "openai": "OpenAI",
    "osquery": "osquery", "ossec": "OSSEC", "sentinelone": "SentinelOne", "slack": "Slack",
    "sophos": "Sophos", "sublime": "Sublime Security", "suricata": "Suricata",
    "snowflake": "Snowflake", "syslog": "Syslog", "tailscale": "Tailscale",
    "teleport": "Teleport", "wazuh": "Wazuh", "windows": "Microsoft", "wiz": "Wiz",
    "zeek": "Zeek",
}

# Where each vendor's credential is created: (console path, link or None). Links are
# given only for pages whose address does not depend on the customer's tenant.
WHERE = {
    "okta": ("Okta admin console: Security > API > Tokens", None),
    "github": ("GitHub: Settings > Developer settings > Personal access tokens",
               "https://github.com/settings/tokens"),
    "slack": ("Slack API: Your Apps > OAuth & Permissions", "https://api.slack.com/apps"),
    "atlassian": ("Atlassian Administration: Settings > API keys",
                  "https://admin.atlassian.com"),
    "duo": ("Duo Admin Panel: Applications > Protect an Application > Admin API",
            "https://admin.duosecurity.com"),
    "1password": ("1Password: Integrations > Directory > Events Reporting", None),
    "crowdstrike": ("Falcon console: Support and resources > API clients and keys", None),
    "sentinelone": ("SentinelOne console: Settings > Users > Service Users", None),
    "jamf": ("Jamf Account: Integrations (audit), or Jamf Pro: Settings > API roles and "
             "clients (inventory)", None),
    "sophos": ("Sophos Central: Global Settings > API Credentials Management",
               "https://central.sophos.com"),
    "sublime": ("Sublime Security: Automate > API", None),
    "lacework": ("Lacework console: Settings > API keys", None),
    "google": ("Google Cloud console: IAM & Admin > Service accounts > Keys",
               "https://console.cloud.google.com/iam-admin/serviceaccounts"),
    "entra": ("Microsoft Entra admin center: App registrations > Certificates & secrets",
              "https://entra.microsoft.com"),
    "m365": ("Microsoft Entra admin center: App registrations > Certificates & secrets",
             "https://entra.microsoft.com"),
    "gitlab": ("GitLab: the group's Settings > Access tokens", None),
    "openai": ("OpenAI platform: Organization settings > Admin keys",
               "https://platform.openai.com/settings/organization/admin-keys"),
    "snowflake": ("Snowsight: Users & roles > the service user > Programmatic access "
                  "tokens", None),
    "tailscale": ("Tailscale admin console: Settings > OAuth clients",
                  "https://login.tailscale.com/admin/settings/oauth"),
    "wiz": ("Wiz portal: Settings > Access management > Service accounts", None),
}

# Permissions that the collector's field hints do not spell out.
PULL_PERMISSIONS = {
    "okta:system": ["An API token created by a user with the Read-only Administrator role. "
                    "The token can read the System Log and change nothing."],
    "duo:auth": ["An Admin API application with only the \"Grant read log\" permission."],
    "duo:admin": ["An Admin API application with only the \"Grant read log\" permission."],
    "1password:events": ["An Events Reporting integration token limited to the feeds you "
                         "want: sign-in attempts, item usage, audit events."],
    "atlassian:audit": ["An organisation API key created by an organisation admin. It can "
                        "read the organisation's audit log."],
    "google:workspace": ["Domain-wide delegation of the service account's client ID for "
                         "exactly one scope: https://www.googleapis.com/auth/admin.reports."
                         "audit.readonly.",
                         "The administrator it acts as needs only the Reports privilege; "
                         "not a super admin."],
    "google:alerts": ["Domain-wide delegation of the service account's client ID for "
                      "exactly one scope: https://www.googleapis.com/auth/apps.alerts "
                      "(Google offers no read-only scope for the Alert Center).",
                      "The administrator it acts as needs only Alert Center > View "
                      "access; not a super admin."],
    "wiz:audit": ["A service account of type Custom integration (GraphQL API) with only "
                  "the API scope admin:audit."],
    "wiz:issues": ["A service account of type Custom integration (GraphQL API) with only "
                   "the API scope read:issues."],
    "github:audit": ["A personal access token (classic) with only the read:audit_log "
                     "scope, created by an enterprise owner (or by an organisation owner, "
                     "who also needs read:org)."],
    "slack:audit": ["A user token of the organisation owner with only the auditlogs:read "
                    "scope, from an app installed on the Enterprise Grid organisation."],
    "crowdstrike:events": ["An API client with only the scope Event streams: Read."],
    "sentinelone:activities": ["A service user with the Viewer role."],
    "sentinelone:threats": ["A service user with the Viewer role."],
    "openai:audit": ["An Admin API key. OpenAI cannot limit it to reading audit logs, so "
                     "create one only for Trailgrep and delete it when the source is removed."],
}

# Fields a collector takes as optional because code may hand it a token provider
# instead, but that the setup flow always needs.
FLOW_REQUIRED = frozenset((("google", "service_account_json"), ("google", "admin_email"),
                           ("snowflake", "token")))
# The requests of the setup flow, in order, per way of connecting.
FLOW = {
    "s3": ["POST /v1/storage-accounts/link with the bucket: the external ID and the "
           "launch link that creates the role",
           "POST /v1/connections/test with the request below: each access check, and "
           "what to change when one fails",
           "POST /v1/connections/preview with the same body (optional): how the newest "
           "files parse",
           "POST /v1/connections with the same body and a name; add \"backfill\": "
           "{\"last\": \"7d\"} to read the files of the last 7 days that are already "
           "there"],
    "pull": ["POST /v1/connections/test with the request below: the fields are checked "
             "and one page is read from the vendor",
             "POST /v1/connections with the same body: the first poll runs within 10 "
             "seconds"],
    "push": ["POST /v1/connections with the request below: the reply holds the endpoint, "
             "the token (once) and ready sender settings",
             "Send one event with the `curl` command of the reply, then point the "
             "sender at the endpoint"],
    "stream": ["POST /v1/connections/test with the request below: the shards or topic "
               "partitions Trailgrep can see",
               "POST /v1/connections with the same body: reading starts at the newest "
               "record"],
}

S3_PERMISSIONS = [
    "s3:ListBucket on the bucket (limited to the prefix when you give one)",
    "s3:GetObject on the objects under the prefix",
    "kms:Decrypt on the key, only when the bucket encrypts with a KMS key",
    "sqs:ReceiveMessage, sqs:DeleteMessage, sqs:ChangeMessageVisibility and "
    "sqs:GetQueueAttributes on the notification queue, when you use one",
]
STREAM_PERMISSIONS = [
    "Kinesis: kinesis:ListShards, kinesis:GetShardIterator and kinesis:GetRecords on the "
    "stream",
    "Kafka: Describe and Read on the topics for the user or role Trailgrep signs in as",
]
_PERMISSION_WORDS = re.compile(r"scope|role|permission|privilege|read-only|read only", re.I)


def _field(name: str, label: str, hint: str, secret: bool = False, required: bool = True,
           where: Optional[str] = None, where_url: Optional[str] = None,
           default: Any = None, generated: bool = False,
           example: Optional[str] = None) -> Dict[str, Any]:
    """One field of the Authorize step. `example` shows what a value looks like (for a
    secret: its shape) and `where` says where to find it; neither is ever empty in the
    catalog."""
    return {"name": name, "label": label, "hint": hint, "example": example,
            "secret": secret, "required": required, "default": default, "where": where,
            "where_url": where_url, "generated": generated}


def _guided(fields: List[Dict[str, Any]], table: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Fill `example` and `where` of fixed field lists from a guide table."""
    for field in fields:
        example, where = table[field["name"]]
        field["example"] = field["example"] or example
        field["where"] = field["where"] or where
    return fields


S3_FIELDS = [
    _field("bucket", "Bucket name", "The bucket the logs are delivered to, without s3://.",
           where="AWS console: S3 > Buckets"),
    _field("prefix", "Key prefix", "Only keys under this prefix are read. Discover proposes "
           "one for each kind of log it recognises.", required=False),
    _field("region", "Bucket region", "For example us-east-1. Trailgrep finds it when you "
           "leave this empty.", required=False),
    _field("external_id", "External ID", "Generated by Trailgrep and already filled in to the "
           "launch link, the Terraform snippet and the commands.", generated=True),
    _field("role_arn", "Role ARN", "The RoleArn output of the stack you create with the "
           "link, the snippet or the commands on this step.",
           where="AWS console: CloudFormation > your stack > Outputs"),
    _field("queue_url", "Notification queue URL", "The QueueUrl output. With it new files "
           "are read within seconds; without it Trailgrep lists the prefix once a minute.",
           required=False, where="AWS console: CloudFormation > your stack > Outputs"),
]
_guided(S3_FIELDS, guide.S3_FIELD_GUIDE)
# The same step for a Google Cloud Storage bucket and for an Azure container. A bucket
# connection (method `s3`) reads either; `storage_types` below shows them next to S3.
GCS_FIELDS = [
    _field("bucket", "Bucket name", "The Cloud Storage bucket the logs are written to, "
           "without gs://."),
    _field("prefix", "Object name prefix", "Only objects whose name starts with this are "
           "read. Discover proposes one for each kind of log it recognises.",
           required=False),
    _field("access_key_id", "HMAC access ID", "The access ID of an HMAC key of a service "
           "account that may read the bucket. A service-account JSON key file cannot be "
           "used."),
    _field("secret_access_key", "HMAC secret", "The secret of the same HMAC key. Trailgrep "
           "stores it encrypted and never shows it again.", secret=True),
    _field("endpoint", "Endpoint", "Leave empty for Google Cloud Storage. Set it only for "
           "a private endpoint that speaks the same XML API.", required=False),
]
_guided(GCS_FIELDS, guide.GCS_FIELD_GUIDE)
AZURE_FIELDS = [
    _field("account", "Storage account", "The name of the Azure storage account that "
           "holds the logs."),
    _field("container", "Container", "The container the logs are in."),
    _field("prefix", "Blob name prefix", "Only blobs whose name starts with this are read. "
           "Leave empty to read the whole container.", required=False),
    _field("sas_token", "SAS token", "A shared access signature for the container with "
           "read and list permission. Send this or the account key, not both. Trailgrep "
           "stores it encrypted and never shows it again.", secret=True, required=False),
    _field("account_key", "Account key", "The storage account key, in place of a SAS "
           "token. It can read and write the whole storage account, so prefer a SAS "
           "token.", secret=True, required=False),
    _field("endpoint", "Endpoint", "Leave empty for the public Azure cloud. Set it for a "
           "sovereign cloud.", required=False),
]
_guided(AZURE_FIELDS, guide.AZURE_FIELD_GUIDE)
GCS_PERMISSIONS = [
    "storage.objects.list on the bucket and storage.objects.get on its objects. Both are "
    "in the role Storage Object Viewer (roles/storage.objectViewer).",
    "Grant that role to one service account, on this one bucket. It allows nothing that "
    "writes or deletes.",
    "The HMAC key belongs to that service account and can do only what the service "
    "account may do.",
]
AZURE_PERMISSIONS = [
    "Read (r) and List (l) on the one container, in a SAS token. It allows nothing that "
    "writes or deletes and cannot reach another container.",
    "The storage account key works in place of a SAS token, but it can read and write "
    "the whole storage account. Use it only where a SAS token is not possible.",
]
STORAGE_LABELS = {"s3": "Amazon S3", "gcs": "Google Cloud Storage",
                  "azure": "Azure Blob Storage"}
_STORAGE_FIELDS = {"gcs": GCS_FIELDS, "azure": AZURE_FIELDS}
_STORAGE_PERMISSIONS = {"gcs": GCS_PERMISSIONS, "azure": AZURE_PERMISSIONS}
_STORAGE_ACCOUNT = {
    "gcs": {"type": "gcs", "bucket": "<bucket name>",
            "access_key_id": "<HMAC access ID>", "secret_access_key": "<HMAC secret>"},
    "azure": {"type": "azure", "account": "<storage account name>",
              "container": "<container name>", "sas_token": "<SAS token>"},
}
_STORAGE_LINK = {
    "gcs": ("POST /v1/storage-accounts/link with \"type\": \"gcs\" and the bucket: the "
            "gcloud commands that create a read-only service account and its HMAC key"),
    "azure": ("POST /v1/storage-accounts/link with \"type\": \"azure\", the storage "
              "account and the container: the az commands that create a read-only SAS "
              "token"),
}


def storage_fields(kind: Any) -> List[Dict[str, Any]]:
    """The Authorize fields of a storage type: `gcs`, `azure`, or S3 for anything else."""
    return _STORAGE_FIELDS.get(kind, S3_FIELDS)


def default_storage_type(source_id: str) -> str:
    """The storage a source's files are normally in: its vendor's own."""
    return {"gcp": "gcs", "azure": "azure"}.get(source_id.split(":", 1)[0], "s3")


def storage_details(kind: str) -> Dict[str, Any]:
    """What is the same for every source read from one kind of storage: its Authorize
    fields, the least-privilege permissions, the requests of the flow and what does not
    work. `POST /v1/storage-accounts/link` answers with it, next to the commands."""
    return {"type": kind, "label": STORAGE_LABELS[kind],
            "fields": [dict(field) for field in _STORAGE_FIELDS[kind]],
            "permissions": list(_STORAGE_PERMISSIONS[kind]),
            "flow": [_STORAGE_LINK[kind]] + list(FLOW["s3"][1:]),
            "limits": list(guide.STORAGE_LIMITS[kind])}


def storage_types(source: SourceType, detail: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The kinds of storage a bucket connection of this source can read, each with what
    to prepare (`prepare`), the body to send (`request`) and the call that returns the
    rest (`link`): the fields, the permissions and the commands that create the
    read-only credential. Every entry has the same keys; for Amazon S3 they repeat the
    method's own. Kept short because it is repeated for every source."""
    found = [{"type": "s3", "label": STORAGE_LABELS["s3"], "prepare": detail["prepare"],
              "request": detail["request"],
              "link": {"method": "POST", "path": "/v1/storage-accounts/link",
                       "body": {"bucket": "<bucket name>"}}}]
    for kind in ("gcs", "azure"):
        account = dict(_STORAGE_ACCOUNT[kind])
        request: Dict[str, Any] = {
            "source_type": source.id, "method": "s3", "name": source.title,
            "storage_account": account,
            "prefix": "<%s name prefix, or empty for the whole %s>"
                      % (("object", "bucket") if kind == "gcs" else ("blob", "container"))}
        link = {name: value for name, value in account.items()
                if name in ("type", "bucket", "account", "container")}
        found.append({
            "type": kind, "label": STORAGE_LABELS[kind],
            "prepare": guide.prepare_storage(source, kind, vendor_of(source.id)),
            "request": request,
            "link": {"method": "POST", "path": "/v1/storage-accounts/link", "body": link}})
    return found


STREAM_FIELDS = [
    _field("kind", "Stream type", "kinesis or kafka."),
    _field("stream", "Kinesis stream name", "For Kinesis: the name of the data stream.",
           required=False, where="AWS console: Kinesis > Data streams"),
    _field("region", "AWS region", "For Kinesis and for MSK with IAM: the stream's region.",
           required=False),
    _field("role_arn", "Role ARN", "For Kinesis: a role Trailgrep may assume to read the "
           "stream.", required=False),
    _field("external_id", "External ID", "For Kinesis: only when the role's trust policy "
           "has a condition on sts:ExternalId.", required=False),
    _field("bootstrap", "Kafka bootstrap servers", "For Kafka: host:port pairs separated by "
           "commas.", required=False),
    _field("topics", "Kafka topics", "For Kafka: topic names separated by commas.",
           required=False),
    _field("mechanism", "Kafka sign-in", "PLAIN, SCRAM-SHA-256, SCRAM-SHA-512 or "
           "AWS_MSK_IAM. Leave empty for a cluster without authentication.", required=False),
    _field("username", "Kafka user", "For PLAIN and SCRAM.", required=False),
    _field("password", "Kafka password", "For PLAIN and SCRAM.", secret=True, required=False),
    _field("start", "Where reading starts", "latest: only records that arrive from now "
           "on. earliest: everything the stream still holds.", required=False,
           default="latest"),
]
_guided(STREAM_FIELDS, guide.STREAM_FIELD_GUIDE)


def vendor_of(source_id: str) -> str:
    prefix = source_id.split(":", 1)[0]
    return VENDORS.get(prefix) or prefix.capitalize()


def default_index(source_id: str) -> str:
    """The index a source type goes to unless the user picks one: `aws:cloudtrail` is
    `aws-cloudtrail`. Lowercase letters, digits and hyphens, starting with a letter."""
    name = re.sub(r"[^a-z0-9]+", "-", source_id.lower()).strip("-") or "events"
    if not name[0].isalpha():
        name = "src-" + name
    return name[:63].rstrip("-")


def methods_of(source: SourceType) -> List[str]:
    """How a source type can connect, in the order the catalog shows the badges.

    The ways the source type names come first. A source type that is pulled from an
    API as JSON records can also be read from files of those records
    (`trailgrep.sources.reads_files`): that `s3` comes after its own ways, so the API
    stays the way the catalog offers first."""
    found = [method for method in ("s3", "pull", "push") if method in source.connection]
    if "s3" not in found and reads_files(source):
        found.append("s3")
    if "push" in found:
        found.append("stream")  # anything that can be posted can be read off a stream
    return found


def _hint(spec: Any, where: Optional[str]) -> str:
    """What to say under a field whose collector gives no help text, so that no field of
    the Authorize step is left without a word of guidance."""
    if spec.secret:
        return ("Paste it exactly as the vendor shows it. Trailgrep stores it encrypted and "
                "never shows it again.")
    if spec.name.endswith("_url") or spec.name.endswith("_host"):
        return ("The address of the vendor's API for your account." if spec.required else
                "Leave empty to use the vendor's standard API address.")
    if not spec.required:
        return ("Optional. Leave empty to use the default%s."
                % (" (%s)" % (spec.default,) if spec.default not in (None, "") else "",))
    if where:
        return "Shown where the credential is created: %s." % (where,)
    return "Copy it from the vendor's console."


def pull_fields(source_id: str) -> List[Dict[str, Any]]:
    """The Authorize fields of a pull source, from its collector's config fields."""
    collector = COLLECTORS.get(source_id)
    if collector is None:
        return []
    where, where_url = WHERE.get(source_id.split(":", 1)[0], (None, None))
    fields = []
    vendor = source_id.split(":", 1)[0]
    for spec in collector.config_fields:
        example, found = guide.field_guide(source_id, spec.name, spec.help, spec.default,
                                           spec.secret, where if spec.secret else None)
        fields.append(_field(spec.name, spec.label, spec.help or _hint(spec, where),
                             secret=spec.secret,
                             required=spec.required or (vendor, spec.name) in FLOW_REQUIRED,
                             default=spec.default, where=found, example=example,
                             where_url=where_url if spec.secret else None))
    return fields


def secret_field_names(source_id: str) -> List[str]:
    collector = COLLECTORS.get(source_id)
    return list(collector.secret_fields()) if collector is not None else []


def pull_permissions(source_id: str) -> List[str]:
    if source_id in PULL_PERMISSIONS:
        return list(PULL_PERMISSIONS[source_id])
    collector = COLLECTORS.get(source_id)
    found = [spec.help for spec in (collector.config_fields if collector else ())
             if spec.help and _PERMISSION_WORDS.search(spec.help)]
    return found or ["Read access to the logs for the credentials entered below. Trailgrep "
                     "only reads; it never writes to the vendor."]


def example_request(source: SourceType, method: str,
                    fields: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The body to send to `POST /v1/connections/test` and then, unchanged, to
    `POST /v1/connections`. Values in angle brackets are for the person to replace."""
    body: Dict[str, Any] = {"source_type": source.id, "method": method,
                            "name": source.title}
    if method == "s3":
        body["storage_account"] = {
            "bucket": "<bucket name>", "region": "<bucket region>",
            "role_arn": "<RoleArn output of the stack>",
            "external_id": "<external_id from POST /v1/storage-accounts/link>",
            "queue_url": "<QueueUrl output of the stack, or leave out>"}
        body["prefix"] = "<key prefix, or empty for the whole bucket>"
    elif method == "pull":
        wanted = [field for field in fields if field["required"]]
        if not wanted:
            # A source that takes one of several credentials (none is required on its
            # own): show the first one, up to its secret.
            for field in fields:
                wanted.append(field)
                if field["secret"]:
                    break
        body["config"] = {field["name"]: "<%s>" % (field["label"],) for field in wanted}
    elif method == "stream":
        body["config"] = {"kind": "kinesis", "stream": "<stream name>",
                          "region": "<stream region>",
                          "role_arn": "<role Trailgrep may assume>"}
    return body


_prepared: Dict[Tuple[str, str], List[str]] = {}


def _prepare(source: SourceType, method: str) -> List[str]:
    key = (source.id, method)
    if key not in _prepared:
        where = WHERE.get(source.id.split(":", 1)[0], (None, None))[0]
        _prepared[key] = guide.prepare(source, method, vendor_of(source.id), where)
    return list(_prepared[key])


def method_details(source: SourceType, method: str) -> Dict[str, Any]:
    """What the Choose and Authorize steps show for one way of connecting: what to
    prepare on the vendor's side (`prepare`, in order), each field with an `example`
    and `where` to find it, the least-privilege `permissions`, how long the first event
    takes (`first_event`), the requests of the flow (`flow`) and the body they take
    (`request`)."""
    detail: Dict[str, Any] = {
        "method": method, "label": METHOD_LABELS[method],
        "setup_minutes": SETUP_MINUTES[method], "cost": RUNNING_COST[method],
        "available": True, "unavailable_reason": None,
    }
    if method == "s3":
        detail.update(permissions=list(S3_PERMISSIONS), fields=[dict(f) for f in S3_FIELDS])
    elif method == "pull":
        detail.update(permissions=pull_permissions(source.id), fields=pull_fields(source.id))
        if source.id not in COLLECTORS:
            detail.update(available=False, unavailable_reason=(
                "The API collector for this source is not shipped yet. Until it is, send "
                "these logs by HTTP push or deliver them to a bucket."))
    elif method == "push":
        detail.update(
            permissions=["None on the sender's side. Trailgrep creates the endpoint and a "
                         "token that only allows sending to it."],
            fields=[])
    else:
        detail.update(permissions=list(STREAM_PERMISSIONS),
                      fields=[dict(f) for f in STREAM_FIELDS])
    detail.update(prepare=_prepare(source, method),
                  first_event=guide.first_event(source, method),
                  flow=list(FLOW[method]),
                  request=example_request(source, method, detail["fields"]))
    if method == "s3":
        # The keys above describe Amazon S3, as they always have. A bucket connection
        # also reads Google Cloud Storage and Azure Blob Storage: one entry per kind of
        # storage, and which one this source's files are normally in.
        detail.update(storage_types=storage_types(source, detail),
                      default_storage_type=default_storage_type(source.id))
    return detail


# -- shipped rules per source type ---------------------------------------------------

_TYPE_REF = re.compile(
    r"(?<![\w.])_type\s*(?:=|:|\s+in\s+)\s*(\([^)]*\)|\"[^\"]*\"|'[^']*'|[^\s|()]+)", re.I)
_NEGATED = re.compile(r"(?:\bnot\s+|[-!])$", re.I)
#: Per rule file: (modification time in ns, size, the `_type` values its query names).
_rule_cache: Dict[str, Tuple[int, int, Set[str]]] = {}
_rule_lock = threading.Lock()
_QUERY_LINE = re.compile(r"^query:[ \t]*(.*)$")
_BLOCK_SCALAR = re.compile(r"^[|>][+-]?\d*[ \t]*(#.*)?$")


def types_in_query(query: Any) -> Set[str]:
    """The `_type` values a query names: `_type=a`, `_type:(a b)`, `_type in ("a", "b")`.
    A value may hold `*`. A type the query excludes (`not _type=a`, `-_type=a`,
    `_type!=a`) is not named by it."""
    found: Set[str] = set()
    if not isinstance(query, str):
        return found
    for match in _TYPE_REF.finditer(query):
        if _NEGATED.search(query[:match.start()]):
            continue
        for part in re.split(r"[\s,]+", match.group(1).strip("()")):
            part = part.strip("\"'")
            if part and part.upper() not in ("OR", "AND"):
                found.add(part.lower())
    return found


def default_rules_dir() -> str:
    """`TRAILGREP_RULES_DIR`, else the `rules/` folder next to `src/` in a checkout."""
    configured = os.environ.get("TRAILGREP_RULES_DIR")
    if configured:
        return configured
    from trailgrep.core.resources import shipped_dir
    found = shipped_dir("rules")      # the checkout's folder, else the copy inside a wheel
    if found:
        return found
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(here))), "rules")


def query_of(text: str) -> Optional[str]:
    """The top-level `query` of a rule file.

    Shipped rules write it as a block (`query: |`), which is read here line by line:
    parsing a thousand rule files as YAML would make the first load of the catalog
    take seconds. Any other spelling goes through the YAML parser.
    """
    lines = text.splitlines()
    for number, line in enumerate(lines):
        found = _QUERY_LINE.match(line)
        if found is None:
            continue
        if not _BLOCK_SCALAR.match(found.group(1).strip()):
            break
        parts = []
        for more in lines[number + 1:]:
            if more.strip() and more[0] not in " \t":
                break
            parts.append(more.strip())
        return "\n".join(parts)
    if "query" not in text:
        return None
    try:
        rule = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    query = rule.get("query") if isinstance(rule, dict) else None
    return query if isinstance(query, str) else None


def _rule_types(rules_dir: str) -> List[Set[str]]:
    """For every rule file under `rules_dir` whose query names a `_type`, those values.
    A file is read again only when its size or modification time changed."""
    found: List[Set[str]] = []
    seen = set()
    root = os.path.join(rules_dir, "")
    for folder, _dirs, names in os.walk(rules_dir):
        for name in names:
            if not name.endswith((".yaml", ".yml")):
                continue
            path = os.path.join(folder, name)
            try:
                status = os.stat(path)
            except OSError:
                continue
            seen.add(path)
            with _rule_lock:
                cached = _rule_cache.get(path)
            if cached is None or cached[:2] != (status.st_mtime_ns, status.st_size):
                try:
                    with open(path, "r", encoding="utf-8") as handle:
                        named = types_in_query(query_of(handle.read()))
                except (OSError, UnicodeDecodeError):
                    continue
                cached = (status.st_mtime_ns, status.st_size, named)
                with _rule_lock:
                    _rule_cache[path] = cached
            if cached[2]:
                found.append(cached[2])
    with _rule_lock:
        for path in [path for path in _rule_cache
                     if path.startswith(root) and path not in seen]:
            del _rule_cache[path]  # the file is gone
    return found


def rule_count(source_id: str, rules_dir: Optional[str] = None,
               named_types: Optional[List[Set[str]]] = None) -> int:
    """How many shipped rule files have a query that names this `_type`. Zero is fine.

    named_types: the result of one scan of the rules folder, when the caller counts for
    many source types at once.
    """
    wanted = source_id.lower()
    if named_types is None:
        named_types = _rule_types(rules_dir or default_rules_dir())
    count = 0
    for named in named_types:
        if wanted in named or any("*" in pattern and fnmatch.fnmatchcase(wanted, pattern)
                                  for pattern in named):
            count += 1
    return count


# -- the catalog ---------------------------------------------------------------------


def catalog_entry(source: SourceType, connections: List[Dict[str, Any]],
                  rules_dir: Optional[str] = None,
                  named_types: Optional[List[Set[str]]] = None) -> Dict[str, Any]:
    """One card of the catalog. `connections` are this source type's connections as
    `{"id", "name", "state", "status"}`: `state` is active or paused, `status` is the
    health."""
    methods = [method_details(source, method) for method in methods_of(source)]
    usable = [detail for detail in methods if detail["available"]] or methods
    first = usable[0] if usable else None
    kinds = [detail["method"] for detail in methods]
    return {
        "id": source.id,
        "type": source.id,
        "name": source.title,
        "title": source.title,     # the same text; clients read either name
        "vendor": vendor_of(source.id),
        "category": source.category,
        "about": guide.about(source),
        "connection": kinds,
        "kinds": kinds,
        "methods": methods,
        # The first usable way of connecting, repeated at the top for a card that
        # shows one. Every way has the same keys under `methods`.
        "setup_minutes": first["setup_minutes"] if first else None,
        "prepare": first["prepare"] if first else [],
        "permissions": first["permissions"] if first else [],
        "fields": first["fields"] if first else [],
        "first_event": first["first_event"] if first else None,
        "request": first["request"] if first else None,
        "default_format": source.default_format,
        "default_compression": source.default_compression,
        "default_index": default_index(source.id),
        "setup": source.setup,
        "beta": source.id in COLLECTORS,  # no collector has been run against a live API yet
        "rules": rule_count(source.id, rules_dir, named_types),
        "connected": bool(connections),
        "connections": connections,
        # The first connection, for a card that shows one health dot.
        "connection_id": connections[0]["id"] if connections else None,
        "status": connections[0]["status"] if connections else None,
    }


def build_catalog(connections_by_type: Dict[str, List[Dict[str, Any]]],
                  rules_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every source type, sorted by category and then name."""
    order = {"cloud": 0, "identity": 1, "code": 2, "endpoint": 3, "network": 4, "saas": 5,
             "custom": 6}
    named_types = _rule_types(rules_dir or default_rules_dir())  # one scan for all
    entries = [catalog_entry(source, connections_by_type.get(source.id, []), rules_dir,
                             named_types)
               for source in list_sources()]
    entries.sort(key=lambda entry: (order.get(entry["category"], 99), entry["name"].lower()))
    return entries


def suggest(text: Any, limit: int = 5) -> List[str]:
    """Source type ids a mistyped or shortened id probably means: `okta` is
    `okta:system`, `cloudtrail` is `aws:cloudtrail`. Empty when nothing is close."""
    import difflib
    wanted = str(text or "").strip().lower().replace(" ", "").replace("_", ":")
    if len(wanted) < 2:
        return []
    sources = list_sources()
    found = [source.id for source in sources
             if wanted in source.id.replace("_", ":")
             or wanted.replace(":", "") in "".join(
                 char for char in source.title.lower() if char.isalnum())]
    for close in difflib.get_close_matches(wanted, [source.id for source in sources],
                                           n=limit, cutoff=0.6):
        if close not in found:
            found.append(close)
    return found[:limit]


def did_you_mean(text: Any) -> str:
    """` Did you mean okta:system?`, or nothing."""
    close = suggest(text)
    if not close:
        return ""
    return " Did you mean %s?" % (" or ".join(close) if len(close) < 3 else
                                  ", ".join(close[:-1]) + " or " + close[-1],)


def require_source(source_id: Any) -> SourceType:
    """The source type, or a 400 that says where the list is."""
    from .errors import bad
    source = get_source(source_id) if isinstance(source_id, str) else None
    if source is None:
        raise bad("`source_type` %r is not a source type Trailgrep knows.%s GET /v1/sources "
                  "lists them; use custom:json, custom:csv or custom:text for your own "
                  "logs." % (source_id, did_you_mean(source_id)), field="source_type",
                  suggestions=suggest(source_id) or None)
    return source


__all__ = ["METHODS", "build_catalog", "catalog_entry", "default_index", "default_rules_dir",
           "method_details", "methods_of", "pull_fields", "pull_permissions", "query_of",
           "require_source", "rule_count", "secret_field_names", "storage_details",
           "storage_fields", "storage_types", "types_in_query", "vendor_of"]
