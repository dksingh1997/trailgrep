"""A draft: what the setup pages send before, and when, a connection is saved.

Test, discover, preview and create all accept the same body, so the page sends what it
has at each step and nothing is saved until create:

    {"source_type": "aws:cloudtrail", "method": "s3", "name": "Production CloudTrail",
     "index": "aws-cloudtrail", "retention_days": 365, "expected_cadence": "15m",
     "profile": "lean",                         index profile, when the index is new

     "storage_account_id": "sa_...",            an account that exists, or
     "storage_account": {"bucket": "...", "region": "...", "role_arn": "...",
                         "external_id": "...", "queue_url": "..."},
     "prefix": "AWSLogs/", "format": "...", "compression": "...", "key_regex": "...",
     "transforms": [...],

     "config": {...},                           pull: the collector's fields
                                                stream: kind, stream or bootstrap, ...
     "interval": "1m"}

The account fields may also be sent at the top level (`bucket`, `role_arn`, ...), as
the Authorize form names them. With `connection_id` the saved settings of that
connection, secrets included, are the starting point and the body only changes them;
that is how an edit page tests or previews without asking for the secret again.

Secrets. A storage account keeps its keys in the store's secret fields. A collect rule
keeps every secret field of its collector together under `config.credentials`, which
the store encrypts as one value; `config.secret_fields` lists their names.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional

from trailgrep.core import TimeError, parse_rfc3339
from trailgrep.sources import SourceType, get_source
from trailgrep.store.kinds import is_secret_key
from trailgrep.store.secrets import is_marker

from . import awslink, cloudstorage
from .catalog import STREAM_FIELDS, default_index, method_details, methods_of, \
    pull_fields, require_source, secret_field_names, storage_fields, vendor_of
from .clients import stream_start
from .errors import bad, not_found

# The last four belong to Azure Blob Storage (`cloudstorage.py`): `account`, `container`
# and the two secrets it signs in with.
ACCOUNT_FIELDS = ("type", "bucket", "region", "role_arn", "external_id", "queue_url",
                  "endpoint", "path", "access_key_id", "secret_access_key", "session_token"
                  ) + cloudstorage.AZURE_ONLY
ACCOUNT_SECRETS = ("secret_access_key", "session_token") + cloudstorage.AZURE_SECRETS
STREAM_SECRETS = ("password", "secret_access_key", "session_token")
RULE_FIELDS = ("format", "compression", "key_regex", "transforms")
DEFAULT_INTERVAL = {"s3": "1m", "pull": "1m", "push": "10s", "stream": "10s"}
MIN_INTERVAL_SECONDS = 10
_INDEX = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
_DURATION = re.compile(r"^(\d+)([smhd])$")
_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def duration_seconds(value: Any, field: str) -> int:
    """Seconds of a duration such as `90s`, `5m`, `2h` or `1d`."""
    found = _DURATION.match(value) if isinstance(value, str) else None
    if not found or int(found.group(1)) < 1:
        raise bad("`%s` must be a number and a unit: s, m, h or d, for example 5m." % (field,),
                  field=field)
    return int(found.group(1)) * _SECONDS[found.group(2)]


def check_index(value: Any) -> str:
    if not isinstance(value, str) or not _INDEX.match(value):
        raise bad("`index` must start with a lowercase letter and hold only lowercase "
                  "letters, digits and hyphens, at most 63 characters, for example "
                  "aws-cloudtrail.", field="index")
    return value


class Draft(object):
    """A draft after its fields were checked and its saved settings were merged in."""

    def __init__(self, source: SourceType, method: str):
        self.source = source
        self.method = method
        self.name: Optional[str] = None
        self.index = default_index(source.id)
        self.retention_days: Optional[int] = None
        self.profile: Optional[str] = None  # index profile, used when the index is made
        self.expected_cadence: Optional[str] = None
        self.credential_expires_at: Optional[str] = None
        self.connection_id: Optional[str] = None
        self.storage_account_id: Optional[str] = None
        self.account: Optional[Dict[str, Any]] = None  # flat, with its secrets
        self.account_name: Optional[str] = None
        self.prefix = ""
        self.rule: Dict[str, Any] = {}    # format, compression, key_regex, transforms
        self.config: Dict[str, Any] = {}  # flat collector or stream settings, with secrets
        self.interval = DEFAULT_INTERVAL[method]

    @property
    def source_type(self) -> str:
        return self.source.id

    def rule_body(self, name: Optional[str] = None) -> Dict[str, Any]:
        """The index rule this draft asks for, before any collect prefix is known."""
        body: Dict[str, Any] = {"name": name or self.name or "draft",
                                "source_type": self.source.id, "index": self.index,
                                "prefix": self.prefix}
        body.update(self.rule)
        return body


def _clean(values: Mapping[str, Any]) -> Dict[str, Any]:
    """Without the entries that mean "unchanged": None and redacted markers."""
    return {str(name): value for name, value in values.items()
            if value is not None and not is_marker(value)}


def secret_names(source_type: str, method: str, config: Mapping[str, Any]) -> List[str]:
    """Which keys of a flat collector or stream config are secrets."""
    declared = set(secret_field_names(source_type)) if method == "pull" else set(STREAM_SECRETS)
    return sorted(name for name in config
                  if name in declared or is_secret_key(str(name)))


def split_config(source_type: str, method: str, flat: Mapping[str, Any]) -> Dict[str, Any]:
    """A flat config as a collect rule stores it: secrets together under `credentials`."""
    secrets = [name for name in secret_names(source_type, method, flat)
               if flat.get(name) not in (None, "")]
    stored = {name: value for name, value in flat.items()
              if name not in secrets and name not in ("credentials", "secret_fields")
              and not is_secret_key(str(name))}
    if secrets:
        stored["credentials"] = {name: flat[name] for name in secrets}
        stored["secret_fields"] = secrets
    return stored


def join_config(stored: Mapping[str, Any]) -> Dict[str, Any]:
    """The flat config of a collect rule read with `store.reveal`."""
    flat = {name: value for name, value in stored.items()
            if name not in ("credentials", "secret_fields")}
    credentials = stored.get("credentials")
    if isinstance(credentials, dict) and not is_marker(credentials):
        flat.update(credentials)
    return flat


def shown_config(stored: Mapping[str, Any]) -> Dict[str, Any]:
    """A collect rule's config for a reply: no secret, only the names of those kept."""
    shown = {name: value for name, value in stored.items()
             if name not in ("credentials", "secret_fields") and not is_marker(value)}
    shown["secret_fields"] = list(stored.get("secret_fields") or [])
    return shown


def check_account(account: Dict[str, Any]) -> Dict[str, Any]:
    """Check a flat storage account and return it with only the fields Trailgrep keeps.
    The type is the one it names, else the one its fields belong to: `path` is a local
    folder, `container` or `account` is Azure, anything else is S3."""
    if cloudstorage.kind_of(account) in cloudstorage.CLOUD_TYPES:
        return cloudstorage.check(account)
    kept = {name: account[name] for name in ACCOUNT_FIELDS
            if account.get(name) not in (None, "") and name not in cloudstorage.AZURE_ONLY}
    kind = kept.setdefault("type", "local" if kept.get("path") else "s3")
    if kind == "local":
        path = kept.get("path")
        if not isinstance(path, str) or not path.startswith("/"):
            raise bad("A local storage account needs `path`, the absolute folder that "
                      "holds the log files, for example /var/log/exports.", field="path")
        return {"type": "local", "path": path}
    if kind != "s3":
        raise bad(cloudstorage.TYPE_WORDS, field="type")
    kept["bucket"] = awslink.check_bucket(kept.get("bucket"))
    if kept.get("role_arn"):
        awslink.check_role_arn(kept["role_arn"])
        if not kept.get("external_id"):
            raise bad("A role needs the external ID Trailgrep generated for it. Get one from "
                      "POST /v1/storage-accounts/link, create the role with it, and send "
                      "it here as `external_id`.", field="external_id")
    if kept.get("external_id"):
        awslink.check_external_id(kept["external_id"])
    queue = kept.get("queue_url")
    if queue is not None and not (isinstance(queue, str)
                                  and re.match(r"^https?://[^/\s]+/.+", queue)):
        raise bad("`queue_url` must be the QueueUrl output of the stack. It looks like "
                  "https://sqs.us-east-1.amazonaws.com/111122223333/name-events.",
                  field="queue_url")
    if bool(kept.get("access_key_id")) != bool(kept.get("secret_access_key")):
        raise bad("Send `access_key_id` and `secret_access_key` together, or neither to "
                  "use the role alone.", field="secret_access_key")
    return kept


def _stored_body(store: Any, connection_id: str) -> Dict[str, Any]:
    """A saved connection as a draft body, with its secrets, for merging."""
    record = store.find("connections", connection_id)
    if record is None:
        raise not_found("connection", connection_id, "GET /v1/connections lists them.")
    body = record.body
    base: Dict[str, Any] = {name: body.get(name) for name in (
        "source_type", "method", "name", "index", "retention_days", "expected_cadence",
        "credential_expires_at", "storage_account_id")}
    rule = store.find("index_rules", body.get("index_rule_id") or "")
    if rule is not None:
        base["transforms"] = rule.body.get("transforms")
        if body.get("method") == "s3":
            for name in ("format", "compression", "key_regex", "prefix"):
                base[name] = rule.body.get(name)
    if body.get("collect_rule_id") and store.exists("collect_rules", body["collect_rule_id"]):
        collect = store.reveal("collect_rules", body["collect_rule_id"]).body
        base["config"] = join_config(collect.get("config") or {})
        base["interval"] = collect.get("interval")
    return base


def saved_network_flags(store: Any, connection_id: Any = None,
                        collect_rule_id: Any = None) -> List[str]:
    """Which of `allow_private` and `allow_http` a saved connection (or the collect rule
    named) has turned on. Empty for one that is not there or has no collector."""
    from trailgrep.collect.base import NETWORK_FLAGS, flag_on
    if connection_id and not collect_rule_id:
        record = store.find("connections", str(connection_id))
        collect_rule_id = record.body.get("collect_rule_id") if record is not None else None
    rule = store.find("collect_rules", str(collect_rule_id)) if collect_rule_id else None
    config = (rule.body.get("config") or {}) if rule is not None else {}
    return [name for name in NETWORK_FLAGS if flag_on(config, name)]


def read_account(store: Any, body: Mapping[str, Any]) -> Any:
    """The storage account a body names: `(id or None, flat account with its secrets,
    name or None)`. A saved account is the starting point when `storage_account_id` is
    given; `storage_account` and the top-level account fields change it."""
    given = body.get("storage_account") or {}
    if not isinstance(given, dict):
        raise bad("`storage_account` must be an object with `bucket`, `role_arn` and "
                  "`external_id`, or send `storage_account_id`.", field="storage_account")
    given = _clean(given)
    for field in ACCOUNT_FIELDS:
        if field != "type" and body.get(field) is not None and not is_marker(body[field]):
            given.setdefault(field, body[field])
    account_id = body.get("storage_account_id")
    if account_id:
        if not store.exists("storage_accounts", str(account_id)):
            raise not_found("storage account", account_id,
                            "GET /v1/storage-accounts lists them.")
        saved = store.reveal("storage_accounts", str(account_id))
        return saved.id, check_account(cloudstorage.merge(_clean(saved.body), given)), \
            saved.body.get("name")
    if not given:
        raise bad("Name the bucket: send `storage_account_id`, or `storage_account` with "
                  "the bucket and the role. POST /v1/storage-accounts/link gives the "
                  "external ID and the commands that create the role.",
                  field="storage_account")
    name = given.get("name") if isinstance(given.get("name"), str) else None
    return None, check_account(given), name


_METHOD_WORDS = {
    "s3": "s3 (files in a bucket or folder)", "pull": "pull (Trailgrep calls the vendor's API)",
    "push": "push (the sender posts to an endpoint Trailgrep creates)",
    "stream": "stream (Trailgrep reads a Kinesis stream or Kafka topics)"}
_WHY_NOT = {
    "s3": "%s is not delivered as files, so there is no bucket to read.",
    "pull": "%s has no API that Trailgrep can poll.",
    "push": "%s cannot post its events to an endpoint.",
    "stream": "%s is not something a sender can put on a stream."}


def _wrong_method(source: SourceType, method: Any, allowed: List[str]) -> Any:
    """The 400 for a way of connecting the source does not have: why, which ways it
    does have, and the body to send for the first of them."""
    first = method_details(source, allowed[0])
    why = _WHY_NOT.get(method, "`%s` is not a way of connecting." % (method,))
    if method in _WHY_NOT:
        why = why % (source.title,)
    other = get_source(source.files_instead) if source.files_instead else None
    if method == "s3" and other is not None:
        # The vendor does write files, and they are another source type.
        why = ("The files that %s writes to a bucket are not these records: they are "
               "%s, the source type %s. To read such a bucket, send \"source_type\": "
               "\"%s\" with \"method\": \"s3\"." % (
                   vendor_of(source.id), other.title, other.id, other.id))
    return bad(
        "%s cannot be connected by `%s`. %s Use %s instead: send \"method\": \"%s\"%s. "
        "`use` in this answer is a body to start from, and GET /v1/sources?q=%s lists the "
        "fields of each way."
        % (source.title, method, why,
           " or ".join(_METHOD_WORDS[name] for name in allowed), allowed[0],
           "" if len(allowed) == 1 else " (or %s)" % ", ".join(
               "\"%s\"" % name for name in allowed[1:]), source.id),
        field="method", allowed=list(allowed), use=first["request"])


def read_draft(store: Any, body: Any, create: bool = False) -> Draft:
    """Check a draft body and return the `Draft`. Raises a 400 that names the field."""
    if not isinstance(body, dict):
        raise bad("Send a JSON object that describes the connection, with at least "
                  "`source_type`.")
    merged: Dict[str, Any] = {}
    connection_id = body.get("connection_id")
    if connection_id:
        merged = _clean(_stored_body(store, str(connection_id)))
    for name, value in body.items():
        if name == "config" and isinstance(value, dict) and isinstance(merged.get(name), dict):
            merged[name] = dict(merged[name], **_clean(value))
        elif value is not None and not is_marker(value):
            merged[name] = value

    source = require_source(merged.get("source_type"))
    allowed = methods_of(source)
    method = merged.get("method")
    if method is None:
        usable = [name for name in allowed if method_details(source, name)["available"]]
        method = (usable or allowed)[0]
    if method not in allowed:
        raise _wrong_method(source, method, allowed)
    draft = Draft(source, str(method))
    draft.connection_id = str(connection_id) if connection_id else None

    name = merged.get("name")
    if name is not None:
        if not isinstance(name, str) or not name.strip() or len(name) > 128 \
                or name != name.strip():
            raise bad("`name` must be 1 to 128 characters without a space at either end, "
                      "for example Production CloudTrail.", field="name")
        draft.name = name
    elif create:
        raise bad("Give the connection a `name`, for example Production CloudTrail.",
                  field="name")
    if merged.get("index") is not None:
        draft.index = check_index(merged["index"])
    days = merged.get("retention_days")
    if days is not None:
        if isinstance(days, bool) or not isinstance(days, int) or days < 1:
            raise bad("`retention_days` must be a whole number of days, at least 1. Leave "
                      "it out to keep the index's own retention.", field="retention_days")
        draft.retention_days = days
    profile = merged.get("profile")
    if profile is not None:
        from trailgrep.engine import PROFILES
        if profile not in PROFILES:
            raise bad("`profile` must be one of %s. full indexes the words of every field; "
                      "lean, compact and slim store less and cost less per GB. Leave it out "
                      "for lean." % ", ".join(PROFILES), field="profile")
        draft.profile = profile
    if merged.get("expected_cadence") is not None:
        duration_seconds(merged["expected_cadence"], "expected_cadence")
        draft.expected_cadence = merged["expected_cadence"]
    expires = merged.get("credential_expires_at")
    if expires is not None:
        try:
            parse_rfc3339(expires)
        except (TimeError, TypeError, ValueError):
            raise bad("`credential_expires_at` must be a time such as 2027-06-30T00:00:00Z: "
                      "the day the vendor says the credential stops working.",
                      field="credential_expires_at")
        draft.credential_expires_at = expires
    if merged.get("interval") is not None:
        if duration_seconds(merged["interval"], "interval") < MIN_INTERVAL_SECONDS:
            raise bad("`interval` must be at least %d seconds." % (MIN_INTERVAL_SECONDS,),
                      field="interval")
        draft.interval = merged["interval"]
    for field in RULE_FIELDS:
        # Collect buffers are always gzipped NDJSON; only files in a bucket have a
        # format, a compression and a key pattern to choose.
        if merged.get(field) is not None and (method == "s3" or field == "transforms"):
            draft.rule[field] = merged[field]

    if method == "s3":
        given = merged.get("storage_account")
        given = given if isinstance(given, dict) else {}
        flat = {name: merged.get(name) for name in ACCOUNT_FIELDS + ("prefix",)}
        specs = storage_fields(cloudstorage.kind_of(given or flat))
        no_placeholders(given, specs, "storage_account.")
        no_placeholders(flat, specs, "")
        draft.storage_account_id, draft.account, draft.account_name = read_account(
            store, merged)
        draft.prefix = awslink.check_prefix(merged.get("prefix") or "")
        if create:
            cloudstorage.need_store(store, draft.account)
        if "key_regex" not in draft.rule:
            # A container Azure Monitor named: its blobs are not named with the
            # container in front, which the source's own pattern expects.
            native = cloudstorage.native_key_regex(draft.account, source.key_regex)
            if native:
                draft.rule["key_regex"] = native
        if draft.credential_expires_at is None:
            # A SAS token says itself when it stops working.
            draft.credential_expires_at = cloudstorage.sas_expiry(draft.account)
    elif method in ("pull", "stream"):
        config = merged.get("config") or {}
        if not isinstance(config, dict):
            raise bad("`config` must be an object with the fields GET /v1/sources/%s "
                      "lists for this source type." % (source.id,), field="config")
        draft.config = _clean(config)
        specs = STREAM_FIELDS if method == "stream" else pull_fields(source.id)
        no_placeholders(draft.config, specs, "config.")
        if method == "stream":
            _stream_fields(draft.config)
    return draft


_PLACEHOLDER = re.compile(r"^<[^<>]*>$")
_STREAM_NEEDS = {"kinesis": ("stream",), "kafka": ("bootstrap", "topics")}


def _what_to_type(specs: Any, name: str) -> str:
    """One field's label, an example and where its value is found, from the catalogue."""
    for spec in specs:
        if spec.get("name") == name:
            text = "%s" % (spec.get("label") or name,)
            if spec.get("example") and not spec.get("secret"):
                text += ", for example %s" % (spec["example"],)
            if spec.get("where"):
                text += ". Where to find it: %s" % (str(spec["where"]).rstrip("."),)
            return text
    return "your own value"


def no_placeholders(values: Mapping[str, Any], specs: Any, prefix: str) -> None:
    """Refuse a value copied from an example request without being replaced, such as
    `<bucket name>`: it would only fail later, with a vaguer message."""
    for name, value in values.items():
        if isinstance(value, str) and _PLACEHOLDER.match(value.strip()):
            raise bad("`%s%s` still holds the placeholder %s from the example. Replace it "
                      "with your own value: %s." % (prefix, name, value.strip(),
                                                    _what_to_type(specs, name)),
                      field=prefix + name, reason="placeholder")


def _stream_fields(config: Mapping[str, Any]) -> None:
    kind = config.get("kind")
    if kind not in _STREAM_NEEDS:
        raise bad("A stream connection needs `config.kind`: kinesis or kafka.",
                  field="config.kind")
    for name in _STREAM_NEEDS[kind]:
        if not config.get(name):
            raise bad("A %s stream connection needs `config.%s`: %s."
                      % ("Kinesis" if kind == "kinesis" else "Kafka", name,
                         _what_to_type(STREAM_FIELDS, name)),
                      field="config." + name, reason="missing_field")
    stream_start(config, str(kind))


__all__ = ["ACCOUNT_FIELDS", "ACCOUNT_SECRETS", "DEFAULT_INTERVAL", "Draft", "RULE_FIELDS",
           "STREAM_SECRETS", "check_account", "check_index", "duration_seconds",
           "join_config", "no_placeholders", "read_account", "read_draft", "secret_names",
           "saved_network_flags", "shown_config", "split_config"]
