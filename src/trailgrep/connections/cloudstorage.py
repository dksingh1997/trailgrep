"""Google Cloud Storage and Azure Blob Storage as storage account types.

    {"type": "gcs", "bucket": ..., "access_key_id": ..., "secret_access_key": ...,
     "endpoint": ...}
    {"type": "azure", "account": ..., "container": ..., "account_key": ...,
     "endpoint": ...}                      or "sas_token" in place of "account_key"

What each type can sign in with. Trailgrep uses the standard library only, so this is all
that `trailgrep.objstore.gcs` and `trailgrep.objstore.azure` can do:

    gcs     An HMAC key (an access ID and a secret) of a service account, through
            Google's S3-compatible XML API. A service-account JSON key file, workload
            identity and the metadata server cannot be used: the store signs every
            request with the HMAC key and has no way to send a bearer token.
    azure   The storage account key (Shared Key), or a SAS token. Microsoft Entra ID,
            managed identities and user delegation SAS tokens made by Trailgrep are not
            built.

New objects are found by listing the prefix. Pub/Sub and Event Grid notifications are
not read, so neither type takes a queue.

Secrets: `secret_access_key`, `account_key` and `sas_token`. They are kept in the
metadata store's secret fields and never returned. `need_store` refuses to save an
account when the store of this server would not keep it that way.

This module imports nothing from the rest of the package but `errors`, so `clients`,
`drafts` and `checks` can all use it.
"""

from __future__ import annotations

import base64
import binascii
import copy
import re
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlsplit

from trailgrep.core import TimeError, parse_rfc3339

from .errors import ConnectionsError, bad

CLOUD_TYPES = ("gcs", "azure")
LABELS = {"gcs": "Google Cloud Storage", "azure": "Azure Blob Storage"}
#: The sentence for a `type` Trailgrep does not have.
TYPE_WORDS = "A storage account's `type` must be gcs, azure, s3 or local."
GCS_KEEPS = ("type", "bucket", "access_key_id", "secret_access_key", "endpoint")
AZURE_KEEPS = ("type", "account", "container", "account_key", "sas_token", "endpoint")
#: The account fields only Azure has, and the two of them that are secrets.
AZURE_ONLY = ("account", "container", "account_key", "sas_token")
AZURE_SECRETS = ("account_key", "sas_token")
SECRET_FIELDS = ("secret_access_key", "session_token") + AZURE_SECRETS
GCS_ENDPOINT = "https://storage.googleapis.com"

_GCS_BUCKET = re.compile(r"^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$")
_AZURE_ACCOUNT = re.compile(r"^[a-z0-9]{3,24}$")
_AZURE_CONTAINER = re.compile(r"^(\$logs|\$root|\$web|[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){2,62})$")
#: Ways to sign in that people try and Trailgrep does not have, by the field they send.
_UNBUILT = {
    "gcs": ("service_account_json", "service_account_key", "service_account",
            "credentials_json", "key_file", "private_key", "client_email"),
    "azure": ("connection_string", "tenant_id", "client_id", "client_secret",
              "managed_identity"),
}
_FOREIGN = {
    "gcs": ("role_arn", "external_id", "queue_url", "region", "session_token", "path")
    + AZURE_ONLY,
    "azure": ("bucket", "role_arn", "external_id", "queue_url", "region", "access_key_id",
              "secret_access_key", "session_token", "path"),
}
_WHY_NOT = {
    "role_arn": "an AWS role cannot open it",
    "external_id": "an AWS role cannot open it",
    "session_token": "an AWS session token cannot open it",
    "region": "there is no region to enter",
    "path": "a folder on the Trailgrep server is a storage account of type local",
}
GCS_KEY_WORDS = (
    "A Google Cloud Storage account needs an HMAC key: `access_key_id` (the access ID, "
    "which starts with GOOG) and `secret_access_key` (the secret, shown once when the key "
    "is created). Create one for a service account that may read the bucket: gcloud "
    "storage hmac create SERVICE_ACCOUNT_EMAIL. A service-account JSON key file cannot be "
    "used: Trailgrep signs requests to Cloud Storage with an HMAC key only.")
AZURE_KEY_WORDS = (
    "An Azure Blob Storage account needs `account_key` (the storage account key) or "
    "`sas_token` (a SAS token for the container with read and list permission). Create a "
    "SAS token with: az storage container generate-sas --account-name ACCOUNT --name "
    "CONTAINER --permissions rl --expiry 2027-06-30T00:00:00Z --https-only --output tsv. "
    "Microsoft Entra ID sign-in is not built.")


def kind_of(account: Mapping[str, Any]) -> Any:
    """The type of a flat account: the one it names, else the one its fields belong to.
    Azure is recognised by `account`, `container`, `account_key` or `sas_token`; Google
    Cloud Storage has to be named (its fields are those of an S3 access key), except for
    a bucket written as gs://name or a service-account key, which say so themselves."""
    kind = account.get("type")
    if kind not in (None, ""):
        return kind
    if any(account.get(name) not in (None, "") for name in AZURE_ONLY + ("connection_string",)):
        return "azure"
    bucket = account.get("bucket")
    if (isinstance(bucket, str) and bucket.startswith("gs://")) or any(
            account.get(name) not in (None, "") for name in _UNBUILT["gcs"][:3]):
        return "gcs"
    return "local" if account.get("path") else "s3"


def _text(raw: Mapping[str, Any], name: str, what: str) -> Optional[str]:
    value = raw.get(name)
    if value in (None, ""):
        return None
    if not isinstance(value, str):
        raise bad("`%s` must be text: %s." % (name, what), field=name)
    return value.strip()


def _endpoint(raw: Mapping[str, Any], example: str) -> Optional[str]:
    value = _text(raw, "endpoint", "an address such as %s" % (example,))
    if value is None:
        return None
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise bad("`endpoint` must be an address such as %s. Leave it out to use the "
                  "public service." % (example,), field="endpoint")
    return value.rstrip("/")


def _refuse_others(raw: Mapping[str, Any], kind: str, takes: str) -> None:
    for name in _UNBUILT[kind]:
        if raw.get(name) not in (None, ""):
            raise bad("`%s` cannot be used. %s" % (
                name, GCS_KEY_WORDS if kind == "gcs" else AZURE_KEY_WORDS),
                field=name, reason="not_built")
    for name in _FOREIGN[kind]:
        if raw.get(name) in (None, ""):
            continue
        if name == "queue_url":
            why = ("Trailgrep does not read %s notifications and lists the prefix once a "
                   "minute instead" % ("Pub/Sub" if kind == "gcs" else "Event Grid",))
        elif name == "bucket":
            why = "in Azure the logs are in a `container` of a storage `account`"
        elif name in ("access_key_id", "secret_access_key"):
            why = "Azure signs in with `account_key` or `sas_token`"
        elif name in AZURE_ONLY:
            why = "that is a field of an Azure Blob Storage account"
        else:
            why = _WHY_NOT[name]
        raise bad("Remove `%s`: %s. A storage account of type %s (%s) takes %s."
                  % (name, why, kind, LABELS[kind], takes), field=name)


def bucket_name(raw: Mapping[str, Any]) -> str:
    """The checked `bucket` of a Google Cloud Storage account."""
    bucket = _text(raw, "bucket", "the bucket's name")
    if bucket is None:
        raise bad("A Google Cloud Storage account needs `bucket`: the bucket's name, for "
                  "example example-org-audit-logs, without gs:// in front.",
                  field="bucket", reason="missing_field")
    if not _GCS_BUCKET.match(bucket):
        raise bad("`bucket` must be the name of the Cloud Storage bucket only, for example "
                  "example-org-audit-logs: no gs:// in front and no folder behind it (the "
                  "folder is the `prefix`).", field="bucket")
    return bucket


def _check_gcs(raw: Mapping[str, Any]) -> Dict[str, Any]:
    _refuse_others(raw, "gcs", "`bucket`, `access_key_id`, `secret_access_key` and, for a "
                   "private endpoint, `endpoint`")
    kept: Dict[str, Any] = {"type": "gcs", "bucket": bucket_name(raw)}
    for name in ("access_key_id", "secret_access_key"):
        value = _text(raw, name, "part of the HMAC key")
        if value is None:
            raise bad(GCS_KEY_WORDS, field=name, reason="missing_field")
        if value.startswith("{") or "PRIVATE KEY" in value or "@" in value:
            raise bad("`%s` does not hold an HMAC key. %s" % (name, GCS_KEY_WORDS),
                      field=name, reason="not_built")
        kept[name] = value
    endpoint = _endpoint(raw, GCS_ENDPOINT)
    if endpoint:
        kept["endpoint"] = endpoint
    return kept


def _account_key(value: str) -> str:
    if "AccountKey=" in value or "DefaultEndpointsProtocol" in value:
        raise bad("`account_key` holds a connection string. Send only the key: the part "
                  "after AccountKey= up to the next semicolon.", field="account_key")
    if "sig=" in value:
        raise bad("`account_key` holds a SAS token. Send it as `sas_token` instead.",
                  field="account_key")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        decoded = b""
    if not decoded:
        raise bad("`account_key` is not a storage account key. It is the text the Azure "
                  "portal shows under the storage account's Security + networking > Access "
                  "keys: 88 letters, digits, + and /, ending in ==. Check for a missing "
                  "first or last character.", field="account_key")
    return value


def _sas_token(value: str) -> str:
    """A SAS token as Azure wants it on a URL: no `?`, no address in front. A pasted
    SAS URL or connection string is cut down to the token."""
    text = value
    if "SharedAccessSignature=" in text:
        text = text.split("SharedAccessSignature=", 1)[1].split(";", 1)[0]
    if text.lower().startswith(("http://", "https://")):
        text = urlsplit(text).query
    text = text.strip().lstrip("?")
    if not sas_fields(text).get("sig"):
        raise bad("`sas_token` is not a SAS token. It looks like sv=2022-11-02&sr=c&sp=rl"
                  "&se=2027-06-30T00:00:00Z&sig=... and is the whole output of az storage "
                  "container generate-sas; the part that starts with sig= is missing.",
                  field="sas_token")
    return text


def azure_names(raw: Mapping[str, Any]) -> Tuple[str, str]:
    """The checked `account` and `container` of an Azure Blob Storage account."""
    account = _text(raw, "account", "the storage account's name")
    if account is None:
        raise bad("An Azure Blob Storage account needs `account`: the name of the storage "
                  "account, for example exampleorglogs.", field="account",
                  reason="missing_field")
    if not _AZURE_ACCOUNT.match(account):
        raise bad("`account` must be the storage account's name only: 3 to 24 lowercase "
                  "letters and digits, for example exampleorglogs. Leave out https:// and "
                  ".blob.core.windows.net.", field="account")
    container = _text(raw, "container", "the container's name")
    if container is None:
        raise bad("An Azure Blob Storage account needs `container`: the container the logs "
                  "are in, for example insights-activity-logs.", field="container",
                  reason="missing_field")
    if not _AZURE_CONTAINER.match(container):
        raise bad("`container` must be the container's name only: 3 to 63 lowercase "
                  "letters, digits and single hyphens, for example insights-activity-logs. "
                  "A folder inside the container is the `prefix`.", field="container")
    return account, container


def _check_azure(raw: Mapping[str, Any]) -> Dict[str, Any]:
    _refuse_others(raw, "azure", "`account`, `container`, one of `account_key` and "
                   "`sas_token`, and `endpoint` for a sovereign cloud")
    account, container = azure_names(raw)
    key = _text(raw, "account_key", "the storage account key")
    sas = _text(raw, "sas_token", "a SAS token")
    if key is None and sas is None:
        raise bad(AZURE_KEY_WORDS, field="sas_token", reason="missing_field")
    if key is not None and sas is not None:
        raise bad("Send `account_key` or `sas_token`, not both: Trailgrep signs in with one "
                  "of them.", field="sas_token")
    kept: Dict[str, Any] = {"type": "azure", "account": account, "container": container}
    if key is not None:
        kept["account_key"] = _account_key(key)
    else:
        kept["sas_token"] = _sas_token(str(sas))
    endpoint = _endpoint(raw, "https://%s.blob.core.usgovcloudapi.net" % (account,))
    if endpoint:
        kept["endpoint"] = endpoint
    return kept


def check(raw: Mapping[str, Any]) -> Dict[str, Any]:
    """Check a flat account of a cloud type and return only the fields Trailgrep keeps.
    Raises a 400 that names the field and says what to send."""
    return _check_gcs(raw) if kind_of(raw) == "gcs" else _check_azure(raw)


def merge(saved: Mapping[str, Any], given: Mapping[str, Any]) -> Dict[str, Any]:
    """A saved account with what a request changes.

    Two things differ from laying one dict over the other. An Azure account signs in
    with one secret, so naming `account_key` or `sas_token` drops the other one. And an
    account that is given another `type` keeps nothing of the old type: every field of
    the new one has to be sent.
    """
    wanted, had = given.get("type"), saved.get("type")
    if wanted not in (None, "") and wanted != had and (wanted in CLOUD_TYPES
                                                       or had in CLOUD_TYPES):
        return dict(given)
    merged = dict(saved)
    merged.update(given)
    named = [name for name in AZURE_SECRETS if given.get(name) not in (None, "")]
    if len(named) == 1:
        for name in AZURE_SECRETS:
            if name != named[0]:
                merged.pop(name, None)
    return merged


def cleared(saved: Mapping[str, Any], account: Mapping[str, Any],
            fields: Sequence[str]) -> Dict[str, Any]:
    """The patch that removes what a changed account no longer has, for example
    `{"account_key": None}` after a change to a SAS token. Empty unless a cloud type
    is involved: an S3 account always keeps every field it has."""
    if account.get("type") not in CLOUD_TYPES and saved.get("type") not in CLOUD_TYPES:
        return {}
    return {name: None for name in fields
            if saved.get(name) not in (None, "") and account.get(name) in (None, "")}


def credential_kind(settings: Mapping[str, Any]) -> Optional[str]:
    """`hmac_key`, `account_key` or `sas_token` for a cloud account, else None."""
    if settings.get("type") == "gcs":
        return "hmac_key"
    if settings.get("type") == "azure":
        return "sas_token" if settings.get("sas_token") else "account_key"
    return None


# -- the object store ------------------------------------------------------------------


def object_store(clients: Any, account: Mapping[str, Any]) -> Any:
    """The store of a cloud account, built around `clients.aws_transport` (the transport
    of every object store; tests inject a fake there). Requests are signed with the real
    clock, as S3 requests are."""
    from trailgrep.objstore import ObjectStoreError
    try:
        if account.get("type") == "gcs":
            return _gcs_store(clients, account)
        return _azure_store(clients, account)
    except (ObjectStoreError, ValueError) as err:
        raise bad("This storage account cannot be used: %s." % (str(err).rstrip("."),),
                  field="storage_account")


def _gcs_store(clients: Any, account: Mapping[str, Any]) -> Any:
    from trailgrep.aws.s3 import S3Client
    from trailgrep.aws.sigv4 import Credentials
    from trailgrep.objstore.gcs import GcsStore
    if not account.get("bucket"):
        raise bad("A Google Cloud Storage account needs `bucket`: the bucket's name without "
                  "gs:// in front.", field="bucket", reason="missing_field")
    if not account.get("access_key_id") or not account.get("secret_access_key"):
        raise bad(GCS_KEY_WORDS, field="access_key_id", reason="missing_field")
    endpoint = str(account.get("endpoint") or GCS_ENDPOINT)
    client = S3Client(region="auto", endpoint=endpoint, addressing_style="path",
                      credentials=Credentials(str(account["access_key_id"]),
                                              str(account["secret_access_key"])),
                      transport=clients.aws_transport, environ=clients.environ,
                      sleep=clients.sleep)
    return GcsStore(str(account["bucket"]), client=client, endpoint=endpoint)


def _azure_store(clients: Any, account: Mapping[str, Any]) -> Any:
    from trailgrep.objstore.azure import AzureBlobClient, AzureBlobStore
    for name in ("account", "container"):
        if not account.get(name):
            raise bad("An Azure Blob Storage account needs `%s`." % (name,), field=name,
                      reason="missing_field")
    if not account.get("account_key") and not account.get("sas_token"):
        raise bad(AZURE_KEY_WORDS, field="sas_token", reason="missing_field")
    endpoint = account.get("endpoint") or None
    client = AzureBlobClient(str(account["account"]),
                             key=account.get("account_key") or None,
                             sas_token=account.get("sas_token") or None,
                             endpoint=endpoint, transport=clients.aws_transport,
                             sleep=clients.sleep, environ=clients.environ)
    return AzureBlobStore(str(account["container"]), client=client,
                          account=str(account["account"]), endpoint=endpoint)


def service_url(account: Mapping[str, Any]) -> str:
    """The address requests for this account go to, without a credential."""
    if account.get("type") == "gcs":
        return str(account.get("endpoint") or GCS_ENDPOINT).rstrip("/")
    return str(account.get("endpoint")
               or "https://%s.blob.core.windows.net" % (account.get("account"),)).rstrip("/")


def where(account: Mapping[str, Any], prefix: str) -> str:
    """Where a prefix is, as a person would write it: gs://bucket/prefix, or the address
    of the container followed by the prefix."""
    if account.get("type") == "gcs":
        return "gs://%s/%s" % (account.get("bucket"), prefix)
    return "%s/%s/%s" % (service_url(account), account.get("container"), prefix)


# -- SAS tokens --------------------------------------------------------------------------


def sas_fields(token: Any) -> Dict[str, str]:
    """The parts of a SAS token by name: `sp` permissions, `se` expiry, `sig`, ..."""
    return dict(parse_qsl(str(token or "").lstrip("?"), keep_blank_values=True))


def sas_time(value: Any) -> Optional[float]:
    """Epoch seconds of a time in a SAS token: 2027-06-30, 2027-06-30T00:00Z or
    2027-06-30T00:00:00Z. None when it is not a time."""
    text = str(value or "").strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", text):
        text += "T00:00:00Z"
    elif re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}Z$", text):
        text = text[:-1] + ":00Z"
    try:
        return parse_rfc3339(text).timestamp()
    except (TimeError, TypeError, ValueError):
        return None


def rfc3339(epoch: float) -> str:
    return datetime.fromtimestamp(float(epoch), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sas_expiry(account: Optional[Mapping[str, Any]]) -> Optional[str]:
    """When an account's SAS token stops working, as `2027-06-30T00:00:00Z`. None for
    any other credential, and for a token whose expiry is in a stored access policy."""
    if not account or account.get("type") != "azure" or not account.get("sas_token"):
        return None
    expires = sas_time(sas_fields(account["sas_token"]).get("se"))
    return rfc3339(expires) if expires is not None else None


def native_key_regex(account: Optional[Mapping[str, Any]], pattern: Optional[str]
                     ) -> Optional[str]:
    """A source's file-name pattern for a container that Azure itself named.

    Azure Monitor writes each log category to its own container (`insights-activity-logs`,
    `insights-logs-signinlogs`), and the patterns of those sources expect that name in
    front of each blob name, as it is after a copy to another store. When the account's
    container is that very name, the rest of the pattern is what the blob names match.
    """
    if not account or account.get("type") != "azure" or not pattern or "/" not in pattern:
        return None
    head, rest = pattern.split("/", 1)
    try:
        if re.fullmatch(head, str(account.get("container") or "")) is None:
            return None
        re.compile(rest)
    except re.error:
        return None
    return rest or None


# -- a blob Azure adds to for an hour --------------------------------------------------------

#: Azure Monitor writes one blob per hour and adds to it until the hour is over.
_HOURLY = re.compile(r"(?:^|/)y=(\d{4})/m=(\d{2})/d=(\d{2})/h=(\d{2})/m=\d{2}/PT1H\.json$")
#: How long after its hour an hourly blob is read: Azure can add to it a little late.
HOURLY_SETTLE_SECONDS = 600.0


def hourly_blob_end(key: Any) -> Optional[float]:
    """Epoch seconds at which the hour of an Azure Monitor blob is over: a blob named
    `.../y=2026/m=12/d=20/h=11/m=00/PT1H.json` ends at 12:00 UTC. None for any other
    name."""
    found = _HOURLY.search(key) if isinstance(key, str) else None
    if found is None:
        return None
    year, month, day, hour = (int(part) for part in found.groups())
    try:
        start = datetime(year, month, day, hour, tzinfo=timezone.utc)
    except ValueError:
        return None
    return start.timestamp() + 3600.0


def readable_from(account: Optional[Mapping[str, Any]], key: Any) -> Optional[float]:
    """The time from which the live reader takes an object, or None when it takes it at
    once. Only an hourly blob of an Azure container waits, until ten minutes after its
    hour.

    Why: an object that changed is read again from its start (what was read is kept per
    ETag, and nothing remembers how far into an object a read got). A blob that grows
    for an hour would be indexed once per change: many copies of every event, each
    counted as ingested. Read after its hour, it is read once."""
    if not account or account.get("type") != "azure":
        return None
    end = hourly_blob_end(key)
    return None if end is None else end + HOURLY_SETTLE_SECONDS


# -- can this server's metadata store keep the account? -----------------------------------


def store_gap(store: Any, account: Mapping[str, Any]) -> Optional[str]:
    """Why the metadata store cannot keep this account, or None when it can.

    Found by trying: the store's own checks of a storage account run on a copy and
    nothing is written. `type` means the store refuses the account (a store that only
    knows s3 and local); a field name means the store would keep that secret readable.
    """
    from trailgrep.store import StoreError, kind_spec
    from trailgrep.store.kinds import ValidationContext, is_secret_key
    from trailgrep.store.secrets import find_paths
    spec = kind_spec("storage_accounts")
    trial = dict(copy.deepcopy(dict(account)), name="trial")
    context = ValidationContext(store, "storage_accounts", None, None, "create")
    try:
        for hook in list(spec.validators):
            hook(copy.deepcopy(trial), context)
    except StoreError:
        return "type"
    kept = set(tuple(path) for path in find_paths(trial, spec.secrets, spec.secret_scan,
                                                  is_secret_key))
    for name in SECRET_FIELDS:
        if trial.get(name) not in (None, "") and (name,) not in kept:
            return name
    return None


def need_store(store: Any, account: Optional[Mapping[str, Any]]) -> None:
    """Refuse, before anything is saved, a cloud account this server's metadata store
    cannot keep. Nothing is refused once the store accepts the type and encrypts its
    secrets."""
    if not account or account.get("type") not in CLOUD_TYPES:
        return
    gap = store_gap(store, account)
    if gap is None:
        return
    label = LABELS[account["type"]]
    if gap == "type":
        why = ("its metadata store only takes storage accounts of the types it knows, and "
               "`%s` is not one of them yet" % (account["type"],))
    else:
        why = ("its metadata store would keep `%s` readable instead of encrypted, so "
               "Trailgrep does not save it" % (gap,))
    raise ConnectionsError(
        "This Trailgrep server cannot save a storage account for %s yet: %s. Test connection, "
        "Discover, Preview and the estimate work for it, because they save nothing. Saving "
        "needs a newer metadata store (`trailgrep.store`)." % (label, why),
        "storage_type_unavailable", 501, field="storage_account.type",
        storage_type=account["type"])


__all__ = ["AZURE_KEEPS", "AZURE_ONLY", "AZURE_SECRETS", "CLOUD_TYPES", "GCS_ENDPOINT",
           "GCS_KEEPS", "HOURLY_SETTLE_SECONDS", "LABELS", "SECRET_FIELDS", "TYPE_WORDS",
           "azure_names", "bucket_name", "check", "cleared", "credential_kind",
           "hourly_blob_end", "kind_of", "merge", "native_key_regex", "need_store",
           "object_store", "readable_from", "sas_expiry", "sas_fields", "sas_time",
           "service_url", "store_gap", "where"]
