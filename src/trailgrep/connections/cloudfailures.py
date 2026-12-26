"""What Google Cloud Storage and Azure Blob Storage answer, in plain words.

`checks.py` turns every failure into a check with a `cause` and a `fix`. This module
holds the part of that which depends on the vendor: which answer means a wrong key,
which a missing permission, which a bucket or container that does not exist.

    credential_check(account, now)        step 1 of "Test connection", without a request
    failure(err, account, prefix, ...)    (detail, fix, cause) for a failed list or read
    clock_offset(clients, account)        how far the vendor's clock is from this server's

Clock skew. Both vendors sign requests with the time (SigV4 for an HMAC key, the
`x-ms-date` header for an Azure account key) and refuse a request more than 15 minutes
off. Google says so in its error code. Azure answers `AuthenticationFailed`, the same as
for a wrong key, and the store keeps only the first line of the message. So when a
signed request is refused as a bad credential, `clock_offset` asks the vendor for the
time (the `Date` header of one unsigned request) and compares. A SAS token is not signed
by Trailgrep, so the server's clock cannot break it.

Only the error's `code`, `status` and class name are read: a backfill worker process
hands errors back as those three.
"""

from __future__ import annotations

import re
import time
from email.utils import parsedate_to_datetime
from typing import Any, Dict, Mapping, Optional, Tuple

from . import cloudstorage

#: The vendors refuse a signed request whose time is further off than this.
SKEW_SECONDS = 900.0
#: The clock requests are signed with. A test replaces it.
signing_clock = time.time
_YEAR = 365 * 86400.0

Failure = Tuple[str, str, str]          # detail, fix, cause
_CLOCK_WORDS = re.compile(r"time ?too ?skewed|request has expired|too large|date header", re.I)
_GCS_KEY_CODES = ("InvalidAccessKeyId", "InvalidSecurity", "SignatureDoesNotMatch",
                  "AuthenticationRequired", "MissingSecurityHeader", "ExpiredToken",
                  "InvalidToken", "401")
_AZURE_KEY_CODES = ("AuthenticationFailed", "InvalidAuthenticationInfo",
                    "NoAuthenticationInformation", "401")
_AZURE_SCOPE_CODES = ("AuthorizationPermissionMismatch", "AuthorizationResourceTypeMismatch",
                      "AuthorizationServiceMismatch", "InsufficientAccountPermissions")
_AZURE_BAD_REQUEST = ("InvalidResourceName", "InvalidUri", "InvalidQueryParameterValue",
                      "OutOfRangeInput", "InvalidHeaderValue", "InvalidInput")


def _code(err: BaseException) -> str:
    return str(getattr(err, "code", "") or "")


def _status(err: BaseException) -> int:
    try:
        return int(getattr(err, "status", 0) or 0)
    except (TypeError, ValueError):
        return 0


def signs_with_time(account: Mapping[str, Any]) -> bool:
    """True when Trailgrep signs each request with the time: an HMAC key, an account key."""
    kind = account.get("type")
    return kind == "gcs" or (kind == "azure" and bool(account.get("account_key")))


def queue_words(account: Mapping[str, Any]) -> str:
    """What the queue step of "Test connection" says for a type that has no queue."""
    if account.get("type") == "gcs":
        return ("Trailgrep does not read Pub/Sub notifications for a Cloud Storage bucket. It "
                "lists the prefix once a minute.")
    return ("Trailgrep does not read Event Grid notifications for a container. It lists the "
            "prefix once a minute.")


# -- step 1: the credential, before any request -------------------------------------------


def credential_check(account: Mapping[str, Any], now: float) -> Dict[str, Any]:
    """The first step of the access checks for a cloud account: `name`, `ok`, `detail`,
    `fix` and `cause`. Nothing is sent. It fails only for what the credential itself
    says for certain (a SAS token that expired, or that does not allow reading and
    listing a container); the vendor decides the rest in the next step."""
    if account.get("type") == "gcs":
        return {"name": "Check the HMAC key", "ok": True, "fix": None, "cause": None,
                "detail": "Trailgrep signs requests to Google Cloud Storage with the HMAC "
                          "key. Google checks the key when the bucket is listed."}
    if account.get("account_key"):
        return {"name": "Check the account key", "ok": True, "fix": None, "cause": None,
                "detail": "Trailgrep signs requests to Azure with the storage account key. "
                          "Azure checks the key when the container is listed."}
    name = "Check the SAS token"
    make = _make_sas(account, now)
    parts = cloudstorage.sas_fields(account.get("sas_token"))
    expires = cloudstorage.sas_time(parts.get("se"))

    def refuse(detail: str, fix: str, cause: str) -> Dict[str, Any]:
        return {"name": name, "ok": False, "detail": detail, "fix": fix, "cause": cause}

    if expires is not None and expires < now - SKEW_SECONDS:
        return refuse("The SAS token expired on %s." % (cloudstorage.rfc3339(expires),),
                      "Create a new SAS token with a later expiry and send it as "
                      "`sas_token`: %s" % (make,), "bad_credentials")
    if parts.get("sr") in ("b", "bs", "bv"):
        return refuse("The SAS token opens one blob, not the container (sr=%s)."
                      % (parts["sr"],),
                      "Create a SAS token for the container: %s" % (make,), "no_permission")
    if "ss" in parts and ("b" not in parts["ss"] or not set("co") <= set(parts.get("srt", ""))):
        return refuse("The account SAS token does not cover reading a container: it needs "
                      "the Blob service (ss=b) and the resource types container and object "
                      "(srt=co); it has ss=%s and srt=%s."
                      % (parts["ss"], parts.get("srt") or "nothing"),
                      "Create a SAS token for the container instead, which is also "
                      "narrower: %s" % (make,), "no_permission")
    allowed = parts.get("sp")
    if allowed is not None and not set("rl") <= set(allowed):
        missing = "read blobs" if "r" not in allowed else "list the container"
        return refuse("The SAS token does not allow Trailgrep to %s: its permissions are "
                      "`%s`, and reading logs needs r (read) and l (list)."
                      % (missing, allowed or "empty"),
                      "Create a SAS token with read and list permission: %s" % (make,),
                      "no_permission")
    if parts.get("si"):
        detail = ("The SAS token uses the stored access policy %s, which holds its "
                  "permissions and its expiry. Azure checks both when the container is "
                  "listed." % (parts["si"],))
    elif expires is not None:
        detail = ("The SAS token allows reading and listing until %s. Azure checks its "
                  "signature when the container is listed." % (cloudstorage.rfc3339(expires),))
    else:
        detail = ("The SAS token is well formed. Azure checks it when the container is "
                  "listed.")
    return {"name": name, "ok": True, "detail": detail, "fix": None, "cause": None}


def _make_sas(account: Mapping[str, Any], now: float) -> str:
    """The command that makes a read-and-list SAS token for the container, good for a
    year from `now`."""
    return ("az storage container generate-sas --account-name %s --name %s --permissions rl "
            "--expiry %sT00:00:00Z --https-only --output tsv"
            % (account.get("account") or "ACCOUNT", account.get("container") or "CONTAINER",
               cloudstorage.rfc3339(now + _YEAR)[:10]))


# -- a failed list or read -----------------------------------------------------------------


def failure(err: BaseException, account: Mapping[str, Any], prefix: str, reading: bool,
            text: str) -> Failure:
    """`(detail, fix, cause)` for what listing (or, with `reading`, opening an object
    of) a cloud account raised. `text` is the error on one line with secrets removed."""
    if account.get("type") == "gcs":
        return _gcs(err, account, prefix, reading, text)
    return _azure(err, account, prefix, reading, text)


def _gone(err: BaseException) -> bool:
    return isinstance(err, FileNotFoundError) or type(err).__name__ == "FileNotFoundError"


def _gcs(err: BaseException, account: Mapping[str, Any], prefix: str, reading: bool,
         text: str) -> Failure:
    code, status, kind = _code(err), _status(err), type(err).__name__
    bucket = account.get("bucket")
    place = cloudstorage.where(account, prefix)
    grant = ("gcloud storage buckets add-iam-policy-binding gs://%s "
             "--member=serviceAccount:SERVICE_ACCOUNT_EMAIL "
             "--role=roles/storage.objectViewer" % (bucket,))
    if kind == "TransportError":
        return ("Trailgrep could not reach Google Cloud Storage: %s" % (text,),
                "Allow outbound HTTPS from the Trailgrep server to storage.googleapis.com, "
                "and check `endpoint` if you set one.", "unreachable")
    if code in ("RequestTimeTooSkewed", "RequestExpired") or (
            code in ("AccessDenied", "SignatureDoesNotMatch", "InvalidArgument")
            and _CLOCK_WORDS.search(text)):
        return ("Google refused the request because of its time: the clock of the Trailgrep "
                "server is too far from the real time. The HMAC key may be fine.",
                _clock_fix(), "clock_skew")
    if code == "NoSuchBucket":
        return ("There is no Cloud Storage bucket named %s." % (bucket,),
                "Check the spelling. `gcloud storage ls` lists the buckets of a project; "
                "the name is the part after gs://.", "not_found")
    if code in _GCS_KEY_CODES:
        return ("Google rejected the HMAC key: %s" % (text,),
                "Check `access_key_id` (it starts with GOOG) and `secret_access_key` for a "
                "missing character, and that the key is still active: gcloud storage hmac "
                "list. A deleted key cannot be restored; create a new one with gcloud "
                "storage hmac create SERVICE_ACCOUNT_EMAIL and send both values.",
                "bad_credentials")
    if code in ("AccessDenied", "Forbidden", "403", "AccountProblem"):
        if reading:
            return ("The service account of the HMAC key can list %s but may not read the "
                    "objects." % (place,),
                    "Grant it the role Storage Object Viewer on the bucket: %s" % (grant,),
                    "no_permission")
        return ("The service account of the HMAC key may not list %s." % (place,),
                "Grant it the role Storage Object Viewer on the bucket, which allows "
                "listing and reading and nothing that writes: %s" % (grant,),
                "no_permission")
    if code == "UserProjectMissing":
        return ("The bucket %s has Requester Pays turned on, which Trailgrep cannot read."
                % (bucket,),
                "Turn it off (gcloud storage buckets update gs://%s --no-requester-pays), "
                "or route these logs to a bucket without it." % (bucket,), "other")
    if "CustomerEncryption" in code:
        return ("The objects are encrypted with a customer-supplied key that Trailgrep does "
                "not have.",
                "Write the logs without a customer-supplied encryption key. A Cloud KMS "
                "key set on the bucket works: Google decrypts for every reader that may "
                "read the object.", "encrypted")
    if code in ("SlowDown", "TooManyRequests", "429") or status == 429:
        return ("Google Cloud Storage asked Trailgrep to slow down (%s)." % (code or status,),
                "Check again in a minute. If it keeps happening, another reader is "
                "listing the same prefix very often.", "rate_limited")
    if _gone(err) or code == "NoSuchKey":
        return ("The object was removed while it was being read.",
                "Check again; if it keeps happening, another process is deleting objects "
                "under this prefix.", "not_found")
    if status >= 500 or code in ("InternalError", "ServiceUnavailable", "500", "502", "503",
                                 "504"):
        return ("Google Cloud Storage is failing right now (%s)." % (code or status,),
                "This is on Google's side. Check again in a few minutes.", "vendor_down")
    if code in ("InvalidBucketName", "InvalidArgument", "InvalidURI"):
        return ("Google could not use the request: %s" % (text,),
                "Check `bucket` and `endpoint`, then check again.", "bad_field")
    return ("Google Cloud Storage answered: %s" % (text,),
            "Check the bucket name and the prefix, then check again.", "other")


def _sas_refusal(account: Mapping[str, Any], text: str) -> Failure:
    parts = cloudstorage.sas_fields(account.get("sas_token"))
    now = signing_clock()
    expires = cloudstorage.sas_time(parts.get("se"))
    starts = cloudstorage.sas_time(parts.get("st"))
    make = _make_sas(account, now)
    if expires is not None and expires < now:
        return ("Azure rejected the SAS token: it expired on %s."
                % (cloudstorage.rfc3339(expires),),
                "Create a new SAS token with a later expiry and send it as `sas_token`: "
                "%s" % (make,), "bad_credentials")
    if starts is not None and starts > now - SKEW_SECONDS:
        return ("Azure rejected the SAS token. It is not valid before %s, and clocks "
                "differ by a few minutes." % (cloudstorage.rfc3339(starts),),
                "Wait until then, or create a token without a start time (leave out "
                "--start): %s" % (make,), "bad_credentials")
    return ("Azure rejected the SAS token: %s" % (text,),
            "Check that the whole token was pasted (it ends with the sig= value) and that "
            "it was made for the container %s of the storage account %s. A token stops "
            "working when the account key that signed it is rotated, or when its stored "
            "access policy is deleted. Create a new one: %s"
            % (account.get("container"), account.get("account"), make), "bad_credentials")


def _azure(err: BaseException, account: Mapping[str, Any], prefix: str, reading: bool,
           text: str) -> Failure:
    code, status, kind = _code(err), _status(err), type(err).__name__
    name, container = account.get("account"), account.get("container")
    sas = bool(account.get("sas_token"))
    what = "SAS token" if sas else "account key"
    place = cloudstorage.where(account, prefix)
    host = cloudstorage.service_url(account).split("://", 1)[-1]
    if kind == "TransportError":
        return ("Trailgrep could not reach %s: %s" % (host, text),
                "Check the storage account name: a name that does not exist has no "
                "address. Then allow outbound HTTPS from the Trailgrep server to %s, and "
                "check `endpoint` if you set one." % (host,), "unreachable")
    if code in _AZURE_KEY_CODES:
        if sas:
            return _sas_refusal(account, text)
        return ("Azure rejected the storage account key: %s" % (text,),
                "Copy the key again (az storage account keys list --account-name %s "
                "--query \"[0].value\" --output tsv) and check that it belongs to the "
                "storage account %s; a key that was rotated stops working. Azure answers "
                "the same way when the clock of the Trailgrep server is more than 15 minutes "
                "off: Test connection tells the two apart." % (name, name),
                "bad_credentials")
    if code in _AZURE_SCOPE_CODES:
        fix = ("Create the SAS token with read and list permission for the container: %s"
               % (_make_sas(account, signing_clock()),)) if sas else (
            "Check that `account_key` is a key of the storage account %s." % (name,))
        if reading:
            return ("The %s allows listing %s but not reading the blobs." % (what, place),
                    fix, "no_permission")
        return ("The %s does not allow listing %s." % (what, place), fix, "no_permission")
    if code in ("AuthorizationSourceIPMismatch", "AuthorizationProtocolMismatch"):
        return ("The SAS token does not allow this request: it is limited to other IP "
                "addresses, or to HTTPS (%s)." % (code,),
                "Create the token without an IP range, or with the public address of the "
                "Trailgrep server, and use an https endpoint.", "no_permission")
    if code == "AuthorizationFailure":
        return ("The storage account %s refused the request before it looked at the %s: "
                "its firewall does not allow the Trailgrep server." % (name, what),
                "In the storage account open Networking and allow the public IP address "
                "of the Trailgrep server (or the virtual network it runs in), then check "
                "again.", "no_permission")
    if code == "KeyBasedAuthenticationNotPermitted":
        return ("The storage account %s does not allow signing in with an account key, and "
                "it refuses a SAS token signed with one too." % (name,),
                "Allow it (az storage account update --name %s --resource-group "
                "RESOURCE_GROUP --allow-shared-key-access true), or keep these logs in a "
                "storage account that allows it. Microsoft Entra ID sign-in is not built."
                % (name,), "no_permission")
    if code in ("ContainerNotFound", "ContainerBeingDeleted", "ContainerDisabled"):
        return ("The storage account %s has no container named %s." % (name, container),
                "Check the spelling: az storage container list --account-name %s --query "
                "\"[].name\" lists the containers. Azure Monitor names its containers "
                "insights-activity-logs and insights-logs-<category>." % (name,),
                "not_found")
    if _gone(err) or code == "BlobNotFound":
        return ("The blob was removed while it was being read.",
                "Check again; if it keeps happening, another process is deleting blobs "
                "under this prefix.", "not_found")
    if code == "BlobArchived":
        return ("The newest blob is in the archive tier and cannot be read directly.",
                "Point the connection at blobs in the hot or cool tier, or rehydrate the "
                "blobs first.", "archived")
    if "CustomerSpecifiedEncryption" in code or "CustomerProvidedKey" in code:
        return ("The blobs are encrypted with a customer-provided key that Trailgrep does not "
                "have.",
                "Write the logs without a customer-provided key. A customer-managed key "
                "set on the storage account works: Azure decrypts for every reader.",
                "encrypted")
    if code == "ServerBusy" or status == 429:
        return ("Azure asked Trailgrep to slow down (%s)." % (code or status,),
                "Check again in a minute. If it keeps happening, the storage account is "
                "at its request limit.", "rate_limited")
    if status == 404 or code == "ResourceNotFound":
        return ("Azure has nothing at %s." % (place,),
                "Check `account`, `container` and `endpoint`.", "not_found")
    if status >= 500 or code in ("InternalError", "OperationTimedOut"):
        return ("Azure Blob Storage is failing right now (%s)." % (code or status,),
                "This is on Azure's side. Check again in a few minutes.", "vendor_down")
    if code in _AZURE_BAD_REQUEST or kind == "ObjectStoreError":
        return ("Azure could not use the request: %s" % (text,),
                "Check `account`, `container` and `endpoint`, then check again.",
                "bad_field")
    if code == "InvalidListing":
        return ("The address did not answer like Azure Blob Storage: %s" % (text,),
                "Check `endpoint`: it must be the Blob service address of the storage "
                "account, for example https://%s.blob.core.windows.net." % (name,), "other")
    return ("Azure answered: %s" % (text,),
            "Check the storage account, the container and the prefix, then check again.",
            "other")


# -- the clock -------------------------------------------------------------------------------


def _clock_fix() -> str:
    return ("Correct the clock of the Trailgrep server: turn on time synchronisation (NTP or "
            "chrony) and check `date -u` against the real time, then test again.")


def clock_offset(clients: Any, account: Mapping[str, Any]) -> Optional[float]:
    """Seconds the vendor's clock is ahead of the clock Trailgrep signs with (negative when
    it is behind), from the `Date` header of one request without a credential. None
    when there was no answer, or it carried no date."""
    from trailgrep.aws.http import Request, urllib_transport
    transport = getattr(clients, "aws_transport", None) or urllib_transport
    try:
        asked = signing_clock()
        response = transport(Request("GET", cloudstorage.service_url(account) + "/", {},
                                     None, 10.0))
        try:
            stamp = response.header("date")
        finally:
            response.close()
        if not stamp:
            return None
        return parsedate_to_datetime(stamp).timestamp() - (asked + signing_clock()) / 2.0
    except Exception:  # noqa: BLE001 - a second opinion only; the first answer stands
        return None


def skew_words(offset: float, vendor: str) -> Failure:
    """The failed check for a clock that is `offset` seconds off."""
    minutes = max(1, int(abs(offset) // 60))
    return ("%s refused the request because of its time: the clock of the Trailgrep server is "
            "%d minutes %s. The credentials may be fine."
            % (vendor, minutes, "behind" if offset > 0 else "ahead"),
            _clock_fix(), "clock_skew")


def vendor(account: Mapping[str, Any]) -> str:
    return "Google" if account.get("type") == "gcs" else "Azure"


__all__ = ["SKEW_SECONDS", "clock_offset", "credential_check", "failure", "queue_words",
           "signs_with_time", "skew_words", "vendor"]
