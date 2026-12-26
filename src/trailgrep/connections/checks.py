"""The checks behind "Check access" and "Test connection". Nothing here saves anything.

Each function returns a list of checks:

    {"id": "list_prefix", "name": "List the prefix", "label": "List the prefix",
     "ok": true, "status": "pass",
     "detail": "Found 12 objects under s3://bucket/AWSLogs/.", "fix": null}

`status` is `pass`, `fail` or `skipped` (a step that could not run because the one
before it failed, or that does not apply). `detail` says what happened in plain words
and `fix` says what to change; a failing check always has a fix. Text from a vendor or
from AWS is passed through `scrub`, so a secret can never appear in a check.

`cause` names the reason in one word, so a page can show the right help without reading
the sentence. A failing check always has one; a passing check has one only when there
is something to look at (it passed, but ...):

    bad_credentials   the key, token, role ARN or external ID is wrong, expired or revoked
    no_permission     the credential is real but may not read this
    wrong_region      the bucket, stream or queue is in another region than entered
    clock_skew        the clock of the Trailgrep server is too far from the vendor's
    not_found         no bucket, queue, stream, tenant or address by that name
    unreachable       no answer: DNS, firewall, proxy or TLS
    address_not_allowed  the URL is plain http, or points at a private, local or cloud
                      metadata address; Trailgrep did not connect
    rate_limited      the vendor asked Trailgrep to slow down
    vendor_down       the vendor's API is failing
    missing_field     a required field is empty
    bad_field         a field has a value that cannot be used
    server_credentials  the Trailgrep server has no AWS identity of its own
    encrypted, archived the objects need a KMS key, or are in cold storage
    empty_prefix      (passes) nothing is stored under the prefix
    no_matching_files (passes) files are there, none is named like this source's files
    no_new_files      (passes) the newest file is more than a day old
    external_id_not_required  (passes) the role can be assumed without the external ID
    grows_in_place    (passes) the newest blob is one Azure adds to for an hour; the
                      connection reads it once, after that hour
    other             anything else; the detail carries the vendor's own words

Google Cloud Storage and Azure Blob Storage use the same words. What their answers mean
is in `cloudfailures.py`.
"""

from __future__ import annotations

import itertools
import os
import re
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence

from trailgrep.collect import COLLECTORS
from trailgrep.collect.errors import (AuthError, CollectorError, ConfigError, HttpError,
                                   RateLimited, TransportError, UrlRefused)
from trailgrep.sources import SourceType

from . import cloudfailures, cloudstorage
from .catalog import WHERE, pull_permissions
from .errors import ConnectionsError

Check = Dict[str, Any]
LIST_SAMPLE = 200


STALE_SECONDS = 86400.0      # a newest file older than this is "no new files"
CLOCK_FIX = ("Correct the clock of the Trailgrep server: turn on time synchronisation (NTP or "
             "chrony) and check `date -u` against the real time, then test again.")
_CLOCK_CODES = ("RequestTimeTooSkewed", "RequestExpired", "InvalidSignatureException",
                "SignatureDoesNotMatch", "AuthFailure")
_CLOCK_WORDS = re.compile(
    r"clock skew|time ?too ?skewed|signature expired|not yet current|request has expired|"
    r"short-lived token|reasonable timeframe|invalid timestamp|timestamp is (too|not)",
    re.I)
_REGION_CODES = ("PermanentRedirect", "AuthorizationHeaderMalformed", "301",
                 "IllegalLocationConstraintException", "InvalidLocationConstraint")
_EXPECTING = re.compile(r"expecting '([a-z0-9-]+)'", re.I)
_THROTTLE_CODES = ("SlowDown", "Throttling", "ThrottlingException", "RequestLimitExceeded",
                   "TooManyRequestsException", "ProvisionedThroughputExceededException")


def check(ident: str, name: str, ok: bool, detail: str, fix: Optional[str] = None,
          status: Optional[str] = None, cause: Optional[str] = None) -> Check:
    if cause is None and not ok and status != "skipped":
        cause = "other"
    return {"id": ident, "name": name, "label": name, "ok": bool(ok),
            "status": status or ("pass" if ok else "fail"), "cause": cause,
            "detail": detail, "fix": fix}


def _because(found: Check, cause: str) -> Check:
    found["cause"] = cause
    return found


def is_clock_skew(err: BaseException, text: str) -> bool:
    """True when a refusal is about time, not about the credential itself. AWS answers
    a badly skewed clock with its own codes; a signature mismatch counts only when the
    message talks about time."""
    code = _code(err)
    if code in ("RequestTimeTooSkewed", "RequestExpired"):
        return True
    return bool(_CLOCK_WORDS.search(text)) and (code in _CLOCK_CODES or not code)


def _clock_check(ident: str, name: str, who: str) -> Check:
    return check(ident, name, False,
                 "%s refused the request because of its time: the clock of the Trailgrep "
                 "server is too far from the real time. The credentials may be fine." % (who,),
                 CLOCK_FIX, cause="clock_skew")


def _age(seconds: float) -> str:
    if seconds >= 2 * 86400:
        return "%d days" % int(seconds // 86400)
    if seconds >= 2 * 3600:
        return "%d hours" % int(seconds // 3600)
    return "%d minutes" % max(1, int(seconds // 60))


def skipped(ident: str, name: str) -> Check:
    """A step that was not run because an earlier one failed."""
    return check(ident, name, False, "Not checked, because the step before it failed.",
                 "Fix the step above, then check again.", "skipped")


def all_ok(checks: Sequence[Check]) -> bool:
    return all(item["ok"] for item in checks)


def scrub(text: Any, secrets: Sequence[Any]) -> str:
    """`text` on one line with every secret value replaced."""
    out = " ".join(str(text).split())
    for secret in secrets:
        if isinstance(secret, str) and len(secret) >= 4:
            out = out.replace(secret, "[hidden]")
    return out[:500]


def _secrets_of(values: Mapping[str, Any]) -> List[str]:
    found = []
    for name, value in values.items():
        if isinstance(value, str) and name not in ("bucket", "prefix", "region", "role_arn",
                                                    "queue_url", "type", "path", "endpoint",
                                                    "kind", "stream", "bootstrap", "topics",
                                                    "domain", "name", "account",
                                                    "container"):
            found.append(value)
        elif isinstance(value, dict):
            found.extend(_secrets_of(value))
    return found


# -- object storage --------------------------------------------------------------------


def _where(account: Mapping[str, Any], prefix: str) -> str:
    if account.get("type") == "local":
        return os.path.join(str(account.get("path") or ""), prefix)
    if account.get("type") in cloudstorage.CLOUD_TYPES:
        return cloudstorage.where(account, prefix)
    return "s3://%s/%s" % (account.get("bucket"), prefix)


def _code(err: BaseException) -> str:
    return str(getattr(err, "code", "") or "")


def _assume_failure(err: BaseException, account: Mapping[str, Any],
                    secrets: Sequence[Any], owns: str = "bucket") -> Check:
    text = scrub(err, secrets)
    role = account.get("role_arn")
    name = "Assume the role"
    if "AccessDenied" in text and owns == "stream":
        given = account.get("external_id")
        return check("assume_role", name, False,
                     "AWS refused to let Trailgrep assume %s%s." % (
                         role, " with the external id" if given else ""),
                     "In the account that owns the stream, open the role (IAM > Roles) and "
                     "check its trust policy: it must name the Trailgrep service role%s. "
                     "Check that `config.role_arn` is that role's ARN. In the Trailgrep "
                     "account, the service role must also be allowed to call "
                     "sts:AssumeRole on this role."
                     % (", and sts:ExternalId must be exactly %s" % (given,) if given else
                        "; when it has a condition on sts:ExternalId, send that value as "
                        "`config.external_id`",), cause="bad_credentials")
    if "no AWS credentials found" in text or "no base credentials" in text:
        return check("assume_role", name, False,
                     "The Trailgrep server has no AWS credentials of its own, so it cannot "
                     "ask for the role.",
                     "Run the Trailgrep server with an instance, task or service-account role, "
                     "or set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY for it, then "
                     "check again.", cause="server_credentials")
    if is_clock_skew(err, text):
        return _clock_check("assume_role", name, "AWS")
    if "AccessDenied" in text:
        return check("assume_role", name, False,
                     "AWS refused to let Trailgrep assume %s with the external id." % (role,),
                     "In the account that owns the bucket, open the role's trust policy "
                     "and check that it names the Trailgrep service role and that "
                     "sts:ExternalId is exactly %s. Check that the role ARN is the RoleArn "
                     "output of the stack. In the Trailgrep account, the service role must "
                     "also be allowed to call sts:AssumeRole on this role."
                     % (account.get("external_id") or "the external id shown on this page",),
                     cause="bad_credentials")
    if "ExpiredToken" in text or "InvalidClientTokenId" in text or "SignatureDoesNotMatch" in text:
        return check("assume_role", name, False,
                     "AWS rejected the Trailgrep server's own credentials: %s" % (text,),
                     "Renew the credentials the Trailgrep server runs with (its role or its "
                     "access key), then check again.", cause="server_credentials")
    if "RegionDisabled" in text:
        return check("assume_role", name, False,
                     "AWS STS is not enabled in the region %s for the account that owns "
                     "the role." % (account.get("region") or "entered",),
                     "Enter the region the bucket is in. For a region that is off by "
                     "default, enable it for the account (AWS console: Account > AWS "
                     "Regions), then check again.", cause="wrong_region")
    if "failed:" in text:
        return check("assume_role", name, False,
                     "Trailgrep could not reach AWS STS: %s" % (text,),
                     "Allow outbound HTTPS from the Trailgrep server to sts.amazonaws.com "
                     "(or the regional STS endpoint), then check again.",
                     cause="unreachable")
    return check("assume_role", name, False, "AWS STS answered: %s" % (text,),
                 "Check the role ARN and the external id against the stack's outputs, "
                 "then check again.")


def _bucket_region(err: BaseException, text: str) -> Optional[str]:
    """The region AWS says the bucket is in, when the refusal names it."""
    named = getattr(err, "region", None)
    if isinstance(named, str) and named:
        return named
    found = _EXPECTING.search(text)
    return (found.group(1) or None) if found else None


def _s3_failure(ident: str, name: str, err: BaseException, account: Mapping[str, Any],
                prefix: str, secrets: Sequence[Any]) -> Check:
    code = _code(err)
    bucket = account.get("bucket")
    text = scrub(err, secrets)
    if isinstance(err, ConnectionsError):
        return check(ident, name, False, err.message, "Correct the field and check again.",
                     cause="bad_field")
    if account.get("type") in cloudstorage.CLOUD_TYPES:
        detail, fix, cause = cloudfailures.failure(err, account, prefix,
                                                   ident == "read_object", text)
        return check(ident, name, False, detail, fix, cause=cause)
    if type(err).__name__ in ("CredentialsError",):
        failed = _assume_failure(err, account, secrets)
        return check(ident, name, False, failed["detail"], failed["fix"],
                     cause=failed["cause"])
    if is_clock_skew(err, text):
        return _clock_check(ident, name, "AWS")
    if code in _REGION_CODES:
        actual = _bucket_region(err, text)
        entered = account.get("region") or "the server's default region"
        return check(ident, name, False,
                     "The bucket %s is not in %s%s." % (
                         bucket, entered, ": AWS says it is in %s" % (actual,) if actual
                         else ""),
                     "Set the region to %s and check again." % (
                         actual or "the one the S3 console shows for the bucket "
                         "(Properties > AWS Region)",), cause="wrong_region")
    if code == "NoSuchBucket":
        return check(ident, name, False, "There is no bucket named %s." % (bucket,),
                     "Check the spelling of the bucket name. Bucket names are global, so "
                     "it must be the exact name shown in the S3 console.",
                     cause="not_found")
    if code in ("AccessDenied", "403", "AllAccessDisabled"):
        if ident == "read_object" and "kms" in text.lower():
            return check(ident, name, False,
                         "The role can list the bucket, but the objects are encrypted "
                         "with a KMS key it may not use.",
                         "Add the key's ARN to the KmsKeyArns parameter (kms_key_arns in "
                         "Terraform) and update the stack, then check again.",
                         cause="encrypted")
        if ident == "read_object":
            return check(ident, name, False,
                         "The role can list %s but may not read the objects." % (
                             _where(account, prefix),),
                         "Allow s3:GetObject on arn:aws:s3:::%s/%s* for the role. If the "
                         "bucket uses a KMS key, also add the key to KmsKeyArns."
                         % (bucket, prefix), cause="no_permission")
        return check(ident, name, False,
                     "The role may not list %s." % (_where(account, prefix),),
                     "Allow s3:ListBucket on arn:aws:s3:::%s for the role. If the role was "
                     "created for a prefix (LogBucketPrefix), the prefix here must start "
                     "with it." % (bucket,), cause="no_permission")
    if code in ("InvalidAccessKeyId", "SignatureDoesNotMatch", "ExpiredToken",
                "InvalidToken"):
        return check(ident, name, False, "AWS rejected the credentials: %s" % (text,),
                     "Check the access key, or check the role again: its session may have "
                     "been revoked.", cause="bad_credentials")
    if code in _THROTTLE_CODES:
        return check(ident, name, False, "S3 asked Trailgrep to slow down (%s)." % (code,),
                     "Check again in a minute. If it keeps happening, another reader is "
                     "listing the same prefix very often.", cause="rate_limited")
    if code == "InvalidObjectState":
        return check(ident, name, False,
                     "The newest object is archived (Glacier) and cannot be read directly.",
                     "Point the connection at a prefix whose objects are in a standard "
                     "storage class, or restore the objects first.", cause="archived")
    if isinstance(err, FileNotFoundError):
        return check(ident, name, False, "The object was removed while it was being read.",
                     "Check again; if it keeps happening, another process is deleting "
                     "objects under this prefix.", cause="not_found")
    if type(err).__name__ == "TransportError":
        return check(ident, name, False, "Trailgrep could not reach the store: %s" % (text,),
                     "Allow outbound HTTPS from the Trailgrep server to S3 in the bucket's "
                     "region, and check the endpoint if you set one.", cause="unreachable")
    if isinstance(err, PermissionError):
        return check(ident, name, False, "The Trailgrep server may not read %s." % (
            _where(account, prefix),),
            "Give the user the Trailgrep server runs as read access to the folder.",
            cause="no_permission")
    return check(ident, name, False, "The store answered: %s" % (text,),
                 "Check the bucket name, the region and the prefix, then check again.")


def _queue_failure(err: BaseException, secrets: Sequence[Any]) -> Check:
    name = "Read the notification queue"
    code = _code(err)
    text = scrub(err, secrets)
    if is_clock_skew(err, text):
        return _clock_check("read_queue", name, "AWS")
    if code in ("AccessDenied", "AccessDeniedException", "KMS.AccessDeniedException"):
        return check("read_queue", name, False, "The role may not read the queue.",
                     "Allow sqs:ReceiveMessage, sqs:DeleteMessage and "
                     "sqs:ChangeMessageVisibility on the queue for the role. Creating the "
                     "stack with CreateQueue=true does this.", cause="no_permission")
    if "NonExistentQueue" in code or code == "QueueDoesNotExist":
        return check("read_queue", name, False, "There is no queue at that URL.",
                     "Copy the QueueUrl output of the stack exactly, including the "
                     "account id and the queue name. The region in the URL must be the "
                     "region the stack was created in.", cause="not_found")
    if isinstance(err, ValueError) and not code:
        return check("read_queue", name, False, "The queue URL is not a URL: %s" % (text,),
                     "Use the QueueUrl output of the stack. It looks like "
                     "https://sqs.us-east-1.amazonaws.com/111122223333/name-events.",
                     cause="bad_field")
    if type(err).__name__ == "CredentialsError":
        failed = _assume_failure(err, {}, secrets)
        return check("read_queue", name, False, failed["detail"], failed["fix"],
                     cause=failed["cause"])
    if type(err).__name__ == "TransportError":
        return check("read_queue", name, False, "Trailgrep could not reach SQS: %s" % (text,),
                     "Allow outbound HTTPS from the Trailgrep server to SQS in the queue's "
                     "region, then check again.", cause="unreachable")
    return check("read_queue", name, False, "SQS answered: %s" % (text,),
                 "Check the queue URL against the stack's QueueUrl output, then check again.")


def _external_id_note(clients: Any, account: Mapping[str, Any]) -> Optional[Check]:
    """Ask for the role once more without the external ID. AWS must refuse: a role that
    anyone holding the Trailgrep service role can assume without it is not protected
    against being used for another customer's bucket. None when AWS refuses (good) or
    the question could not be asked."""
    if not account.get("role_arn") or not account.get("external_id"):
        return None
    try:
        clients.credentials(dict(account, external_id=None)).get()
    except Exception:  # noqa: BLE001 - refused, which is what a correct trust policy does
        return None
    return check("assume_role", "Assume the role", True,
                 "Trailgrep assumed %s with the external id, but AWS also allows it without "
                 "one: the role's trust policy does not require the external ID."
                 % (account.get("role_arn"),),
                 "In the role's trust policy add the condition "
                 "{\"StringEquals\": {\"sts:ExternalId\": \"%s\"}}. The stack and the "
                 "Terraform module of POST /v1/storage-accounts/link do this."
                 % (account.get("external_id"),), cause="external_id_not_required")


def _other_prefixes(store: Any, prefix: str) -> List[str]:
    """Top-level prefixes of the bucket that do hold objects, for "nothing under this
    prefix": at most five, from one short listing."""
    found: List[str] = []
    try:
        for info in itertools.islice(store.list(""), LIST_SAMPLE):
            head = info.key.split("/", 1)[0] + "/" if "/" in info.key else info.key
            if head not in found and not (prefix and head.startswith(prefix)):
                found.append(head)
            if len(found) >= 5:
                break
    except Exception:  # noqa: BLE001 - the role may be limited to the prefix
        return []
    return found


def _detected_region(store: Any, account: Mapping[str, Any]) -> Optional[str]:
    """The region S3 redirected to, when it is not the one that was entered."""
    regions = getattr(getattr(store, "client", None), "_bucket_regions", None)
    actual = regions.get(account.get("bucket")) if isinstance(regions, dict) else None
    entered = account.get("region")
    return actual if isinstance(actual, str) and entered and actual != entered else None


def _refused(clients: Any, ident: str, name: str, err: BaseException,
             account: Mapping[str, Any], prefix: str, secrets: Sequence[Any]) -> Check:
    """`_s3_failure`, with a second look when Google or Azure rejected a credential
    that Trailgrep signs with the time: both answer a clock that is far off like a wrong
    key (Azure always, Google sometimes), so the vendor is asked for the time."""
    found = _s3_failure(ident, name, err, account, prefix, secrets)
    if found["cause"] == "bad_credentials" and cloudfailures.signs_with_time(account):
        offset = cloudfailures.clock_offset(clients, account)
        if offset is not None and abs(offset) > cloudfailures.SKEW_SECONDS:
            detail, fix, cause = cloudfailures.skew_words(offset,
                                                          cloudfailures.vendor(account))
            return check(ident, name, False, detail, fix, cause=cause)
    return found


def storage_checks(clients: Any, account: Mapping[str, Any], prefix: str = "",
                   source: Optional[SourceType] = None,
                   key_regex: Optional[str] = None) -> List[Check]:
    """Check a storage account draft: assume the role with the external id (and see that
    AWS refuses it without), list the prefix, read one object, read the notification
    queue. For a local folder the role step is replaced by "the folder exists"; for
    Google Cloud Storage and Azure Blob Storage by a look at the key or the SAS token,
    and their queue step says that there is none.

    key_regex: the draft's own file-name pattern, when it has one; the source's
    otherwise. It decides which listed objects count as this source's files."""
    secrets = _secrets_of(account)
    checks: List[Check] = []
    local = account.get("type") == "local"
    cloud = account.get("type") in cloudstorage.CLOUD_TYPES
    names = {"assume_role": "Open the folder" if local else "Assume the role",
             "list_prefix": "List the prefix", "read_object": "Read one object",
             "read_queue": "Read the notification queue"}

    # 1. credentials
    if cloud:
        first = cloudfailures.credential_check(account, float(clients.clock()))
        names["assume_role"] = first["name"]
        checks.append(check("assume_role", first["name"], first["ok"], first["detail"],
                            first["fix"], cause=first["cause"]))
    elif local:
        path = account.get("path")
        if isinstance(path, str) and os.path.isdir(path):
            checks.append(check("assume_role", names["assume_role"], True,
                                "The folder %s exists." % (path,)))
        else:
            checks.append(check("assume_role", names["assume_role"], False,
                                "There is no folder at %s on the Trailgrep server." % (path,),
                                "Create the folder, or give the absolute path of the "
                                "folder that holds the log files.", cause="not_found"))
    else:
        try:
            clients.credentials(account).get()
        except Exception as err:  # noqa: BLE001 - every failure becomes a check
            checks.append(_assume_failure(err, account, secrets))
        else:
            if account.get("role_arn"):
                checks.append(_external_id_note(clients, account) or check(
                    "assume_role", names["assume_role"], True,
                    "Trailgrep assumed %s with the external id." % (account.get("role_arn"),)))
            else:
                checks.append(check("assume_role", "Find AWS credentials", True,
                                    "No role was given, so Trailgrep uses its own AWS "
                                    "credentials for this bucket."))
    if not checks[0]["ok"]:
        return checks + [skipped(ident, names[ident])
                         for ident in ("list_prefix", "read_object", "read_queue")]

    # 2. list
    where = _where(account, prefix)
    found: List[Any] = []
    store = None
    try:
        store = clients.object_store(account)
        found = list(itertools.islice(store.list(prefix), LIST_SAMPLE))
    except Exception as err:  # noqa: BLE001
        checks.append(_refused(clients, "list_prefix", names["list_prefix"], err, account,
                               prefix, secrets))
        checks.append(skipped("read_object", names["read_object"]))
    else:
        more = "at least " if len(found) >= LIST_SAMPLE else ""
        wanted = key_regex or (source.key_regex if source else None)
        try:
            pattern = re.compile(wanted) if wanted else None
        except (re.error, TypeError):
            pattern = None   # a pattern that cannot be used is refused when it is saved
        matching = [info for info in found if pattern is None or pattern.search(info.key)]
        listed = check("list_prefix", names["list_prefix"], True,
                       "Found %s%d object%s under %s."
                       % (more, len(found), "" if len(found) == 1 else "s", where))
        if not found:
            listed = check("list_prefix", names["list_prefix"], True,
                           "Trailgrep can list %s, and nothing is stored there yet." % (where,),
                           cause="empty_prefix")
            others = _other_prefixes(store, prefix) if prefix else []
            if others:
                listed["fix"] = ("The bucket does hold objects under: %s. If the logs "
                                 "should already be here, the prefix is probably one of "
                                 "those; a prefix is case-sensitive and has no leading "
                                 "slash." % (", ".join(others),))
        elif not matching:
            listed["cause"] = "no_matching_files"
            listed["detail"] += (" None of them is named like the files of %s (the "
                                 "first is %s)."
                                 % (source.title if source else "this source", found[0].key))
            listed["fix"] = ("Check the prefix with Discover, or set `key_regex` when "
                             "your files are named differently. Preview shows what would "
                             "be read.")
        else:
            newest_at = max(info.last_modified.timestamp() for info in matching)
            age = float(clients.clock()) - newest_at
            if age > STALE_SECONDS and len(found) < LIST_SAMPLE:
                listed["cause"] = "no_new_files"
                listed["detail"] += " The newest is %s old." % (_age(age),)
                listed["fix"] = ("Nothing new has been delivered here for %s. Check "
                                 "that the vendor still writes to this bucket and "
                                 "prefix; to read what is there, create the connection "
                                 "with a backfill." % (_age(age),))
        moved = _detected_region(store, account)
        if moved:
            listed["cause"] = listed["cause"] or "wrong_region"
            listed["detail"] += (" The bucket is in %s, not %s; Trailgrep followed S3's "
                                 "redirect." % (moved, account.get("region")))
            listed["fix"] = listed["fix"] or ("Set the region to %s, which saves a "
                                              "request on every read." % (moved,))
        checks.append(listed)
        # 3. read
        if not found:
            checks.append(check(
                "read_object", names["read_object"], True,
                "Nothing to read yet. Trailgrep will read the first object that arrives.",
                "If logs should already be here, check the prefix: Discover shows what "
                "the bucket holds.", "skipped"))
        else:
            newest = max(matching or found, key=lambda info: info.last_modified)
            try:
                stream = store.open(newest.key)
                try:
                    stream.read(1024)
                finally:
                    stream.close()
            except Exception as err:  # noqa: BLE001
                checks.append(_refused(clients, "read_object", names["read_object"], err,
                                       account, prefix, secrets))
            else:
                read = check("read_object", names["read_object"], True,
                             "Read the start of %s." % (newest.key,))
                if cloudstorage.readable_from(account, newest.key) is not None:
                    # Azure Monitor's hourly blob: it is added to until the hour is over.
                    read["cause"] = "grows_in_place"
                    read["detail"] += (" Azure adds to this blob until its hour is over.")
                    read["fix"] = ("Nothing to change. The connection reads each hourly "
                                   "blob once, ten minutes after its hour is over, so "
                                   "these events are searchable 10 to 70 minutes after "
                                   "Azure wrote them. For less delay, stream the logs to "
                                   "an event hub and forward them to a push connection.")
                checks.append(read)

    # 4. queue
    if cloud:
        checks.append(check("read_queue", names["read_queue"], True,
                            cloudfailures.queue_words(account), None, "skipped"))
    elif local or not account.get("queue_url"):
        checks.append(check(
            "read_queue", names["read_queue"], True,
            "No notification queue was given. Trailgrep will list the prefix once a minute.",
            None if local else "To get new files within seconds, create the stack with "
            "CreateQueue=true and enter its QueueUrl output.", "skipped"))
    else:
        try:
            messages = clients.queue(account).receive_message(1, 0, 0)
        except Exception as err:  # noqa: BLE001
            checks.append(_queue_failure(err, secrets))
        else:
            waiting = ("One notification is waiting and was left in place."
                       if messages else "It is empty at the moment.")
            checks.append(check("read_queue", names["read_queue"], True,
                                "Trailgrep can read the queue. %s" % (waiting,)))
    return checks


# -- API pull --------------------------------------------------------------------------


def _labels(source_type: str) -> Dict[str, str]:
    collector = COLLECTORS.get(source_type)
    return {spec.name: spec.label for spec in (collector.config_fields if collector else ())}


def _credential_place(source_type: str) -> str:
    where = WHERE.get(source_type.split(":", 1)[0], (None, None))[0]
    return " (%s)" % (where,) if where else ""


def _vendor_words(err: BaseException, secrets: Sequence[Any]) -> str:
    """What the vendor (or the collector, about the vendor) said, without the leading
    `HTTP 401:`. Empty when it said nothing more than the status."""
    text = re.sub(r"^HTTP \d+:\s*", "", scrub(err, secrets)).strip()
    return "" if text.lower() in ("", "unauthorized", "forbidden") else text


def pull_failure(err: BaseException, source_type: str, secrets: Sequence[Any]) -> Check:
    """Translate what a collector raised into a failed "read" check."""
    name = "Read from the vendor"
    text = scrub(err, secrets)
    place = _credential_place(source_type)
    if isinstance(err, RateLimited):
        wait = err.retry_after
        return check("read", name, False,
                     "The vendor accepted the request but is rate limiting this "
                     "credential right now (HTTP %d)." % (err.status,),
                     "Wait %s and test again. If another tool shares this credential, "
                     "give Trailgrep its own." % (
                         "%d seconds" % int(wait) if wait else "a minute",),
                     cause="rate_limited")
    if isinstance(err, AuthError):
        said = _vendor_words(err, secrets)
        told = " The vendor said: %s." % (said.rstrip("."),) if said else ""
        if is_clock_skew(err, text):
            return check("read", name, False,
                         "The vendor refused the request because of its time (HTTP %d): "
                         "the clock of the Trailgrep server is too far from the real time. "
                         "The credentials may be fine.%s" % (err.status, told),
                         CLOCK_FIX, cause="clock_skew")
        if err.status == 401:
            return check("read", name, False,
                         "The vendor rejected the credentials (HTTP 401): they are wrong, "
                         "expired or revoked.%s" % (told,),
                         "Create a new credential%s and paste it again. Check for a "
                         "missing first or last character." % (place,),
                         cause="bad_credentials")
        return check("read", name, False,
                     "The vendor recognised the credentials but refused the request "
                     "(HTTP 403): they lack the permission to read these logs.%s" % (told,),
                     "Grant what this source needs, then test again: %s"
                     % (" ".join(pull_permissions(source_type)),), cause="no_permission")
    if isinstance(err, UrlRefused):
        return check("read", name, False,
                     "Trailgrep did not connect: %s" % (text,),
                     "Enter the public https address of the service. When the service "
                     "really runs on your own network (a self-managed GitLab, a GitHub "
                     "Enterprise Server), an administrator can add \"allow_private\": "
                     "true to the connection's config, and \"allow_http\": true when "
                     "it has no TLS. A cloud metadata address is never allowed.",
                     cause="address_not_allowed")
    if isinstance(err, TransportError):
        return check("read", name, False,
                     "Trailgrep could not reach the vendor: %s" % (text,),
                     "Check the domain or URL for a typo, and that the Trailgrep server may "
                     "make outbound HTTPS requests to it.", cause="unreachable")
    if isinstance(err, HttpError):
        if err.status == 404:
            return check("read", name, False,
                         "The vendor has nothing at that address (HTTP 404).",
                         "Check the domain, organisation, tenant or region field: the "
                         "credential is for a different one, or the name is misspelled.",
                         cause="not_found")
        if err.status >= 500:
            return check("read", name, False,
                         "The vendor's API is failing right now (HTTP %d)." % (err.status,),
                         "This is on the vendor's side. Test again in a few minutes; the "
                         "vendor's status page may say more.", cause="vendor_down")
        return check("read", name, False,
                     "The vendor refused the request: %s" % (text,),
                     "Check each field against the vendor's console, then test again.",
                     cause="bad_field")
    if isinstance(err, ConfigError):
        return check("read", name, False, "A setting is not usable: %s" % (text,),
                     "Correct the field named in the message, then test again.",
                     cause="bad_field")
    if isinstance(err, CollectorError):
        return check("read", name, False, "The vendor's answer could not be used: %s"
                     % (text,), "Check each field against the vendor's console, then test "
                     "again.")
    return check("read", name, False, "The test stopped: %s: %s"
                 % (type(err).__name__, text),
                 "Test again. If it keeps failing, the server log has the details.")


def _field_help(source_type: str, names: Sequence[str]) -> str:
    """For each named field: its label, an example and where to find the value, from
    the catalog, so the failed check says what to type without a second request."""
    from .catalog import pull_fields
    known = {field["name"]: field for field in pull_fields(source_type)}
    lines = []
    for field in names:
        spec = known.get(field)
        if spec is None:
            lines.append("`%s`" % (field,))
            continue
        line = "`%s` (%s)" % (field, spec["label"])
        if spec.get("example"):
            line += ", for example %s" % (spec["example"],)
        if spec.get("where"):
            line += ". Where to find it: %s" % (str(spec["where"]).rstrip("."),)
        lines.append(line)
    return ". ".join(lines)


def _config_failure(err: BaseException, source_type: str, secrets: Sequence[Any]) -> Check:
    name = "Check the fields"
    text = scrub(err, secrets)
    if isinstance(err, ConnectionsError):
        return check("config", name, False, err.message,
                     "Choose another way to connect this source.", cause="bad_field")
    found = re.search(r"missing config field\(s\): (.+)$", text)
    if found:
        labels = _labels(source_type)
        missing = [part.strip() for part in found.group(1).split(",")]
        shown = ", ".join("%s (%s)" % (labels.get(field, field), field)
                          for field in missing)
        made = check("config", name, False,
                     "%s missing: %s." % ("This field is" if len(missing) == 1
                                          else "These fields are", shown),
                     "Add %s under `config` and test again: %s."
                     % ("it" if len(missing) == 1 else "them",
                        _field_help(source_type, missing)), cause="missing_field")
        made["fields"] = ["config." + field for field in missing]
        return made
    made = check("config", name, False, "A field is not usable: %s." % (text.rstrip("."),),
                 "Correct that field and test again.", cause="bad_field")
    named = [spec for spec in _labels(source_type) if re.search(
        r"(?<![\w])%s(?![\w])" % re.escape(spec), text)]
    if named:
        made["fields"] = ["config." + field for field in named]
        made["fix"] = "Correct it and test again: %s." % (_field_help(source_type, named),)
    return made


def pull_checks(clients: Any, source_type: str, config: Dict[str, Any]) -> List[Check]:
    """Check a pull draft: the fields, then one real read call through the collector's
    transport, with the vendor's answer in plain words."""
    secrets = _secrets_of(config)
    try:
        collector = clients.collector(source_type, config)
    except Exception as err:  # noqa: BLE001
        return [_config_failure(err, source_type, secrets),
                skipped("read", "Read from the vendor")]
    checks = [check("config", "Check the fields", True, "Every required field is filled in.")]
    # One read, not a full poll: one page, no retries, no waiting.
    collector.max_pages = 1
    collector.max_retries = 0
    collector.sleep = lambda seconds: None
    try:
        events, _cursor = collector.poll(None)
    except Exception as err:  # noqa: BLE001
        checks.append(pull_failure(err, source_type, secrets))
        return checks
    problems = [item for item in getattr(collector, "errors", [])
                if isinstance(item, (AuthError, TransportError))]
    if problems:
        checks.append(pull_failure(problems[0], source_type, secrets))
        return checks
    hours = getattr(collector, "lookback_seconds", 86400.0) / 3600.0
    span = "the last %d hour%s" % (round(hours), "" if round(hours) == 1 else "s")
    if events:
        detail = ("The vendor accepted the credentials and returned %d event%s from %s."
                  % (len(events), "" if len(events) == 1 else "s", span))
    else:
        detail = ("The vendor accepted the credentials. It has no events from %s, which is "
                  "normal for a quiet account." % (span,))
    checks.append(check("read", "Read from the vendor", True, detail))
    return checks


def sample_events(clients: Any, source_type: str, config: Dict[str, Any],
                  limit: int) -> List[Dict[str, Any]]:
    """The first events of one read call, for the preview. Raises what the collector
    raises."""
    collector = clients.collector(source_type, config)
    collector.max_pages = 1
    collector.max_retries = 0
    collector.sleep = lambda seconds: None
    events, _cursor = collector.poll(None)
    return [event for event in events if isinstance(event, dict)][:limit]


# -- streams ---------------------------------------------------------------------------


def stream_checks(clients: Any, config: Dict[str, Any]) -> List[Check]:
    """Check a stream draft by listing the shards of the stream or the partitions of
    each topic."""
    name = "List shards" if config.get("kind") == "kinesis" else "List topics"
    secrets = _secrets_of(config)
    try:
        found = clients.list_stream(config)
    except Exception as err:  # noqa: BLE001
        code = _code(err)
        text = scrub(err, secrets)
        kind = type(err).__name__
        if isinstance(err, ConnectionsError):
            return [check("list", name, False, err.message,
                          "Correct the field and test again.", cause="bad_field")]
        if is_clock_skew(err, text):
            return [_clock_check("list", name, "AWS")]
        if code == "ResourceNotFoundException":
            return [check("list", name, False,
                          "There is no stream named %s in %s." % (
                              config.get("stream"), config.get("region") or "that region"),
                          "Check the stream name and the region; both are shown in the "
                          "Kinesis console. A stream that exists in another region gives "
                          "this same answer.", cause="not_found")]
        if code in ("AccessDeniedException", "AccessDenied"):
            return [check("list", name, False, "The role may not read the stream.",
                          "Allow kinesis:ListShards, kinesis:GetShardIterator and "
                          "kinesis:GetRecords on the stream for the role.",
                          cause="no_permission")]
        if kind == "CredentialsError":
            failed = _assume_failure(err, config, secrets, owns="stream")
            return [check("list", name, False, failed["detail"], failed["fix"],
                          cause=failed["cause"])]
        if kind == "KafkaAuthError":
            return [check("list", name, False,
                          "The cluster rejected the sign-in: %s" % (text,),
                          "Check the user, the password and the sign-in method "
                          "(`mechanism`) against the cluster's listener.",
                          cause="bad_credentials")]
        if kind == "KafkaConnectionError":
            return [check("list", name, False,
                          "No broker could be reached: %s" % (text,),
                          "Check the bootstrap servers (host:port), that the Trailgrep server "
                          "may connect to them, and that TLS and the sign-in method match "
                          "the listener on that port.", cause="unreachable")]
        if kind == "KafkaError":
            return [check("list", name, False, "The cluster refused: %s" % (text,),
                          "Check the topic names, and that the user may Describe and Read "
                          "them.")]
        if isinstance(err, (KeyError, ValueError, TypeError)):
            return [check("list", name, False, "A stream setting is missing or not "
                          "usable: %s" % (text,),
                          "For Kinesis give `stream` and `region`; for Kafka give "
                          "`bootstrap` and `topics`.", cause="missing_field")]
        return [check("list", name, False, "The stream answered: %s" % (text,),
                      "Check the settings and test again.")]
    if config.get("kind") == "kinesis":
        opened = sum(1 for item in found if item.get("open"))
        return [check("list", name, True, "Found %d shard%s (%d open) in %s."
                      % (len(found), "" if len(found) == 1 else "s", opened,
                         config.get("stream")))]
    empty = [item["name"] for item in found if not item.get("partitions")]
    if empty:
        return [check("list", name, False,
                      "The cluster answered, but %s." % (
                          "; ".join("topic %s has no readable partition" % topic
                                    for topic in empty),),
                      "Check the topic names, and that the user may Describe and Read "
                      "them.", cause="no_permission")]
    listed = ", ".join("%s (%d partition%s)" % (item["name"], item["partitions"],
                                               "" if item["partitions"] == 1 else "s")
                       for item in found)
    return [check("list", name, True, "Found %s." % (listed or "no topics",))]


def storage_failure(err: BaseException, account: Mapping[str, Any], prefix: str = "",
                    reading: bool = False) -> Check:
    """Translate what listing (or, with `reading`, opening) an object raised into a
    failed check, for callers outside "Check access": discover, preview, the runner."""
    if reading:
        return _s3_failure("read_object", "Read one object", err, account, prefix,
                           _secrets_of(account))
    return _s3_failure("list_prefix", "List the prefix", err, account, prefix,
                       _secrets_of(account))


def queue_failure(err: BaseException, account: Mapping[str, Any]) -> Check:
    """Translate what reading the notification queue raised into a failed check."""
    return _queue_failure(err, _secrets_of(account))


__all__ = ["CLOCK_FIX", "Check", "all_ok", "check", "is_clock_skew", "pull_checks",
           "pull_failure", "queue_failure",
           "sample_events", "scrub", "skipped", "storage_checks", "storage_failure",
           "stream_checks"]
