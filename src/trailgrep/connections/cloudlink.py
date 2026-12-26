"""Linking a Google Cloud Storage bucket or an Azure container: the commands that create
a credential which can only read the logs.

    gcs     A service account with the role Storage Object Viewer on the one bucket, and
            an HMAC key for it (gcloud, or Terraform).
    azure   A SAS token for the one container with read and list permission, made from
            a stored access policy so that it can be withdrawn (az, or Terraform).

`POST /v1/storage-accounts/link` with `"type": "gcs"` or `"type": "azure"` answers with
what is built here, next to the fields, the permissions and the limits of that storage
type. Called with the type alone it answers with placeholders in capital letters
(BUCKET, PROJECT_ID), so a page can show the commands before anything is typed. Every
value that reaches a command line goes through `shlex.quote`.

Nothing here creates anything: Trailgrep has no credential in the customer's cloud. The
commands were written from the vendors' documentation and were not run against a real
project or subscription.
"""

from __future__ import annotations

import re
import shlex
import time
from typing import Any, Dict, List, Mapping, Optional

from . import cloudstorage
from .catalog import storage_details, storage_fields
from .drafts import no_placeholders
from .errors import bad

TEST_PATH = "/v1/storage-accounts/test"
ROLE = "roles/storage.objectViewer"
NOT_RUN = ("These commands were written from the vendor's documentation. They were not run "
           "against a real account, so read them before you run them.")
_PROJECT = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_POLICY = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_RESOURCE_GROUP = re.compile(r"^[-\w.()]{1,90}$")
_YEAR = 365 * 86400.0


def _hcl(value: str) -> str:
    return '"%s"' % (value.replace("\\", "\\\\").replace('"', '\\"'),)


def _named(body: Mapping[str, Any], name: str, pattern: Any, what: str) -> Optional[str]:
    value = body.get(name)
    if value in (None, ""):
        return None
    if not isinstance(value, str) or not pattern.match(value):
        raise bad("`%s` must be %s." % (name, what), field=name)
    return value


def _test(account: Dict[str, Any], prefix: str, note: str) -> Dict[str, Any]:
    fill = ["storage_account." + name for name, value in account.items()
            if isinstance(value, str) and value.startswith("<")]
    return {"method": "POST", "path": TEST_PATH,
            "body": {"storage_account": account, "prefix": prefix}, "fill_in": fill,
            "note": "%s Replace %s first." % (note, " and ".join(
                "`%s`" % (name,) for name in fill))}


def gcs_instructions(body: Mapping[str, Any], prefix: str = "") -> Dict[str, Any]:
    """The commands for one Cloud Storage bucket. `body`: `bucket`, `project` (the ID of
    the project that owns it) and `service_account` (the name to create, trailgrep-reader
    when omitted)."""
    bucket = cloudstorage.bucket_name(body) if body.get("bucket") not in (None, "") else None
    project = _named(body, "project", _PROJECT, "a Google Cloud project ID such as "
                     "example-project: 6 to 30 lowercase letters, digits and hyphens")
    name = _named(body, "service_account", _PROJECT, "a short name for the service account "
                  "such as trailgrep-reader: 6 to 30 lowercase letters, digits and hyphens"
                  ) or "trailgrep-reader"
    missing = []
    if bucket is None:
        missing.append({"field": "bucket", "fix": "Send `bucket`: the bucket's name without "
                        "gs://. Until then the commands say BUCKET."})
    if project is None:
        missing.append({"field": "project", "fix": "Send `project`: the ID of the project "
                        "that owns the bucket (gcloud config get-value project). Until "
                        "then the commands say PROJECT_ID."})
    shown_bucket, shown_project = bucket or "BUCKET", project or "PROJECT_ID"
    email = "%s@%s.iam.gserviceaccount.com" % (name, shown_project)
    quote = shlex.quote
    cli = [
        "gcloud iam service-accounts create %s --project=%s --display-name=%s"
        % (quote(name), quote(shown_project), quote("Trailgrep log reader")),
        "gcloud storage buckets add-iam-policy-binding %s --member=%s --role=%s"
        % (quote("gs://" + shown_bucket), quote("serviceAccount:" + email), ROLE),
        "gcloud storage hmac create %s --project=%s" % (quote(email), quote(shown_project)),
    ]
    terraform = "\n".join([
        'resource "google_service_account" "trailgrep_reader" {',
        "  project      = %s" % (_hcl(shown_project),),
        "  account_id   = %s" % (_hcl(name),),
        '  display_name = "Trailgrep log reader"',
        "}",
        "",
        'resource "google_storage_bucket_iam_member" "trailgrep_reader" {',
        "  bucket = %s" % (_hcl(shown_bucket),),
        "  role   = %s" % (_hcl(ROLE),),
        '  member = "serviceAccount:${google_service_account.trailgrep_reader.email}"',
        "}",
        "",
        'resource "google_storage_hmac_key" "trailgrep_reader" {',
        "  project               = %s" % (_hcl(shown_project),),
        "  service_account_email = google_service_account.trailgrep_reader.email",
        "}",
        "",
        'output "trailgrep_access_key_id" {',
        "  value = google_storage_hmac_key.trailgrep_reader.access_id",
        "}",
        "",
        'output "trailgrep_secret_access_key" {',
        "  value     = google_storage_hmac_key.trailgrep_reader.secret",
        "  sensitive = true",
        "}",
    ]) + "\n"
    account = {"type": "gcs", "bucket": bucket or "<bucket name>",
               "access_key_id": "<accessId printed by the last command>",
               "secret_access_key": "<secret printed by the last command>"}
    out = storage_details("gcs")
    out.update(
        bucket=bucket, prefix=prefix, project=project, service_account=email, role=ROLE,
        cli=cli, terraform=terraform, missing=missing, not_run=NOT_RUN,
        test=_test(account, prefix,
                   "Run this after the commands. It lists the prefix and reads one "
                   "object with the HMAC key, and says what to change when a step fails."),
        revoke=["gcloud storage hmac update ACCESS_ID --deactivate",
                "gcloud storage hmac delete ACCESS_ID"],
        next="Run the three commands in the project that owns the bucket. The first "
             "creates a service account, the second lets it read this bucket and nothing "
             "else, the third prints an HMAC key once: its accessId is `access_key_id` "
             "and its secret is `secret_access_key`. With Terraform, read the two outputs "
             "(terraform output -raw trailgrep_secret_access_key).")
    return out


def azure_instructions(body: Mapping[str, Any], prefix: str = "",
                       now: Optional[float] = None) -> Dict[str, Any]:
    """The commands for one Azure container. `body`: `account`, `container`, `expiry`
    (when the token stops working; a year from now when omitted), `policy` (the name of
    the stored access policy, trailgrep-read when omitted) and `resource_group` (used by
    Terraform and to list the account keys)."""
    account = container = None
    if body.get("account") not in (None, "") or body.get("container") not in (None, ""):
        account, container = cloudstorage.azure_names(body)
    policy = _named(body, "policy", _POLICY, "a name for the stored access policy such as "
                    "trailgrep-read: up to 64 letters, digits and hyphens") or "trailgrep-read"
    group = _named(body, "resource_group", _RESOURCE_GROUP, "the name of the resource "
                   "group the storage account is in, for example example-rg")
    moment = float(now) if now is not None else time.time()
    if body.get("expiry") in (None, ""):
        day = cloudstorage.rfc3339(moment + _YEAR)[:10]
        expiry, start = day + "T00:00:00Z", cloudstorage.rfc3339(moment)[:10] + "T00:00:00Z"
    else:
        ends = cloudstorage.sas_time(body["expiry"])
        if ends is None or ends <= moment:
            raise bad("`expiry` must be a time in the future such as 2027-06-30T00:00:00Z: "
                      "when the SAS token stops working.", field="expiry")
        expiry, start = cloudstorage.rfc3339(ends), cloudstorage.rfc3339(moment)[:10] \
            + "T00:00:00Z"
    missing = []
    if account is None:
        missing.append({"field": "account", "fix": "Send `account` and `container`: the "
                        "storage account and the container the logs are in. Until then "
                        "the commands say ACCOUNT and CONTAINER."})
    if group is None:
        missing.append({"field": "resource_group", "fix": "Send `resource_group` to fill "
                        "it in to the Terraform snippet and the key listing. Until then "
                        "they say RESOURCE_GROUP. The two SAS commands do not need it."})
    shown_account, shown_container = account or "ACCOUNT", container or "CONTAINER"
    shown_group = group or "RESOURCE_GROUP"
    quote = shlex.quote
    where = "--account-name %s" % (quote(shown_account),)
    cli = [
        "az storage container policy create %s --container-name %s --name %s "
        "--permissions rl --expiry %s --auth-mode key"
        % (where, quote(shown_container), quote(policy), quote(expiry)),
        "az storage container generate-sas %s --name %s --policy-name %s --https-only "
        "--auth-mode key --output tsv" % (where, quote(shown_container), quote(policy)),
    ]
    alternatives = [
        {"name": "A SAS token without a stored access policy",
         "cli": ["az storage container generate-sas %s --name %s --permissions rl --expiry "
                 "%s --https-only --auth-mode key --output tsv"
                 % (where, quote(shown_container), quote(expiry))],
         "note": "One command. The token carries its own expiry, which Trailgrep reads from "
                 "it. It cannot be withdrawn before then except by rotating the account "
                 "key that signed it."},
        {"name": "The storage account key",
         "cli": ["az storage account keys list %s --resource-group %s --query %s --output "
                 "tsv" % (where, quote(shown_group), quote("[0].value"))],
         "note": "Send it as `account_key` in place of `sas_token`. It can read and write "
                 "the whole storage account, so use it only where a SAS token is not "
                 "possible."},
    ]
    terraform = "\n".join([
        'data "azurerm_storage_account" "logs" {',
        "  name                = %s" % (_hcl(shown_account),),
        "  resource_group_name = %s" % (_hcl(shown_group),),
        "}",
        "",
        'data "azurerm_storage_account_blob_container_sas" "trailgrep" {',
        "  connection_string = data.azurerm_storage_account.logs.primary_connection_string",
        "  container_name    = %s" % (_hcl(shown_container),),
        "  https_only        = true",
        "  start             = %s" % (_hcl(start),),
        "  expiry            = %s" % (_hcl(expiry),),
        "",
        "  permissions {",
        "    read   = true",
        "    list   = true",
        "    add    = false",
        "    create = false",
        "    write  = false",
        "    delete = false",
        "  }",
        "}",
        "",
        'output "trailgrep_sas_token" {',
        "  value     = data.azurerm_storage_account_blob_container_sas.trailgrep.sas",
        "  sensitive = true",
        "}",
    ]) + "\n"
    stored = {"type": "azure", "account": account or "<storage account name>",
              "container": container or "<container name>",
              "sas_token": "<token printed by the last command>"}
    out = storage_details("azure")
    out.update(
        account=account, container=container, prefix=prefix, policy=policy, expiry=expiry,
        resource_group=group, cli=cli, alternatives=alternatives, terraform=terraform,
        missing=missing, not_run=NOT_RUN,
        test=_test(stored, prefix,
                   "Run this after the commands. It checks the token, lists the prefix "
                   "and reads one blob, and says what to change when a step fails."),
        credential_expires_at=expiry,
        revoke=["az storage container policy delete %s --container-name %s --name %s "
                "--auth-mode key" % (where, quote(shown_container), quote(policy))],
        next="Run the two commands as someone who may read the storage account's keys. "
             "The first stores an access policy on the container (read and list, until "
             "%s); the second prints a SAS token made from it: that is `sas_token`. A "
             "token made from a policy does not carry its expiry, so send "
             "\"credential_expires_at\": \"%s\" when you create the connection and Trailgrep "
             "warns before it stops working. Deleting the policy withdraws the token."
             % (expiry, expiry))
    return out


def instructions(body: Mapping[str, Any], now: Optional[float] = None) -> Dict[str, Any]:
    """`POST /v1/storage-accounts/link` for a body whose type is gcs or azure."""
    kind = cloudstorage.kind_of(body)
    no_placeholders({name: value for name, value in body.items() if name != "type"},
                    storage_fields(kind), "")
    prefix = body.get("prefix") or ""
    if not isinstance(prefix, str) or prefix.startswith("/") or "*" in prefix:
        raise bad("`prefix` must be the start of the object names, without a leading "
                  "slash and without wildcards, for example logs/. Leave it empty for the "
                  "whole %s." % ("bucket" if kind == "gcs" else "container",), field="prefix")
    if kind == "gcs":
        return gcs_instructions(body, prefix)
    return azure_instructions(body, prefix, now)


def commands(found: Mapping[str, Any]) -> List[str]:
    """Every command line of an answer, the alternatives included."""
    lines = list(found.get("cli") or [])
    for other in found.get("alternatives") or []:
        lines.extend(other.get("cli") or [])
    return lines


__all__ = ["NOT_RUN", "TEST_PATH", "azure_instructions", "commands", "gcs_instructions",
           "instructions"]
