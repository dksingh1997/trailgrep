"""Google Cloud audit log entries, `cloudaudit.googleapis.com` (`gcp:audit`)."""

from __future__ import annotations

import re
from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import (FAILURE, SUCCESS, as_dict, dig, ecs, email, first, integer, ip, safe,
                      tail, text)

_PROJECT = re.compile(r"^projects/([^/]+)/")


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit LogEntry to the `ecs` object."""
    payload = as_dict(event.get("protoPayload"))
    auth = as_dict(payload.get("authenticationInfo"))
    request = as_dict(payload.get("requestMetadata"))
    labels = as_dict(dig(event, "resource", "labels"))
    # `status` is empty on success and carries a google.rpc.Code number on failure.
    code = integer(dig(payload, "status", "code"))
    message = text(dig(payload, "status", "message"))
    failed = bool(code) or (code is None and message is not None)

    project = text(labels.get("project_id"))
    if project is None:
        match = _PROJECT.match(text(event.get("logName")) or "")
        project = match.group(1) if match else None

    principal = text(auth.get("principalEmail"))
    return ecs({
        "event.action": text(payload.get("methodName")),
        "event.outcome": FAILURE if failed else SUCCESS,
        "event.provider": text(payload.get("serviceName")),
        "user.name": first(principal, auth.get("principalSubject")),
        "user.id": first(auth.get("principalSubject"), principal),
        "user.email": email(principal),
        # A call signed with a service account key names it: `.../keys/<key id>`.
        "user.access_key.id": tail(auth.get("serviceAccountKeyName")),
        # Internal callers are logged as `private` or `gce-internal-ip`, not an address.
        "source.ip": ip(request.get("callerIp")),
        "user_agent.original": text(request.get("callerSuppliedUserAgent")),
        "cloud.provider": "gcp",
        "cloud.account.id": project,
        "cloud.region": first(labels.get("location"), labels.get("region"), labels.get("zone")),
        "resource.name": text(payload.get("resourceName")),
        "resource.type": text(dig(event, "resource", "type")),
        "error.code": text(code) if failed else None,
        "error.message": message if failed else None,
    })


SETUP = """\
1. In the Google Cloud console open **Logging > Log router** at the organization or
   folder level and create a sink. Turn on "include logs from child resources" so one
   sink covers every project.
2. Use the inclusion filter `logName:"cloudaudit.googleapis.com"`. Admin Activity logs
   are always written; enable Data Access logs under **IAM & Admin > Audit Logs** for
   the services you care about.
3. Choose where the sink writes. Either a Cloud Storage bucket, which Trailgrep reads
   directly, or a Pub/Sub topic with a push subscription that points at a Trailgrep push
   receiver.
4. Grant the sink's writer identity permission on the destination (Storage Object
   Creator on the bucket, or Pub/Sub Publisher on the topic).
5. In Trailgrep add a connection of type `gcp:audit`. For the bucket, choose Google Cloud
   Storage and enter the bucket and an HMAC key of a service account that may read it
   (Storage Object Viewer). For Pub/Sub, choose HTTP push.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "status": {},
            "authenticationInfo": {
                "principalEmail": "alice@example.com",
                "principalSubject": "user:alice@example.com",
            },
            "requestMetadata": {
                "callerIp": "198.51.100.24",
                "callerSuppliedUserAgent": "google-cloud-sdk gcloud/502.0.0 command/"
                                           "gcloud.iam.service-accounts.keys.create",
                "requestAttributes": {"time": "2026-12-20T10:08:15.201Z", "auth": {}},
                "destinationAttributes": {},
            },
            "serviceName": "iam.googleapis.com",
            "methodName": "google.iam.admin.v1.CreateServiceAccountKey",
            "authorizationInfo": [
                {
                    "resource": "projects/-/serviceAccounts/100000000000000000101",
                    "permission": "iam.serviceAccountKeys.create",
                    "granted": True,
                    "resourceAttributes": {},
                }
            ],
            "resourceName": "projects/-/serviceAccounts/100000000000000000101",
            "request": {
                "@type": "type.googleapis.com/google.iam.admin.v1.CreateServiceAccountKeyRequest",
                "name": "projects/-/serviceAccounts/"
                        "deployer@example-project.iam.gserviceaccount.com",
                "private_key_type": 2,
            },
        },
        "insertId": "1a2b3c4dexample1",
        "resource": {
            "type": "service_account",
            "labels": {
                "project_id": "example-project",
                "email_id": "deployer@example-project.iam.gserviceaccount.com",
                "unique_id": "100000000000000000101",
            },
        },
        "timestamp": "2026-12-20T10:08:15.118Z",
        "severity": "NOTICE",
        "logName": "projects/example-project/logs/cloudaudit.googleapis.com%2Factivity",
        "receiveTimestamp": "2026-12-20T10:08:16.004Z",
    },
    {
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "status": {
                "code": 7,
                "message": "Permission 'storage.buckets.setIamPolicy' denied on resource "
                           "(or it may not exist).",
            },
            "authenticationInfo": {
                "principalEmail": "ci-runner@example-project.iam.gserviceaccount.com",
                "serviceAccountKeyName": "//iam.googleapis.com/projects/example-project/"
                                         "serviceAccounts/ci-runner@example-project.iam."
                                         "gserviceaccount.com/keys/"
                                         "0a1b2c3d4e5f60718293a4b5c6d7e8f901234567",
            },
            "requestMetadata": {
                "callerIp": "203.0.113.80",
                "callerSuppliedUserAgent": "Terraform/1.9.5 (+https://www.terraform.io) "
                                           "terraform-provider-google/6.4.0",
                "requestAttributes": {"time": "2026-12-20T10:13:02.440Z", "auth": {}},
                "destinationAttributes": {},
            },
            "serviceName": "storage.googleapis.com",
            "methodName": "storage.setIamPermissions",
            "authorizationInfo": [
                {
                    "resource": "projects/_/buckets/example-billing-exports",
                    "permission": "storage.buckets.setIamPolicy",
                    "resourceAttributes": {},
                }
            ],
            "resourceName": "projects/_/buckets/example-billing-exports",
            "resourceLocation": {"currentLocations": ["europe-west1"]},
        },
        "insertId": "2b3c4d5eexample2",
        "resource": {
            "type": "gcs_bucket",
            "labels": {
                "project_id": "example-project",
                "bucket_name": "example-billing-exports",
                "location": "europe-west1",
            },
        },
        "timestamp": "2026-12-20T10:13:02.431Z",
        "severity": "ERROR",
        "logName": "projects/example-project/logs/cloudaudit.googleapis.com%2Factivity",
        "receiveTimestamp": "2026-12-20T10:13:02.915Z",
    },
)

SOURCE = register(SourceType(
    id="gcp:audit",
    title="Google Cloud audit logs",
    category="cloud",
    connection=("s3", "push"),
    default_format="jsonl",
    # A Cloud Storage sink writes cloudaudit.googleapis.com/<log>/YYYY/MM/DD/<range>.json.
    key_regex=r"cloudaudit\.googleapis\.com/[^/]+/\d{4}/\d{2}/\d{2}/[^/]+\.json$",
    timestamp_paths=("timestamp", "receiveTimestamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
