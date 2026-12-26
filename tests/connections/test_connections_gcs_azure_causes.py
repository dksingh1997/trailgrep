"""Why "Test connection" fails for a Cloud Storage bucket or an Azure container: every
failed step names a `cause` and says in plain words what to change.

The answers come from `FakeCloud`: constructed from the vendors' documentation, with
the signatures checked. None was recorded from, or run against, a real account.
"""

import base64
import json
from urllib.parse import urlsplit

import pytest
from connections_cloud_fakes import (SAS_TOKEN, azure_draft, by_id, checked, gcs_draft, sas)

from trailgrep.aws.http import TransportError

WRONG_SECRET = "wrongSecretWrongSecretWrongSecret0002=="
WRONG_KEY = base64.b64encode(b"another-account-key-" * 3).decode("ascii")
WRONG_SIG = "OtherSignatureOtherSignatureOtherSignature0="
POLICY_SAS = sas(sp=None, se=None, si="trailgrep-read")
GRANT = ("gcloud storage buckets add-iam-policy-binding gs://example-org-audit-logs "
         "--member=serviceAccount:SERVICE_ACCOUNT_EMAIL --role=roles/storage.objectViewer")
CONTAINER_URL = "https://exampleorglogs.blob.core.windows.net/insights-activity-logs/"


def answer(service, status, code, message):
    """A refusal the fake hands out in place of the real answer."""
    return (service, status, code, message)


def arrange(cloud, setup):
    for name, value in setup.items():
        if name == "fail":
            value = {step: getattr(cloud, how[0] + "_error")(*how[1:])
                     if isinstance(how, tuple) else how for step, how in value.items()}
        setattr(cloud, name, value)


# Each case: the draft, what the fake is told, the step that fails, its cause, words of
# the detail, words of the fix, and how many requests were sent.
FAILURES = {
    "gcs_wrong_secret": (
        gcs_draft(secret_access_key=WRONG_SECRET), {}, "list_prefix", "bad_credentials",
        "Google rejected the HMAC key", "gcloud storage hmac list", 2),
    "gcs_unknown_access_id": (
        gcs_draft(access_key_id="GOOG1UNKNOWNACCESSIDUNKNOWNACCESSIDUNKNOWNACCESSID0002"), {},
        "list_prefix", "bad_credentials", "does not exist in our records",
        "gcloud storage hmac create SERVICE_ACCOUNT_EMAIL", 2),
    "gcs_may_not_list": (
        gcs_draft(), {"fail": {"gcs_list": answer(
            "gcs", 403, "AccessDenied", "trailgrep-reader@example-project.iam.gserviceaccount."
            "com does not have storage.objects.list access to the Google Cloud Storage "
            "bucket.")}},
        "list_prefix", "no_permission",
        "may not list gs://example-org-audit-logs/cloudaudit.googleapis.com/.", GRANT, 1),
    "gcs_may_not_read": (
        gcs_draft(), {"fail": {"gcs_get": answer(
            "gcs", 403, "AccessDenied", "trailgrep-reader@example-project.iam.gserviceaccount."
            "com does not have storage.objects.get access to the Google Cloud Storage "
            "object.")}},
        "read_object", "no_permission", "but may not read the objects", GRANT, 2),
    "gcs_no_such_bucket": (
        gcs_draft(bucket="example-org-no-such-bucket"), {}, "list_prefix", "not_found",
        "There is no Cloud Storage bucket named example-org-no-such-bucket.",
        "gcloud storage ls", 1),
    "gcs_clock_named_by_google": (
        gcs_draft(), {"skew": 3600.0}, "list_prefix", "clock_skew",
        "The HMAC key may be fine.", "time synchronisation", 1),
    # Google can answer a clock that is off like a wrong secret. Trailgrep then asks for
    # the time (one request without a credential) and compares.
    "gcs_clock_found_by_asking": (
        gcs_draft(), {"skew": 3600.0, "gcs_skew_code": "SignatureDoesNotMatch"},
        "list_prefix", "clock_skew", "minutes behind", "check `date -u`", 2),
    "gcs_failing": (
        gcs_draft(), {"fail": {"gcs_list": answer(
            "gcs", 503, "ServiceUnavailable", "We encountered an internal error. Please "
            "try again.")}},
        "list_prefix", "vendor_down", "is failing right now", "on Google's side", None),
    "gcs_slow_down": (
        gcs_draft(), {"fail": {"gcs_list": answer(
            "gcs", 429, "SlowDown", "Please reduce your request rate.")}},
        "list_prefix", "rate_limited", "asked Trailgrep to slow down", "in a minute", None),
    "gcs_unreachable": (
        gcs_draft(), {"fail": {"gcs_list": TransportError(
            "GET https://storage.googleapis.com failed: timed out")}},
        "list_prefix", "unreachable", "could not reach Google Cloud Storage",
        "outbound HTTPS from the Trailgrep server to storage.googleapis.com", None),
    "gcs_requester_pays": (
        gcs_draft(), {"fail": {"gcs_list": answer(
            "gcs", 400, "UserProjectMissing", "Bucket is a requester pays bucket but no "
            "user project provided.")}},
        "list_prefix", "other", "Requester Pays turned on", "--no-requester-pays", 1),
    "azure_wrong_account_key": (
        azure_draft(key=True, account_key=WRONG_KEY), {}, "list_prefix", "bad_credentials",
        "Azure rejected the storage account key",
        "az storage account keys list --account-name exampleorglogs", 2),
    # A SAS token is not signed by Trailgrep: its clock is not asked about.
    "azure_wrong_sas_token": (
        azure_draft(sas_token=sas(sig=WRONG_SIG)), {}, "list_prefix", "bad_credentials",
        "Azure rejected the SAS token", "the whole token was pasted", 1),
    "azure_sas_expired": (
        azure_draft(sas_token=sas(se="2026-12-01T00:00:00Z")), {}, "assume_role",
        "bad_credentials", "The SAS token expired on 2026-12-01T00:00:00Z.",
        "--permissions rl --expiry 2027-12-20T00:00:00Z", 0),
    "azure_sas_cannot_list": (
        azure_draft(sas_token=sas(sp="r")), {}, "assume_role", "no_permission",
        "does not allow Trailgrep to list the container: its permissions are `r`",
        "az storage container generate-sas --account-name exampleorglogs "
        "--name insights-activity-logs --permissions rl", 0),
    "azure_sas_for_one_blob": (
        azure_draft(sas_token=sas(sr="b")), {}, "assume_role", "no_permission",
        "opens one blob, not the container", "Create a SAS token for the container", 0),
    "azure_account_sas_too_narrow": (
        azure_draft(sas_token=sas(sr=None, ss="b", srt="s")), {}, "assume_role",
        "no_permission", "it has ss=b and srt=s", "for the container instead", 0),
    "azure_policy_cannot_list": (
        azure_draft(sas_token=POLICY_SAS),
        {"sas_token": POLICY_SAS, "policy_permissions": "r"}, "list_prefix", "no_permission",
        "The SAS token does not allow listing %s." % (CONTAINER_URL,),
        "read and list permission", 1),
    "azure_policy_cannot_read": (
        azure_draft(sas_token=POLICY_SAS),
        {"sas_token": POLICY_SAS, "policy_permissions": "l"}, "read_object", "no_permission",
        "allows listing %s but not reading the blobs." % (CONTAINER_URL,),
        "read and list permission", 2),
    "azure_no_such_container": (
        azure_draft(container="insights-logs-missing"), {}, "list_prefix", "not_found",
        "The storage account exampleorglogs has no container named insights-logs-missing.",
        "az storage container list --account-name exampleorglogs", 1),
    # A storage account that does not exist has no address at all.
    "azure_no_such_account": (
        azure_draft(account="exampleorgnone"), {}, "list_prefix", "unreachable",
        "could not reach exampleorgnone.blob.core.windows.net",
        "Check the storage account name", None),
    "azure_firewall": (
        azure_draft(), {"fail": {"azure_list": answer(
            "azure", 403, "AuthorizationFailure", "This request is not authorized to "
            "perform this operation.")}},
        "list_prefix", "no_permission", "its firewall does not allow the Trailgrep server",
        "open Networking", 1),
    "azure_account_keys_turned_off": (
        azure_draft(key=True), {"fail": {"azure_list": answer(
            "azure", 403, "KeyBasedAuthenticationNotPermitted", "Key based authentication "
            "is not permitted on this storage account.")}},
        "list_prefix", "no_permission", "does not allow signing in with an account key",
        "--allow-shared-key-access true", 1),
    # Azure answers a clock that is off exactly like a wrong key.
    "azure_clock_found_by_asking": (
        azure_draft(key=True), {"skew": -3600.0}, "list_prefix", "clock_skew",
        "the clock of the Trailgrep server is 60 minutes ahead", "time synchronisation", 2),
    "azure_blob_archived": (
        azure_draft(), {"fail": {"azure_get": answer(
            "azure", 409, "BlobArchived", "This operation is not permitted on an archived "
            "blob.")}},
        "read_object", "archived", "in the archive tier", "rehydrate", 2),
    "azure_busy": (
        azure_draft(), {"fail": {"azure_list": answer(
            "azure", 503, "ServerBusy", "The server is busy.")}},
        "list_prefix", "rate_limited", "Azure asked Trailgrep to slow down", "request limit",
        None),
    "azure_failing": (
        azure_draft(), {"fail": {"azure_list": answer(
            "azure", 500, "InternalError", "The server encountered an internal error. "
            "Please retry the request.")}},
        "list_prefix", "vendor_down", "is failing right now", "on Azure's side", None),
}


@pytest.mark.parametrize("case", sorted(FAILURES))
def test_a_failed_step_names_its_cause_and_what_to_change(api, cloud, case):
    draft, setup, step, cause, detail, fix, requests = FAILURES[case]
    arrange(cloud, setup)
    found = checked(api, draft)
    assert found["ok"] is False
    checks = by_id(found)
    failed = checks[step]
    assert failed["status"] == "fail" and failed["cause"] == cause, failed
    assert detail in failed["detail"], failed["detail"]
    assert fix in failed["fix"], failed["fix"]
    # Only the first failure is reported; what depends on it is skipped, not failed.
    assert [check["status"] for check in found["checks"]].count("fail") == 1
    order = ["assume_role", "list_prefix", "read_object"]
    for later in order[order.index(step) + 1:]:
        assert checks[later]["status"] == "skipped"
    if requests is not None:
        assert len(cloud.requests) == requests
    # Neither the credentials that work nor the ones that were sent come back.
    said = json.dumps(found)
    for secret in (WRONG_SECRET, WRONG_KEY, WRONG_SIG.rstrip("="), POLICY_SAS):
        assert secret not in said


def test_a_sas_token_does_not_depend_on_the_clock_of_the_server(api, cloud):
    cloud.skew = 3600.0
    assert checked(api, azure_draft())["ok"] is True
    # The same clock breaks an account key, which Trailgrep signs with the time.
    assert by_id(checked(api, azure_draft(key=True)))["list_prefix"]["cause"] == "clock_skew"


def test_a_wrong_key_stays_a_wrong_key_when_the_time_cannot_be_asked(api, cloud, svc):
    def no_time(request):
        if urlsplit(request.url).path in ("", "/"):
            raise TransportError("GET https://exampleorglogs.blob.core.windows.net failed: "
                                 "timed out")
        return cloud(request)

    svc.clients.aws_transport = no_time
    found = checked(api, azure_draft(key=True, account_key=WRONG_KEY))
    assert by_id(found)["list_prefix"]["cause"] == "bad_credentials"


def test_the_account_test_route_reports_the_same_causes(api, cloud):
    reply = api("POST", "/v1/storage-accounts/test",
                {"storage_account": azure_draft(sas_token=sas(sig=WRONG_SIG))[
                    "storage_account"]})
    assert reply.status == 200, reply.json_body()
    found = reply.json_body()
    assert found["ok"] is False
    assert by_id(found)["list_prefix"]["cause"] == "bad_credentials"
    assert WRONG_SIG.rstrip("=") not in json.dumps(found) and SAS_TOKEN not in json.dumps(found)
