"""Google Cloud Storage and Azure Blob Storage as storage account types: which fields
each needs, and what "Test connection" says when access works and when it does not.

Everything here runs against `FakeCloud` (constructed answers, checked signatures). No
test opens a connection, and nothing here was run against a real bucket or container.
Nothing in this file saves a storage account; `test_connections_gcs_azure_flow.py`
covers what happens after saving.
"""

import json

import pytest
from connections_cloud_fakes import (AUDIT_KEY, AZURE_ACCOUNT, AZURE_KEY, HMAC_ID, SAS_TOKEN,
                                     SECRETS, azure_account, azure_draft, by_id, checked,
                                     gcs_account, gcs_draft, sas)

from trailgrep.aws.http import TransportError
from trailgrep.connections import cloudstorage
from trailgrep.connections.drafts import check_account
from trailgrep.connections.runtime import explain
from trailgrep.objstore.azure import AzureError

# -- which fields each type needs --------------------------------------------------------

GCS_REFUSED = [
    ({"type": "gcs"}, "bucket", "needs `bucket`"),
    ({"type": "gcs", "bucket": "gs://example-org-audit-logs"}, "bucket", "no gs:// in front"),
    ({"type": "gcs", "bucket": "example-org-audit-logs/folder"}, "bucket", "no folder"),
    ({"type": "gcs", "bucket": "example-org-audit-logs"}, "access_key_id", "HMAC key"),
    ({"type": "gcs", "bucket": "example-org-audit-logs", "access_key_id": HMAC_ID},
     "secret_access_key", "gcloud storage hmac create"),
    ({"type": "gcs", "bucket": "example-org-audit-logs",
      "service_account_json": "{\"type\": \"service_account\"}"},
     "service_account_json", "service-account JSON key file cannot be used"),
    (gcs_account(secret_access_key="{\"private_key\": \"x\"}"), "secret_access_key",
     "does not hold an HMAC key"),
    (gcs_account(role_arn="arn:aws:iam::111122223333:role/trailgrep"), "role_arn",
     "an AWS role cannot open it"),
    (gcs_account(queue_url="https://pubsub.googleapis.com/v1/projects/example-project"),
     "queue_url", "does not read Pub/Sub notifications"),
    (gcs_account(endpoint="storage.googleapis.com"), "endpoint", "an address such as"),
    (gcs_account(secret_access_key="<HMAC secret>"), "storage_account.secret_access_key",
     "still holds the placeholder"),
]
AZURE_REFUSED = [
    ({"container": "insights-activity-logs", "sas_token": SAS_TOKEN}, "account",
     "needs `account`"),
    (azure_account(account="exampleorglogs.blob.core.windows.net"), "account",
     "Leave out https:// and .blob.core.windows.net"),
    (azure_account(container="Insights--Logs"), "container", "single hyphens"),
    ({"type": "azure", "account": AZURE_ACCOUNT, "container": "logs"}, "sas_token",
     "Microsoft Entra ID sign-in is not built"),
    (azure_account(account_key=AZURE_KEY), "sas_token", "not both"),
    (azure_account(key=True, account_key="not base64!"), "account_key",
     "is not a storage account key"),
    (azure_account(key=True, account_key="DefaultEndpointsProtocol=https;AccountName="
                   "exampleorglogs;AccountKey=abcd;EndpointSuffix=core.windows.net"),
     "account_key", "connection string"),
    (azure_account(key=True, account_key=SAS_TOKEN), "account_key", "Send it as `sas_token`"),
    (azure_account(sas_token="sv=2022-11-02&sr=c&sp=rl"), "sas_token", "sig= is missing"),
    (azure_account(bucket="insights-activity-logs"), "bucket", "`container`"),
    (azure_account(queue_url="https://example.com/queue"), "queue_url",
     "does not read Event Grid notifications"),
    (azure_account(client_secret="example"), "client_secret", "cannot be used"),
    (azure_account(sas_token="<SAS token>"), "storage_account.sas_token",
     "still holds the placeholder"),
]


REFUSED = GCS_REFUSED + AZURE_REFUSED


@pytest.mark.parametrize("account,field,words", REFUSED,
                         ids=[case[1] + ":" + case[2][:24] for case in REFUSED])
def test_an_account_that_cannot_work_is_refused_with_the_field_and_what_to_send(
        api, cloud, account, field, words):
    refused = api("POST", "/v1/storage-accounts/test", {"storage_account": account})
    assert refused.status == 400, refused.json_body()
    error = refused.json_body()["error"]
    assert error["field"] == field and words in error["message"], error
    for secret in SECRETS:
        assert secret not in error["message"]
    assert cloud.requests == [], "nothing is sent for an account that cannot work"


def test_the_type_is_named_or_follows_from_the_fields():
    assert check_account(gcs_account())["type"] == "gcs"
    # Azure is recognised by its own fields; Google Cloud Storage has to be named,
    # because its fields are those of an S3 access key.
    assert check_account({"account": AZURE_ACCOUNT, "container": "logs",
                          "sas_token": SAS_TOKEN})["type"] == "azure"
    assert check_account({"bucket": "logs-example", "access_key_id": "AKIAIOSFODNN7EXAMPLE",
                          "secret_access_key": "example-secret"})["type"] == "s3"
    with pytest.raises(Exception) as refused:
        check_account({"type": "ftp", "bucket": "logs-example"})
    for kind in ("gcs", "azure", "s3 or local"):
        assert kind in refused.value.message


def test_only_the_fields_of_the_type_are_kept_and_a_pasted_sas_url_is_cut_down():
    kept = check_account(gcs_account(endpoint="https://storage.googleapis.com/", name="x"))
    assert kept == dict(gcs_account(), endpoint="https://storage.googleapis.com")
    url = "https://exampleorglogs.blob.core.windows.net/insights-activity-logs?" + SAS_TOKEN
    for pasted in ("?" + SAS_TOKEN, url, "BlobEndpoint=https://exampleorglogs.blob.core."
                   "windows.net/;SharedAccessSignature=" + SAS_TOKEN):
        assert check_account(azure_account(sas_token=pasted)) == azure_account()
    assert check_account(azure_account(key=True)) == azure_account(key=True)


def test_one_azure_secret_replaces_the_other_and_another_type_starts_again():
    saved = dict(azure_account(key=True), name="Activity logs")
    merged = cloudstorage.merge(saved, {"sas_token": SAS_TOKEN})
    assert "account_key" not in merged and merged["sas_token"] == SAS_TOKEN
    assert cloudstorage.cleared(saved, check_account(merged),
                                ("account_key", "sas_token")) == {"account_key": None}
    # An S3 account that becomes a Google one keeps nothing of the role it had.
    s3 = {"type": "s3", "bucket": "logs-example", "region": "us-east-1",
          "role_arn": "arn:aws:iam::111122223333:role/trailgrep", "external_id": "x" * 32}
    assert cloudstorage.merge(s3, gcs_account()) == gcs_account()
    assert cloudstorage.merge(s3, {"region": "eu-west-1"})["role_arn"] == s3["role_arn"]


# -- test connection: it works -------------------------------------------------------------


def test_a_cloud_storage_bucket_passes_every_step(api, cloud):
    found = checked(api, gcs_draft())
    assert found["ok"] is True and found["method"] == "s3"
    checks = found["checks"]
    assert [check["id"] for check in checks] == [
        "assume_role", "list_prefix", "read_object", "read_queue"]
    assert [check["status"] for check in checks] == ["pass", "pass", "pass", "skipped"]
    assert checks[0]["name"] == "Check the HMAC key"
    assert checks[1]["detail"] == ("Found 1 object under gs://example-org-audit-logs/"
                                   "cloudaudit.googleapis.com/.")
    assert checks[1]["cause"] is None and checks[2]["detail"].endswith(AUDIT_KEY + ".")
    assert "does not read Pub/Sub notifications" in checks[3]["detail"]
    assert "once a minute" in checks[3]["detail"]
    # Signed for Google: path style on storage.googleapis.com, region auto.
    listed = [request for request in cloud.requests if "list-type=2" in request.url][0]
    assert listed.url.startswith("https://storage.googleapis.com/example-org-audit-logs/?")
    assert "/auto/s3/aws4_request" in listed.headers["Authorization"]


@pytest.mark.parametrize("key", [False, True], ids=["sas_token", "account_key"])
def test_an_azure_container_passes_every_step(api, cloud, key):
    found = checked(api, azure_draft(key=key))
    assert found["ok"] is True
    checks = by_id(found)
    assert checks["assume_role"]["name"] == ("Check the account key" if key
                                             else "Check the SAS token")
    if not key:
        assert "until 2036-12-31T00:00:00Z" in checks["assume_role"]["detail"]
    where = "https://exampleorglogs.blob.core.windows.net/insights-activity-logs/"
    assert checks["list_prefix"]["detail"] == "Found 1 object under %s." % (where,)
    # The container is the one Azure Monitor named, so the source's file-name pattern
    # is used without the container in front and the blob counts as this source's.
    assert checks["list_prefix"]["cause"] is None
    # The hourly blob is one Azure adds to: the check passes and says when it is read.
    assert checks["read_object"]["ok"] and checks["read_object"]["cause"] == "grows_in_place"
    assert "reads each hourly blob once, ten minutes after its hour is over" in checks[
        "read_object"]["fix"]
    assert checks["read_queue"]["status"] == "skipped"
    assert "does not read Event Grid notifications" in checks["read_queue"]["detail"]
    sent = cloud.requests[0]
    assert ("sig=" in sent.url) is not key
    assert ("Authorization" in sent.headers) is key


def test_a_sas_token_from_a_stored_access_policy_passes_without_an_expiry(api, cloud):
    cloud.sas_token = sas(sp=None, se=None, si="trailgrep-read")
    found = checked(api, azure_draft(sas_token=cloud.sas_token))
    assert found["ok"] is True
    assert "stored access policy trailgrep-read" in by_id(found)["assume_role"]["detail"]


def test_nothing_under_the_prefix_passes_and_says_so(api, cloud):
    cloud.gcs["example-org-audit-logs"].clear()
    cloud.azure["insights-activity-logs"].clear()
    for draft, where in ((gcs_draft(), "gs://example-org-audit-logs/cloudaudit"),
                         (azure_draft(), "blob.core.windows.net/insights-activity-logs/")):
        found = checked(api, draft)
        listed = by_id(found)["list_prefix"]
        assert found["ok"] is True and listed["cause"] == "empty_prefix"
        assert where in listed["detail"] and "nothing is stored there yet" in listed["detail"]
        assert by_id(found)["read_object"]["status"] == "skipped"


# -- what a run of the connection reports ---------------------------------------------------


def test_a_failed_run_is_sorted_by_what_azure_and_google_answered():
    account = azure_account(key=True)
    refused = explain(AzureError("AuthenticationFailed", "Server failed to authenticate "
                                 "the request.", 403), "s3", "azure:activity", account)
    assert refused["kind"] == "auth" and "rejected the storage account key" in refused["message"]
    assert AZURE_KEY not in json.dumps(refused)
    busy = explain(AzureError("ServerBusy", "The server is busy.", 503), "s3",
                   "azure:activity", account)
    assert busy["kind"] == "throttled"
    gone = explain(AzureError("ContainerNotFound", "The specified container does not "
                              "exist.", 404), "s3", "azure:activity", account)
    assert gone["kind"] == "other" and "no container named insights-activity-logs" in gone[
        "message"]
    down = explain(TransportError("GET https://storage.googleapis.com failed: timed out"),
                   "s3", "gcp:audit", gcs_account())
    assert down["kind"] == "other" and "could not reach Google Cloud Storage" in down["message"]
