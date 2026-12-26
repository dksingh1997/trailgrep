"""What the wizard shows for a Cloud Storage bucket and an Azure container: the fields,
the commands that create a read-only credential on the customer's side, and the example
requests of the catalog.

The commands are text written from the vendors' documentation. They were not run
against a real account, and the answer says so.
"""

import pytest
from connections_cloud_fakes import (HMAC_ID, HMAC_SECRET, SAS_TOKEN, by_id, no_secret)

from trailgrep.connections.catalog import default_storage_type, storage_fields

LINK = "/v1/storage-accounts/link"
GCS_BODY = {"type": "gcs", "bucket": "example-org-audit-logs", "project": "example-project",
            "prefix": "cloudaudit.googleapis.com/"}
AZURE_BODY = {"type": "azure", "account": "exampleorglogs",
              "container": "insights-activity-logs", "resource_group": "example-rg"}
READER = "trailgrep-reader@example-project.iam.gserviceaccount.com"


def test_a_bucket_gets_the_gcloud_commands_for_a_read_only_hmac_key(api, cloud):
    answer = api("POST", LINK, GCS_BODY)
    assert answer.status == 200, answer.json_body()
    found = answer.json_body()
    assert found["cli"] == [
        "gcloud iam service-accounts create trailgrep-reader --project=example-project "
        "--display-name='Trailgrep log reader'",
        "gcloud storage buckets add-iam-policy-binding gs://example-org-audit-logs "
        "--member=serviceAccount:%s --role=roles/storage.objectViewer" % (READER,),
        "gcloud storage hmac create %s --project=example-project" % (READER,)]
    assert (found["role"], found["service_account"]) == ("roles/storage.objectViewer", READER)
    assert found["missing"] == [] and "not run against a real account" in found["not_run"]
    for part in ("resource \"google_service_account\" \"trailgrep_reader\"",
                 "resource \"google_storage_bucket_iam_member\" \"trailgrep_reader\"",
                 "bucket = \"example-org-audit-logs\"", "roles/storage.objectViewer",
                 "resource \"google_storage_hmac_key\" \"trailgrep_reader\"", "sensitive = true"):
        assert part in found["terraform"], part
    # Nothing in it grants more than reading.
    for word in ("objectAdmin", "objectCreator", "storage.admin", "roles/owner", "roles/editor"):
        assert word not in found["terraform"] + " ".join(found["cli"])
    assert found["revoke"][0].startswith("gcloud storage hmac update")
    assert any("Pub/Sub notifications are not read" in limit for limit in found["limits"])
    assert any("not run against a real Google Cloud Storage bucket" in limit
               for limit in found["limits"])
    assert any("roles/storage.objectViewer" in line for line in found["permissions"])

    # The answer carries the request that checks the key. Sent as it is, it names the
    # field that still holds a placeholder; filled in, every step passes.
    test = found["test"]
    assert (test["method"], test["path"]) == ("POST", "/v1/storage-accounts/test")
    assert test["fill_in"] == ["storage_account.access_key_id",
                               "storage_account.secret_access_key"]
    early = api(test["method"], test["path"], test["body"])
    assert early.status == 400
    assert early.json_body()["error"]["field"] == "storage_account.access_key_id"
    assert early.json_body()["error"]["reason"] == "placeholder" and cloud.requests == []
    body = dict(test["body"], storage_account=dict(
        test["body"]["storage_account"], access_key_id=HMAC_ID, secret_access_key=HMAC_SECRET))
    late = api(test["method"], test["path"], body)
    assert late.status == 200 and no_secret(late.json_body())["ok"] is True
    assert by_id(late.json_body())["list_prefix"]["detail"].startswith("Found 1 object under gs://")


def test_a_container_gets_the_az_commands_for_a_read_only_sas_token(api, cloud):
    answer = api("POST", LINK, AZURE_BODY)
    assert answer.status == 200, answer.json_body()
    found = answer.json_body()
    # A year from the clock of the server (2026-12-20), at midnight.
    assert found["expiry"] == found["credential_expires_at"] == "2027-12-20T00:00:00Z"
    assert found["cli"] == [
        "az storage container policy create --account-name exampleorglogs --container-name "
        "insights-activity-logs --name trailgrep-read --permissions rl --expiry "
        "2027-12-20T00:00:00Z --auth-mode key",
        "az storage container generate-sas --account-name exampleorglogs --name "
        "insights-activity-logs --policy-name trailgrep-read --https-only --auth-mode key "
        "--output tsv"]
    assert found["revoke"][0].startswith("az storage container policy delete")
    assert [other["name"] for other in found["alternatives"]] == [
        "A SAS token without a stored access policy", "The storage account key"]
    assert "--permissions rl --expiry 2027-12-20T00:00:00Z" in found["alternatives"][0]["cli"][0]
    assert "--resource-group example-rg" in found["alternatives"][1]["cli"][0]
    for part in ("azurerm_storage_account_blob_container_sas", "read   = true",
                 "list   = true", "write  = false", "delete = false", "sensitive = true",
                 "resource_group_name = \"example-rg\""):
        assert part in found["terraform"], part
    assert found["missing"] == []
    assert any("Event Grid notifications are not read" in limit for limit in found["limits"])
    assert any("Microsoft Entra ID" in limit for limit in found["limits"])
    assert any("not run against a real Azure storage account" in limit
               for limit in found["limits"])
    assert "credential_expires_at" in found["next"]

    test = found["test"]
    assert test["fill_in"] == ["storage_account.sas_token"]
    early = api(test["method"], test["path"], test["body"])
    assert early.status == 400
    assert early.json_body()["error"]["field"] == "storage_account.sas_token"
    body = dict(test["body"], storage_account=dict(test["body"]["storage_account"],
                                                   sas_token=SAS_TOKEN))
    late = api(test["method"], test["path"], body)
    assert late.status == 200 and no_secret(late.json_body())["ok"] is True

    # The caller's own expiry and policy name are used.
    own = api("POST", LINK, dict(AZURE_BODY, expiry="2027-03-01", policy="siem-read"))
    assert "--name siem-read --permissions rl --expiry 2027-03-01T00:00:00Z" in own.json_body()[
        "cli"][0]


@pytest.mark.parametrize("kind,placeholders,missing", [
    ("gcs", ("gs://BUCKET", "--project=PROJECT_ID"), ["bucket", "project"]),
    ("azure", ("--account-name ACCOUNT", "--container-name CONTAINER"),
     ["account", "resource_group"]),
])
def test_the_type_alone_shows_the_commands_with_names_to_replace(api, kind, placeholders,
                                                                 missing):
    answer = api("POST", LINK, {"type": kind})
    assert answer.status == 200, answer.json_body()
    found = answer.json_body()
    said = " ".join(found["cli"])
    for placeholder in placeholders:
        assert placeholder in said
    assert [item["field"] for item in found["missing"]] == missing
    assert all(item["fix"] for item in found["missing"])
    # What the page needs to draw the form comes with it.
    assert [field["name"] for field in found["fields"]] == [
        field["name"] for field in storage_fields(kind)]
    assert found["permissions"] and found["flow"] and found["limits"]


@pytest.mark.parametrize("body,field,words", [
    (dict(GCS_BODY, bucket="example; rm -r /"), "bucket", "the name of the Cloud Storage"),
    (dict(GCS_BODY, bucket="<bucket name>"), "bucket", "still holds the placeholder"),
    (dict(GCS_BODY, project="example-project; echo"), "project", "Google Cloud project ID"),
    (dict(GCS_BODY, prefix="/logs"), "prefix", "without a leading slash"),
    (dict(AZURE_BODY, account="example org"), "account", "3 to 24 lowercase letters"),
    (dict(AZURE_BODY, container="$(id)"), "container", "container"),
    (dict(AZURE_BODY, policy="read all"), "policy", "up to 64 letters, digits and hyphens"),
    (dict(AZURE_BODY, resource_group="rg'; id"), "resource_group", "resource group"),
    (dict(AZURE_BODY, expiry="2020-01-01T00:00:00Z"), "expiry", "a time in the future"),
    ({"type": "ftp", "bucket": "example-org-audit-logs"}, "type", "s3, gcs or azure"),
], ids=lambda value: value if isinstance(value, str) and " " not in value else None)
def test_a_name_that_could_not_be_pasted_into_a_shell_is_refused(api, body, field, words):
    refused = api("POST", LINK, body)
    assert refused.status == 400, refused.json_body()
    error = refused.json_body()["error"]
    assert error["field"] == field and words in error["message"], error


# -- the catalog ------------------------------------------------------------------------------


def s3_method(api, source_id):
    found = api("GET", "/v1/sources/%s" % source_id).json_body()
    return [method for method in found["methods"] if method["method"] == "s3"][0]


@pytest.mark.parametrize("source_id,default", [
    ("gcp:audit", "gcs"), ("gcp:vpcflow", "gcs"), ("azure:activity", "azure"),
    ("azure:signin", "azure"), ("aws:cloudtrail", "s3")])
def test_a_bucket_source_lists_the_storage_it_can_be_read_from(api, cloud, source_id, default):
    method = s3_method(api, source_id)
    assert method["available"] is True
    assert method["default_storage_type"] == default == default_storage_type(source_id)
    kinds = method["storage_types"]
    assert [kind["type"] for kind in kinds] == ["s3", "gcs", "azure"]
    assert [kind["label"] for kind in kinds] == [
        "Amazon S3", "Google Cloud Storage", "Azure Blob Storage"]
    # The method's own texts stay those of Amazon S3, so an older page still works.
    assert kinds[0]["request"] == method["request"] and kinds[0]["prepare"] == method["prepare"]
    first = {"s3": "bucket", "gcs": "bucket", "azure": "account"}
    for kind in kinds:
        assert kind["prepare"] and all(isinstance(step, str) for step in kind["prepare"])
        request = kind["request"]
        assert (request["source_type"], request["method"]) == (source_id, "s3")
        assert request["storage_account"].get("type", "s3") == kind["type"]
        # Sent as it is, the example names the first field to fill in and sends nothing.
        early = api("POST", "/v1/connections/test", request)
        assert early.status == 400, kind["type"]
        assert early.json_body()["error"]["field"] == "storage_account." + first[kind["type"]]
        link = kind["link"]
        assert (link["method"], link["path"]) == ("POST", LINK)
        assert api("POST", LINK, link["body"]).status == 400
    assert cloud.requests == []
    said = " ".join(kinds[1]["prepare"] + kinds[2]["prepare"])
    assert "\"type\": \"gcs\"" in said and "\"type\": \"azure\"" in said


def test_the_vendor_s_own_storage_says_how_the_logs_get_there(api):
    google = {kind["type"]: kind for kind in s3_method(api, "gcp:audit")["storage_types"]}
    assert "sink" in " ".join(google["gcs"]["prepare"])
    assert "cloudaudit.googleapis.com/" in " ".join(google["gcs"]["prepare"])
    azure = {kind["type"]: kind for kind in s3_method(api, "azure:activity")["storage_types"]}
    said = " ".join(azure["azure"]["prepare"])
    assert "insights-activity-logs" in said and "PT1H.json" in said


@pytest.mark.parametrize("kind,secrets,required", [
    ("gcs", ["secret_access_key"], ["bucket", "access_key_id", "secret_access_key"]),
    ("azure", ["sas_token", "account_key"], ["account", "container"]),
])
def test_every_field_says_what_it_is_and_where_to_find_it(kind, secrets, required):
    fields = storage_fields(kind)
    assert [field["name"] for field in fields if field["secret"]] == secrets
    assert [field["name"] for field in fields if field["required"]] == required
    for field in fields:
        assert field["label"] and field["hint"] and field["example"] and field["where"], field
        assert "<" not in field["example"] and ">" not in field["hint"]
    # The form says up front which sign-in is not built, before anyone looks for it.
    said = " ".join(field["hint"] for field in fields)
    assert ("A service-account JSON key file cannot be used" in said) is (kind == "gcs")
