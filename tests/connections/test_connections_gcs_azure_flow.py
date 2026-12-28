"""A Cloud Storage bucket and an Azure container from discovery to a healthy connection:
discover, preview, estimate, create, the newest object, new objects found by the listing
poll, a backfill, and credentials replaced.

`FakeCloud` answers every request. Nothing here was run against a real account.

Saving. A storage account of the type gcs or azure is saved only by a metadata store
(`trailgrep.store`) that takes the type and keeps `account_key` and `sas_token` encrypted.
The `saving` fixture checks that this store does. A store that does not is answered
with 501 `storage_type_unavailable` before anything is written, which
`test_a_store_that_cannot_keep_the_account_is_not_written_to` covers.
"""

import gzip
import json
import time

import pytest
from connections_cloud_fakes import (ACTIVITY_KEY, AUDIT_KEY, AZURE_KEY, HMAC_ID, HMAC_SECRET,
                                     SAS_TOKEN, azure_account, azure_draft, gcs_account,
                                     gcs_draft, lines, no_secret)

from trailgrep.connections import backfill, cloudstorage, pieces, runner
from trailgrep.store import ValidationError, kind_spec

ACCOUNTS = (gcs_account(), azure_account(), azure_account(key=True))
# One case per credential: the draft, where the fake keeps its objects, the source type,
# the index, an older and a newer object key, and what the connection calls the credential.
CASES = {
    "gcs_hmac_key": (gcs_draft, {}, "gcs", "example-org-audit-logs", "gcp:audit", "gcp-audit",
                     AUDIT_KEY.replace("/20/11:00:00_11:59:59", "/18/09:00:00_09:59:59"),
                     AUDIT_KEY.replace("11:00:00_11:59:59", "12:00:00_12:59:59"), "hmac_key"),
    "azure_sas_token": (azure_draft, {}, "azure", "insights-activity-logs", "azure:activity",
                        "azure-activity", ACTIVITY_KEY.replace("d=20/h=11", "d=18/h=09"),
                        ACTIVITY_KEY.replace("h=11", "h=12"), "sas_token"),
    "azure_account_key": (azure_draft, {"key": True}, "azure", "insights-activity-logs",
                          "azure:activity", "azure-activity",
                          ACTIVITY_KEY.replace("d=20/h=11", "d=18/h=09"),
                          ACTIVITY_KEY.replace("h=11", "h=12"), "account_key"),
}
SAVED_KINDS = ("connections", "index_rules", "storage_accounts", "backfills", "indexes")


@pytest.fixture
def saving(svc):
    """The metadata store keeps these accounts, their secrets encrypted."""
    for account in ACCOUNTS:
        assert cloudstorage.store_gap(svc.store, account) is None, account["type"]
    return True


def age(cloud, service, place, key, seconds):
    """Make an object of the fake `seconds` old by the real clock, which is the clock
    the listing poll compares with."""
    data, _ = getattr(cloud, service)[place][key]
    cloud.put(service, place, key, data, modified=time.time() - seconds)


def signed(cloud, credential):
    """True when every request the fake saw carried the credential of this case."""
    if credential == "sas_token":
        return all("sig=" in request.url and "Authorization" not in request.headers
                   for request in cloud.requests)
    return all("Authorization" in request.headers and "sig=" not in request.url
               for request in cloud.requests)


# -- before anything is saved ---------------------------------------------------------------


@pytest.mark.parametrize("case", sorted(CASES))
def test_discover_preview_and_estimate_save_nothing(app, api, svc, cloud, case):
    make, options, _, place, source_type, index, _, _, credential = CASES[case]
    draft = make(**options)

    found = api("POST", "/v1/connections/discover",
                {"storage_account": draft["storage_account"]})
    assert found.status == 200, found.json_body()
    found = no_secret(found.json_body())
    assert found["bucket"] == place
    assert found["suggestions"][0]["source_type"] == source_type
    assert found["suggestions"][0]["matched"] == 1

    shown = api("POST", "/v1/connections/preview", draft)
    assert shown.status == 200, shown.json_body()
    shown = no_secret(shown.json_body())
    assert (shown["origin"], shown["index"], shown["format"]) == ("files", index, "jsonl")
    assert len(shown["events"]) == 3 and shown["summary"]["bad_records"] == 0
    assert shown["events"][0]["normalised"] and shown["events"][0]["timestamp"]["value"]
    assert shown["files"][0]["last_modified"] == "2026-12-20T11:50:00Z"

    sized = api("POST", "/v1/connections/estimate", draft)
    assert sized.status == 200, sized.json_body()
    sized = no_secret(sized.json_body())
    assert (sized["objects"], sized["estimated_events"]) == (1, 3)
    assert sized["stored_bytes"] == len(lines(source_type)) and sized["index_rule_id"] is None

    assert signed(cloud, credential) and cloud.requests
    assert app.engine.list_indexes() == [] and app.usage_log == []
    for kind in SAVED_KINDS:
        assert svc.store.count(kind) == 0, kind


@pytest.mark.parametrize("case", sorted(CASES))
def test_a_store_that_cannot_keep_the_account_is_not_written_to(api, svc, cloud, monkeypatch,
                                                                case):
    """An older metadata store: one that knows the types s3 and local only, or one that
    would keep an Azure secret readable."""
    make, options, kind = CASES[case][0], CASES[case][1], CASES[case][2]
    draft = make(**options)
    spec = kind_spec("storage_accounts")

    def only_s3_and_local(body, context):
        if body.get("type") not in ("s3", "local"):
            raise ValidationError("type must be one of s3, local", field="type")

    for change in ("validators", "secrets"):
        with monkeypatch.context() as patch:
            if change == "validators":
                patch.setattr(spec, "validators", [only_s3_and_local])
            else:
                patch.setattr(spec, "secrets", ("secret_access_key", "session_token"))
            made = api("POST", "/v1/connections", dict(draft, name="Cloud logs"))
            account = api("POST", "/v1/storage-accounts", dict(draft["storage_account"],
                                                               name="Cloud logs account"))
        if change == "secrets" and kind == "gcs":
            # The secret of an HMAC key has the name of an S3 secret, which is kept
            # encrypted by every store.
            assert made.status == account.status == 201
            continue
        for refused in (made, account):
            assert refused.status == 501, refused.json_body()
            error = no_secret(refused.json_body())["error"]
            assert error["code"] == "storage_type_unavailable"
            assert (error["field"], error["storage_type"]) == ("storage_account.type", kind)
            assert "cannot save a storage account for" in error["message"]
            assert "Test connection, Discover, Preview and the estimate work" in error[
                "message"]
        for saved in SAVED_KINDS:
            assert svc.store.count(saved) == 0, saved


# -- a saved connection ---------------------------------------------------------------------


@pytest.mark.parametrize("case", sorted(CASES))
def test_a_connection_reads_the_newest_object_then_new_ones_then_a_backfill(
        app, api, svc, cloud, clock, saving, case):
    make, options, service, place, source_type, index, older, newer, credential = CASES[case]
    age(cloud, service, place, sorted(getattr(cloud, service)[place])[0], 600)
    cloud.put(service, place, older, lines(source_type, 2, start=10),
              modified=time.time() - 2 * 86400)

    created = api("POST", "/v1/connections", dict(make(**options), name="Cloud logs"))
    assert created.status == 201, created.json_body()
    made = no_secret(created.json_body())
    assert (made["method"], made["kind"], made["index"]) == ("s3", "s3", index)
    assert made["credential"]["kind"] == credential
    assert made["credential_expires_at"] == (
        "2036-12-31T00:00:00Z" if credential == "sas_token" else None)
    assert made["storage_account"]["type"] == service
    # The secret is kept, encrypted, and comes back as a marker only.
    secret = {"hmac_key": "secret_access_key"}.get(credential, credential)
    assert made["storage_account"][secret]["has_secret"] is True
    assert no_secret(svc.store.get("storage_accounts", made["storage_account_id"]).body)
    kept = svc.store.reveal("storage_accounts", made["storage_account_id"]).body
    assert kept[secret] in (HMAC_SECRET, SAS_TOKEN, AZURE_KEY)

    # Within a minute: the newest object that was already there. The older one waits.
    svc.tick(clock.advance(10))
    assert len(app.engine.events(index)) == 3
    assert all(event["_type"] == source_type for event in app.engine.events(index))

    # A new object is found by listing the prefix, and read once.
    cloud.put(service, place, newer, lines(source_type, 2, start=20),
              modified=time.time() + 2)
    svc.tick(clock.advance(400))
    assert len(app.engine.events(index)) == 5
    svc.tick(clock.advance(400))
    assert len(app.engine.events(index)) == 5

    # A backfill reads what is older than the connection, and nothing a second time.
    sized = api("POST", "/v1/connections/estimate", {"connection_id": made["id"]})
    assert sized.status == 200 and sized.json_body()["objects"] >= 1
    started = api("POST", "/v1/backfills", {"connection_id": made["id"]})
    assert started.status == 201, started.json_body()
    svc.tick(clock.advance(10))
    done = api("GET", "/v1/backfills/%s" % started.json_body()["id"]).json_body()
    assert done["status"] == "done" and done["progress"]["percent"] == 100
    events = app.engine.events(index)
    assert sorted(event["sequence"] for event in events) == [0, 1, 2, 10, 11, 20, 21]
    assert len({event["_id"] for event in events}) == 7

    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "healthy", health["reason"]
    assert health["events_24h"] == 7 and health["api_errors_24h"] == 0
    assert signed(cloud, credential)
    # Nothing that was said or written down holds a credential.
    for told in (api("GET", "/v1/connections/%s" % made["id"]).json_body(),
                 api("GET", "/v1/connections").json_body(),
                 api("GET", "/v1/storage-accounts").json_body(), health, done, app.logs,
                 app.audit_log):
        no_secret(told)


def test_a_key_the_vendor_no_longer_takes_shows_in_health(app, api, svc, cloud, clock, saving):
    made = api("POST", "/v1/connections", dict(gcs_draft(), name="Audit logs")).json_body()
    svc.tick(clock.advance(10))
    cloud.hmac = (HMAC_ID, "another-secret-the-customer-made-0002")
    svc.tick(clock.advance(400))
    health = no_secret(api("GET", "/v1/connections/%s/health" % made["id"]).json_body())
    assert health["errors"]["consecutive"] == 1
    failed = health["errors"]["last_error"]
    assert failed["kind"] == "auth" and "Google rejected the HMAC key" in failed["message"]
    assert "gcloud storage hmac" in json.dumps(health)
    no_secret(app.logs)


def test_an_azure_credential_is_replaced_by_the_other_kind(api, svc, cloud, clock, saving):
    made = api("POST", "/v1/connections",
               dict(azure_draft(key=True), name="Activity logs")).json_body()
    account_id = made["storage_account_id"]
    assert made["credential"]["kind"] == "account_key"

    empty = api("POST", "/v1/connections/%s/rotate" % made["id"], {})
    assert empty.status == 400 and "`sas_token`, or `account_key`" in empty.json_body()[
        "error"]["message"]
    # A token that Azure refuses is not saved; the connection keeps the key.
    wrong = api("POST", "/v1/connections/%s/rotate" % made["id"],
                {"sas_token": SAS_TOKEN.replace("ExampleSig0", "ExampleSig9")})
    assert wrong.status >= 400 and "not saved" in wrong.json_body()["error"]["message"]
    no_secret(wrong.json_body())
    assert "sas_token" not in svc.store.reveal("storage_accounts", account_id).body

    rotated = api("POST", "/v1/connections/%s/rotate" % made["id"], {"sas_token": SAS_TOKEN})
    assert rotated.status == 200, rotated.json_body()
    now = no_secret(rotated.json_body())
    assert now["rotated"] is True and now["credential"]["kind"] == "sas_token"
    assert now["credential_expires_at"] == "2036-12-31T00:00:00Z"
    kept = svc.store.reveal("storage_accounts", account_id).body
    assert kept["sas_token"] == SAS_TOKEN and "account_key" not in kept
    # The next run reads with the token.
    cloud.requests[:] = []
    svc.tick(clock.advance(400))
    assert cloud.requests and signed(cloud, "sas_token")

    back = api("POST", "/v1/connections/%s/rotate" % made["id"],
               {"storage_account": {"account_key": AZURE_KEY}})
    assert back.status == 200, back.json_body()
    assert back.json_body()["credential"]["kind"] == "account_key"
    assert back.json_body()["credential_expires_at"] is None
    kept = svc.store.reveal("storage_accounts", account_id).body
    assert kept["account_key"] == AZURE_KEY and "sas_token" not in kept


def test_a_storage_account_is_saved_changed_and_tested_on_its_own(api, svc, cloud, saving):
    created = api("POST", "/v1/storage-accounts", dict(azure_account(key=True),
                                                       name="Activity logs"))
    assert created.status == 201, created.json_body()
    made = no_secret(created.json_body())
    assert made["type"] == "azure" and made["account_key"]["has_secret"] is True
    changed = api("PUT", "/v1/storage-accounts/%s" % made["id"], {"sas_token": "?" + SAS_TOKEN})
    assert changed.status == 200, changed.json_body()
    assert "account_key" not in no_secret(changed.json_body())
    kept = svc.store.reveal("storage_accounts", made["id"]).body
    assert kept["sas_token"] == SAS_TOKEN and "account_key" not in kept
    tested = api("POST", "/v1/storage-accounts/%s/test" % made["id"], {})
    assert tested.status == 200 and no_secret(tested.json_body())["ok"] is True
    # A Google account under the same roof, and neither can turn into the other's fields.
    google = api("POST", "/v1/storage-accounts", dict(gcs_account(), name="Audit logs"))
    assert google.status == 201, google.json_body()
    mixed = api("PUT", "/v1/storage-accounts/%s" % google.json_body()["id"],
                {"sas_token": SAS_TOKEN})
    assert mixed.status == 400 and mixed.json_body()["error"]["field"] == "sas_token"
    assert no_secret(api("GET", "/v1/storage-accounts").json_body())["total"] == 2


# -- a blob Azure adds to for an hour ---------------------------------------------------------


class RunnerClock(object):
    """The `time` module as the live reader sees it, with the wall clock moved ahead."""

    def __init__(self):
        self.ahead = 0.0

    def time(self):
        return time.time() + self.ahead

    def __getattr__(self, name):
        return getattr(time, name)


def hourly_key(at):
    """The name Azure Monitor gives the blob of the hour that holds the time `at`."""
    return time.strftime("resourceId=/SUBSCRIPTIONS/11111111-2222-3333-4444-555555555555"
                         "/y=%Y/m=%m/d=%d/h=%H/m=00/PT1H.json", time.gmtime(at))


def test_the_hour_of_an_azure_monitor_blob_is_read_from_its_name():
    end = cloudstorage.hourly_blob_end(ACTIVITY_KEY)               # .../d=20/h=11/m=00/
    assert time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(end)) == "2026-12-20T12:00:00Z"
    assert cloudstorage.readable_from(azure_account(), ACTIVITY_KEY) == end + 600
    # Only an hourly blob of an Azure container waits.
    assert cloudstorage.readable_from(gcs_account(), ACTIVITY_KEY) is None
    assert cloudstorage.readable_from(azure_account(), "app/2026/12/20/events.json") is None
    assert cloudstorage.readable_from(azure_account(), "y=2026/m=13/d=40/h=25/m=00/PT1H.json") \
        is None
    assert cloudstorage.readable_from(None, ACTIVITY_KEY) is None


def test_an_hourly_azure_blob_is_read_once_when_its_hour_is_over(
        app, api, svc, cloud, clock, saving, monkeypatch):
    shifted = RunnerClock()
    monkeypatch.setattr(runner, "time", shifted)
    place = "insights-activity-logs"
    made = api("POST", "/v1/connections",
               dict(azure_draft(), name="Activity logs", start="now")).json_body()
    key = hourly_key(time.time() + 3600)        # an hour that is open for a while yet
    cloud.put("azure", place, key, lines("azure:activity", 2), modified=time.time() + 2)
    svc.tick(clock.advance(400))
    assert app.engine.events("azure-activity") == []
    # Azure adds to it. It is still left alone, also when it then stays unchanged for
    # longer than the listing looks back.
    cloud.put("azure", place, key, lines("azure:activity", 5), modified=time.time() + 3)
    shifted.ahead = 1500.0
    svc.tick(clock.advance(400))
    assert app.engine.events("azure-activity") == []
    # Ten minutes after its hour it is read, whole and once.
    shifted.ahead = 3 * 3600.0
    svc.tick(clock.advance(400))
    events = app.engine.events("azure-activity")
    assert sorted(event["sequence"] for event in events) == [0, 1, 2, 3, 4]
    svc.tick(clock.advance(400))
    assert len(app.engine.events("azure-activity")) == 5
    assert sum(row["amount"] for row in app.usage_log
               if row["metric"] == "events_ingested") == 5
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "healthy" and health["events_24h"] == 5


def test_a_new_azure_connection_starts_with_the_newest_blob_whose_hour_is_over(
        app, api, svc, cloud, clock, saving):
    place = "insights-activity-logs"
    cloud.azure[place].clear()
    closed, still_open = hourly_key(time.time() - 7200), hourly_key(time.time() + 3600)
    cloud.put("azure", place, closed, lines("azure:activity", 3), modified=time.time() - 3000)
    cloud.put("azure", place, still_open, lines("azure:activity", 2, start=10),
              modified=time.time() - 60)
    api("POST", "/v1/connections", dict(azure_draft(), name="Activity logs"))
    svc.tick(clock.advance(10))
    events = app.engine.events("azure-activity")
    assert sorted(event["sequence"] for event in events) == [0, 1, 2]
    assert {event["_file"] for event in events} == {closed}


# -- reading from the middle of an object -----------------------------------------------------


@pytest.mark.parametrize("account", [gcs_account(), azure_account(), azure_account(key=True)],
                         ids=["gcs", "azure_sas_token", "azure_account_key"])
def test_the_client_of_a_storage_account_takes_the_retry_settings(svc, cloud, account):
    """`TRAILGREP_BUCKET_ATTEMPTS` and the settings beside it reach the clients that
    read a customer's bucket, from the environment the service was given."""
    assert svc.clients.object_store(account).client.max_attempts == 5
    svc.clients.environ = dict(svc.clients.environ or {}, TRAILGREP_BUCKET_ATTEMPTS="7",
                               TRAILGREP_BUCKET_REQUEST_SECONDS="9")
    client = svc.clients.object_store(account).client
    assert (client.max_attempts, client.timeout) == (7, 9.0)


@pytest.mark.parametrize("account,service,place,header", [
    (gcs_account(), "gcs", "example-org-audit-logs", "Range"),
    (azure_account(), "azure", "insights-activity-logs", "x-ms-range"),
    (azure_account(key=True), "azure", "insights-activity-logs", "x-ms-range"),
], ids=["gcs", "azure_sas_token", "azure_account_key"])
def test_an_object_is_opened_in_the_middle_and_a_gzip_object_says_its_size(
        svc, cloud, account, service, place, header):
    data = b"".join(b"{\"line\": %d}\n" % number for number in range(200))
    cloud.put(service, place, "plain/events.json", data)
    cloud.put(service, place, "packed/events.json.gz", gzip.compress(data))
    store = svc.clients.object_store(account)
    assert pieces.openable(store)
    cloud.requests[:] = []
    stream = pieces.open_at(store, "plain/events.json", 1000)
    try:
        assert stream.read() == data[1000:]
    finally:
        stream.close()
    sent = {name.lower(): value for name, value in cloud.requests[-1].headers.items()}
    assert sent[header.lower()] == "bytes=1000-"
    packed = [info for info in store.list("packed/")][0]
    assert backfill.gzip_size(store, packed) == len(data)


@pytest.mark.parametrize("account,service,place,header", [
    (gcs_account(), "gcs", "example-org-audit-logs", "range"),
    (azure_account(), "azure", "insights-activity-logs", "x-ms-range"),
], ids=["gcs", "azure"])
def test_one_large_object_is_read_in_byte_ranges_by_several_workers(
        app, api, svc, cloud, clock, saving, monkeypatch, account, service, place, header):
    monkeypatch.setattr(pieces, "PIECE_BYTES", 128 * 1024)
    count = 6000
    data = "".join(json.dumps({
        "timestamp": "2026-12-20T11:%02d:%02dZ" % (number // 60 % 60, number % 60),
        "n": number, "note": "x" * (number * 7919 % 400)}, separators=(",", ":")) + "\n"
        for number in range(count)).encode("utf-8")
    assert len(data) > 8 * pieces.PIECE_BYTES
    cloud.put(service, place, "app/audit.log", data, modified=time.time() - 3 * 86400)
    app.config["backfill_workers"] = 4
    created = api("POST", "/v1/connections", {
        "source_type": "custom:json", "method": "s3", "name": "App audit", "prefix": "app/",
        "key_regex": r"\.log$", "storage_account": account, "backfill": True})
    assert created.status == 201, created.json_body()
    cloud.requests[:] = []
    svc.tick(clock.advance(10))
    done = api("GET", "/v1/backfills/%s" % created.json_body()["backfill"]["id"]).json_body()
    assert done["status"] == "done", done["progress"]
    assert (done["progress"]["events"], done["progress"]["workers"]) == (count, 4)
    events = app.engine.events("custom-json")
    assert sorted(event["n"] for event in events) == list(range(count))     # each line once
    assert len({event["_id"] for event in events}) == count
    ranged = [request for request in cloud.requests if any(
        name.lower() == header and value.startswith("bytes=") and value != "bytes=0-"
        for name, value in request.headers.items())]
    assert len(ranged) >= 8
