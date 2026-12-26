"""End to end, through the public API handlers only: files in a bucket (CloudTrail) and
a vendor API pull (Okta). See connections_flows.py for what "end to end" covers."""

import gzip
import json
from urllib.parse import quote

import pytest

from connections_conftest import ACCOUNT, AWS_ENVIRON, TRAIL_PREFIX, FakeAws, sts_error, trail_records, \
    xml_error
from connections_flows import Recorder, aws_service, by_id, error_of, failing, guided, lifecycle

BUCKET = "logs-example"
TEMPLATE = "https://example-templates.s3.amazonaws.com/trailgrep-log-access.yaml"
SERVICE_ROLE = "arn:aws:iam::444455556666:role/trailgrep-service"
TRAIL_INDEX = "aws-cloudtrail"
OKTA_INDEX = "okta-system"
OKTA_TOKEN = "00secret-token-value-EXAMPLE"


@pytest.fixture
def aws():
    return FakeAws()


def deliver(aws, name, records, notify=None):
    """CloudTrail writes one more file; with `notify`, S3 also tells the queue."""
    key = "%s%s_CloudTrail_us-east-1_%s.json.gz" % (TRAIL_PREFIX, ACCOUNT, name)
    aws.objects[key] = gzip.compress(json.dumps({"Records": records}).encode("utf-8"))
    if notify:
        aws.notify(key, notify)
    return key


def test_cloudtrail_in_a_bucket_from_the_catalogue_to_delete(app, api, aws, clock, transport,
                                                             tmp_path):
    svc = aws_service(app, clock, aws, transport, tmp_path)
    api = Recorder(api)
    count = lambda: len(app.engine.events(TRAIL_INDEX))       # noqa: E731

    # 1. The catalogue entry: everything to know before anything is typed.
    assert error_of(api("GET", "/v1/sources/cloudtrail"), 404)["suggestions"] == [
        "aws:cloudtrail"]
    entry = api("GET", "/v1/sources/aws:cloudtrail").json_body()
    s3 = guided(entry, "s3")
    assert s3["first_event"]["seconds"] <= 60
    assert any("s3:GetObject" in line for line in s3["permissions"])
    assert "/v1/storage-accounts/link" in s3["flow"][0]

    # 2. The vendor side in one answer: a ready stack and the request that tests it.
    link = api("POST", "/v1/storage-accounts/link", {
        "bucket": BUCKET, "region": "us-east-1", "account_id": ACCOUNT,
        "template_url": TEMPLATE, "trailgrep_role_arn": SERVICE_ROLE}).json_body()
    stack = link["cloudformation"]
    assert stack["ready"] is True and link["missing"] == []
    assert stack["url"].startswith("https://") and quote(TEMPLATE, safe="") in stack["url"]
    assert link["external_id"] in stack["url"]
    assert {"ParameterKey": "ExternalId", "ParameterValue": link["external_id"]} in stack[
        "parameters"]
    assert link["test"]["fill_in"] == []                 # nothing left to look up
    account = link["test"]["body"]["storage_account"]

    # 3. The catalogue's example sent as it is: told which field to replace, with what.
    untouched = error_of(api("POST", "/v1/connections/test", s3["request"]))
    assert untouched["reason"] == "placeholder"
    assert untouched["field"] == "storage_account.bucket"
    assert "example-org-cloudtrail" in untouched["message"] and "S3 > Buckets" in untouched[
        "message"]

    # 4. The stack is up: the role and the external id are verified by the linked test.
    deliver(aws, "20261220T1100Z_a", trail_records(3, start_minute=10))
    verified = api(link["test"]["method"], link["test"]["path"], link["test"]["body"])
    assert verified.status == 200, verified.json_body()
    verified = verified.json_body()
    assert verified["ok"] is True and verified["role_verified"] is True
    assert verified["external_id_required"] is True     # AWS refused the role without it
    assert "POST /v1/connections" in verified["next"]

    # 5. Each thing that can be wrong has its own cause and its own fix.
    draft = {"source_type": "aws:cloudtrail", "method": "s3", "name": "Org trail",
             "storage_account": account, "prefix": "AWSLogs/"}
    test = lambda body=draft: api("POST", "/v1/connections/test", body).json_body()   # noqa
    aws.fail["sts"] = sts_error(403, "AccessDenied", "User is not authorized to perform: "
                                "sts:AssumeRole on resource: " + account["role_arn"])
    ident, cause, detail, fix = failing(test())
    assert (ident, cause) == ("assume_role", "bad_credentials")
    assert account["external_id"] in fix
    aws.fail["sts"] = sts_error(403, "SignatureDoesNotMatch", "Signature expired: "
                                "20261220T114500Z is now earlier than 20261220T115500Z")
    ident, cause, detail, fix = failing(test())
    assert (ident, cause) == ("assume_role", "clock_skew")
    assert "clock" in detail and "credentials may be fine" in detail and "NTP" in fix
    aws.fail.clear()
    aws.fail["list"] = xml_error(400, "AuthorizationHeaderMalformed", "The authorization "
                                 "header is malformed; the region 'us-east-1' is wrong; "
                                 "expecting 'eu-west-1'")
    ident, cause, detail, fix = failing(test())
    assert (ident, cause) == ("list_prefix", "wrong_region")
    assert "AWS says it is in eu-west-1" in detail and fix.startswith(
        "Set the region to eu-west-1")
    aws.fail["list"] = xml_error(403, "AccessDenied", "Access Denied")
    ident, cause, detail, fix = failing(test())
    assert (ident, cause) == ("list_prefix", "no_permission") and "s3:ListBucket" in fix
    # Create runs the same checks and answers with them: no second request to learn why.
    refused = error_of(api("POST", "/v1/connections", draft), 422)
    assert refused["code"] == "checks_failed"
    assert by_id(refused)["list_prefix"]["cause"] == "no_permission"
    aws.fail.clear()
    # A prefix with nothing under it is not a failure, and the answer names what is there.
    empty = test(dict(draft, prefix="cloudtrail/"))
    assert empty["ok"] is True
    listed = by_id(empty)["list_prefix"]
    assert listed["cause"] == "empty_prefix" and "AWSLogs/" in listed["fix"]

    # 6. Test, discover, preview and the estimate, all with the one draft.
    assert [(item["id"], item["status"]) for item in test()["checks"]] == [
        ("assume_role", "pass"), ("list_prefix", "pass"), ("read_object", "pass"),
        ("read_queue", "pass")]
    found = api("POST", "/v1/connections/discover", {"storage_account": account}).json_body()
    assert found["prefixes"][0]["source_types"][0]["source_type"] == "aws:cloudtrail"
    shown = api("POST", "/v1/connections/preview", draft).json_body()
    assert len(shown["events"]) == 3 and shown["events"][0]["timestamp"]["field"] == "eventTime"
    estimate = api("POST", "/v1/connections/estimate", draft).json_body()
    assert estimate["objects"] == 1 and estimate["estimated_events"] == 3
    assert estimate["cost"]["currency"] == "USD" and estimate["alerts"] == "not evaluated"

    # 7. Create, reading what is already there. The answer says what happens next.
    created = api("POST", "/v1/connections", dict(draft, backfill={}))
    assert created.status == 201, created.json_body()
    made = created.json_body()
    assert made["index"] == TRAIL_INDEX and made["status"] == "waiting"
    assert made["backfill"]["status"] == "pending"
    assert "backfill" in made["first_event"]["text"]
    assert "/v1/connections/%s/health" % made["id"] in made["first_event"]["text"]

    # 8. First events: the history through the backfill, a new file through the queue.
    deliver(aws, "20261220T1155Z_b", trail_records(2, start_minute=50), notify="receipt-1")
    counts = svc.tick(clock.advance(10))
    assert counts["backfills"] == 1 and counts["ran"] == 1
    assert count() == 5 and aws.deleted == ["receipt-1"]
    result = app.query(None, "_index=%s eventID=event-50-1" % TRAIL_INDEX)
    assert [event["eventID"] for event in result.events] == ["event-50-1"]
    backfill = api("GET", "/v1/backfills/%s" % made["backfill"]["id"]).json_body()
    assert backfill["status"] == "done" and backfill["searchable"] is True
    assert backfill["progress"]["events"] == 3 and backfill["alerts"] == "not evaluated"
    assert backfill["follow_up"]["all_rules"]["path"] == "/v1/rules/backtest"

    # 9. Health, and the connection itself, without a secret anywhere.
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "healthy" and health["events_1h"] == 5
    assert health["waiting_for_first_event"] is False
    one = api("GET", "/v1/connections/%s" % made["id"]).json_body()
    assert one["backfill"]["alerts"] == "not evaluated"
    assert api("GET", "/v1/sources/aws:cloudtrail").json_body()["connected"] is True

    # 10. Pause, resume, edit, delete.
    arrivals = iter(range(1, 9))

    def arrive():
        number = next(arrivals)
        deliver(aws, "20261220T12%02dZ_n" % number, trail_records(1, start_minute=51 + number),
                notify="more-%d" % number)
    lifecycle(api, svc, clock, made["id"], "Org trail", arrive, count)
    api.never_returned(AWS_ENVIRON["AWS_SECRET_ACCESS_KEY"], "session-secret-EXAMPLE",
                       "session-token-EXAMPLE")


def okta_event(number, minute):
    return {"uuid": "uuid-%d" % number, "published": "2026-12-20T11:%02d:00.000Z" % minute,
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": "User login to Okta",
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "alice@example.com", "displayName": "Alice Example"},
            "client": {"ipAddress": "198.51.100.24"}, "outcome": {"result": "SUCCESS"}}


def test_okta_api_pull_from_the_catalogue_to_delete(app, api, svc, transport, clock):
    api = Recorder(api)
    count = lambda: len(app.engine.events(OKTA_INDEX))        # noqa: E731

    # 1. The catalogue entry.
    assert "okta:system" in error_of(api("GET", "/v1/sources/okta"), 404)["message"]
    pull = guided(api("GET", "/v1/sources/okta:system").json_body(), "pull")
    assert [field["name"] for field in pull["fields"] if field["required"]] == [
        "domain", "api_token"]
    assert pull["first_event"]["seconds"] <= 60

    # 2. The mistakes of a first try, each answered with the field and what to type.
    wrong_way = error_of(api("POST", "/v1/connections/test",
                             {"source_type": "okta:system", "method": "push"}))
    assert wrong_way["allowed"] == ["pull", "s3"] and wrong_way["use"] == pull["request"]
    untouched = error_of(api("POST", "/v1/connections/test", pull["request"]))
    assert untouched["field"] == "config.domain" and untouched["reason"] == "placeholder"
    assert "example.okta.com" in untouched["message"]
    test = lambda **config: api("POST", "/v1/connections/test", {     # noqa: E731
        "source_type": "okta:system", "method": "pull", "config": config}).json_body()
    ident, cause, detail, fix = failing(test(domain="example.okta.com"))
    assert (ident, cause) == ("config", "missing_field")
    assert "`api_token`" in fix and "Security > API > Tokens" in fix
    transport.add(401, {"errorCode": "E0000011", "errorSummary": "Invalid token provided"})
    ident, cause, detail, fix = failing(test(domain="example.okta.com", api_token=OKTA_TOKEN))
    assert (ident, cause) == ("read", "bad_credentials")
    assert "Invalid token provided" in detail and "Security > API > Tokens" in fix
    transport.add(403, {"errorCode": "E0000006", "errorSummary": "You do not have permission "
                        "to perform the requested action"})
    ident, cause, detail, fix = failing(test(domain="example.okta.com", api_token=OKTA_TOKEN))
    assert (ident, cause) == ("read", "no_permission") and "Read-only Administrator" in fix
    transport.fail("example.okta.com: name not resolved")
    ident, cause, detail, fix = failing(test(domain="example.okta.com", api_token=OKTA_TOKEN))
    assert (ident, cause) == ("read", "unreachable")

    # 3. The address copied from the admin console works: it is the same organisation.
    draft = {"source_type": "okta:system", "method": "pull", "name": "Okta",
             "config": {"domain": "https://example-admin.okta.com/", "api_token": OKTA_TOKEN}}
    events = [okta_event(1, 50), okta_event(2, 55)]
    transport.add(200, events)
    tested = api("POST", "/v1/connections/test", draft).json_body()
    assert tested["ok"] is True and "returned 2 events" in tested["checks"][1]["detail"]
    assert transport.requests[-1].url.startswith("https://example.okta.com/api/v1/logs?")
    transport.add(200, events)
    shown = api("POST", "/v1/connections/preview", draft).json_body()
    assert shown["origin"] == "vendor" and len(shown["events"]) == 2

    # 4. Create: the secret is write-only, and the answer says when to expect events.
    transport.add(200, events)
    created = api("POST", "/v1/connections", draft)
    assert created.status == 201, created.json_body()
    made = created.json_body()
    assert made["config"]["secret_fields"] == ["api_token"] and "api_token" not in made["config"]
    assert made["first_event"]["seconds"] <= 60
    assert "/v1/connections/%s/health" % made["id"] in made["first_event"]["text"]
    # The same answer names the rule pack written for the source and the call that
    # turns it on, so the page can offer it without a second request.
    assert made["rules"]["pack_id"] == "okta"
    offer = made["rules"]["packs"][0]
    assert offer["rules_available"] > 0 and offer["state"] == "not_installed"
    assert offer["turn_on"]["path"] == "/v1/rule-packs/okta/install"

    # 5. First events within the first tick, then health.
    transport.add(200, events)
    svc.tick(clock.advance(10))
    assert sorted(event["uuid"] for event in app.engine.events(OKTA_INDEX)) == [
        "uuid-1", "uuid-2"]
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    assert health["status"] == "healthy" and health["events_1h"] == 2

    # 6. Pause, resume, edit, delete. A paused connection does not call the vendor.
    numbers = iter(range(3, 12))
    transport.quiet()                       # from here on: nothing new unless queued
    lifecycle(api, svc, clock, made["id"], "Okta",
              lambda: transport.add(200, [okta_event(next(numbers), 58)]), count,
              calls=lambda: len(transport.requests))
    api.never_returned(OKTA_TOKEN)
