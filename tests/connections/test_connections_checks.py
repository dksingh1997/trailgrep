"""What each check says when it passes and for every way it can fail.

The S3 checks run through the real AWS clients (`trailgrep.aws`) against `FakeAws`
(conftest.py), a transport that answers STS, S3, SQS and Kinesis the way the services do.
"""

import json
from urllib.parse import parse_qsl

import pytest

from connections_conftest import AWS_ENVIRON as ENVIRON
from connections_conftest import FakeAws, json_error, sts_error, xml_error
from trailgrep.aws.http import TransportError
from trailgrep.connections import Clients, ConnectionsService

ROLE = "arn:aws:iam::111122223333:role/trailgrep-log-access"
EXTERNAL_ID = "trailgrep-0123456789abcdef0123456789abcdef"
QUEUE = "https://sqs.us-east-1.amazonaws.com/111122223333/trailgrep-log-access-events"
PREFIX = "AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/20/"


@pytest.fixture
def aws():
    fake = FakeAws()
    fake.objects[PREFIX + "111122223333_CloudTrail_us-east-1_20261220T1100Z_a.json.gz"] = b"x" * 40
    fake.objects[PREFIX + "111122223333_CloudTrail_us-east-1_20261220T1105Z_b.json.gz"] = b"y" * 50
    return fake


@pytest.fixture
def svc(app, clock, transport, aws, tmp_path):
    """The connections service with AWS behind `FakeAws`."""
    environ = dict(ENVIRON, HOME=str(tmp_path))
    clients = Clients(app.config, aws_transport=aws, collector_transport=transport,
                      clock=clock, sleep=lambda seconds: None, environ=environ)
    service = ConnectionsService(app, clients=clients)
    app.services["connections"] = service
    return service


def draft(**account):
    made = {"bucket": "logs-example", "region": "us-east-1", "role_arn": ROLE,
            "external_id": EXTERNAL_ID, "queue_url": QUEUE}
    made.update(account)
    return {"source_type": "aws:cloudtrail", "method": "s3", "prefix": "AWSLogs/",
            "storage_account": {name: value for name, value in made.items()
                                if value is not None}}


def run(api, body):
    answer = api("POST", "/v1/connections/test", body)
    assert answer.status == 200, answer.json_body()
    found = answer.json_body()
    for item in found["checks"]:
        assert set(item) - {"fields"} == {"id", "name", "label", "ok", "status", "cause",
                                          "detail", "fix"}
        assert item["label"] == item["name"]
        if item["status"] == "fail":
            assert item["ok"] is False and item["fix"], item     # a failure always says how
            assert item["cause"], item                           # and why, in one word
    return found


def by_id(found):
    return {item["id"]: item for item in found["checks"]}


def test_s3_checks_pass_step_by_step(api, svc, aws):
    found = run(api, draft())
    assert found["ok"] is True
    assert [(item["id"], item["name"], item["status"]) for item in found["checks"]] == [
        ("assume_role", "Assume the role", "pass"), ("list_prefix", "List the prefix", "pass"),
        ("read_object", "Read one object", "pass"),
        ("read_queue", "Read the notification queue", "pass")]
    checks = by_id(found)
    assert checks["assume_role"]["detail"] == "Trailgrep assumed %s with the external id." % ROLE
    assert checks["list_prefix"]["detail"] == "Found 2 objects under s3://logs-example/AWSLogs/."
    assert checks["read_object"]["detail"].startswith("Read the start of AWSLogs/")
    assert checks["read_object"]["detail"].endswith("T1105Z_b.json.gz.")      # the newest
    assert checks["read_queue"]["detail"] == ("Trailgrep can read the queue. It is empty at "
                                              "the moment.")
    # The role was asked for with the external id, and the bucket with the role's keys.
    sts = [request for request in aws.requests if "sts." in request.url]
    form = dict(parse_qsl(sts[0].body.decode("ascii")))
    assert form["Action"] == "AssumeRole" and form["RoleArn"] == ROLE
    assert form["ExternalId"] == EXTERNAL_ID
    listing = [request for request in aws.requests if "list-type=2" in request.url][0]
    assert "ASIAIOSFODNN7EXAMPLE" in listing.headers["Authorization"]
    assert listing.headers["X-Amz-Security-Token"] == "session-token-EXAMPLE"
    assert svc.store.count("storage_accounts") == 0 and svc.store.count("connections") == 0

    aws.messages.append({"MessageId": "m1", "ReceiptHandle": "r1", "Body": "{}"})
    assert "One notification is waiting and was left in place" in by_id(
        run(api, draft()))["read_queue"]["detail"]
    assert not any("DeleteMessage" in str(request.headers.get("X-Amz-Target"))
                   for request in aws.requests)

    # Without a queue and without a role the steps say what Trailgrep does instead.
    plain = by_id(run(api, draft(role_arn=None, external_id=None, queue_url=None)))
    assert plain["assume_role"]["name"] == "Find AWS credentials"
    assert plain["read_queue"]["status"] == "skipped" and plain["read_queue"]["ok"] is True
    assert "list the prefix once a minute" in plain["read_queue"]["detail"]
    assert "CreateQueue=true" in plain["read_queue"]["fix"]
    aws.objects.clear()
    empty = by_id(run(api, draft()))
    assert empty["list_prefix"]["detail"] == ("Trailgrep can list s3://logs-example/AWSLogs/, "
                                              "and nothing is stored there yet.")
    assert empty["read_object"]["status"] == "skipped" and "Discover" in empty["read_object"]["fix"]


S3_FAILURES = [
    ("sts", sts_error(403, "AccessDenied", "User is not authorized to perform: "
                      "sts:AssumeRole on resource: " + ROLE),
     "assume_role", "AWS refused to let Trailgrep assume %s with the external id." % ROLE,
     "sts:ExternalId is exactly " + EXTERNAL_ID),
    ("sts", sts_error(403, "ExpiredToken", "The security token included in the request "
                      "is expired"),
     "assume_role", "AWS rejected the Trailgrep server's own credentials", "Renew the credentials"),
    ("sts", TransportError("sts.us-east-1.amazonaws.com: connection timed out"),
     "assume_role", "Trailgrep could not reach AWS STS", "outbound HTTPS"),
    ("list", xml_error(404, "NoSuchBucket", "The specified bucket does not exist"),
     "list_prefix", "There is no bucket named logs-example.", "Check the spelling"),
    ("list", xml_error(403, "AccessDenied", "Access Denied"),
     "list_prefix", "The role may not list s3://logs-example/AWSLogs/.",
     "Allow s3:ListBucket on arn:aws:s3:::logs-example"),
    ("list", xml_error(403, "InvalidAccessKeyId", "The AWS Access Key Id you provided does "
                       "not exist in our records."),
     "list_prefix", "AWS rejected the credentials", "Check the access key"),
    ("list", TransportError("logs-example.s3.us-east-1.amazonaws.com: name not resolved"),
     "list_prefix", "Trailgrep could not reach the store", "outbound HTTPS"),
    ("get", xml_error(403, "AccessDenied", "Access Denied"),
     "read_object", "The role can list s3://logs-example/AWSLogs/ but may not read the "
     "objects.", "Allow s3:GetObject on arn:aws:s3:::logs-example/AWSLogs/*"),
    ("get", xml_error(403, "AccessDenied", "User is not authorized to perform: kms:Decrypt "
                      "on the resource associated with this ciphertext"),
     "read_object", "encrypted with a KMS key it may not use", "KmsKeyArns"),
    ("get", xml_error(403, "InvalidObjectState", "The operation is not valid for the "
                      "object's storage class"),
     "read_object", "archived (Glacier)", "standard storage class"),
    ("sqs", json_error(403, "com.amazon.coral.service#AccessDeniedException",
                       "User is not authorized to perform: sqs:receivemessage"),
     "read_queue", "The role may not read the queue.", "sqs:ReceiveMessage"),
    ("sqs", json_error(400, "com.amazonaws.sqs#QueueDoesNotExist",
                       "The specified queue does not exist."),
     "read_queue", "There is no queue at that URL.", "QueueUrl output"),
    ("sqs", TransportError("sqs.us-east-1.amazonaws.com: connection refused"),
     "read_queue", "Trailgrep could not reach SQS", "outbound HTTPS"),
]


@pytest.mark.parametrize("step,failure,failed_id,detail,fix", S3_FAILURES,
                         ids=["%s-%d" % (case[0], number)
                              for number, case in enumerate(S3_FAILURES)])
def test_each_s3_failure_says_what_went_wrong_and_what_to_change(
        api, svc, aws, step, failure, failed_id, detail, fix):
    aws.fail[step] = failure
    found = run(api, draft())
    assert found["ok"] is False
    order = ["assume_role", "list_prefix", "read_object", "read_queue"]
    checks = by_id(found)
    for ident in order[:order.index(failed_id)]:
        assert checks[ident]["status"] == "pass", ident
    failed = checks[failed_id]
    assert failed["status"] == "fail"
    assert detail in failed["detail"] and fix in failed["fix"], failed
    for ident in order[order.index(failed_id) + 1:]:
        if step == "sts" or (failed_id == "list_prefix" and ident == "read_object"):
            assert checks[ident]["status"] == "skipped" and checks[ident]["ok"] is False
            assert checks[ident]["fix"] == "Fix the step above, then check again."
    text = json.dumps(found)
    assert ENVIRON["AWS_SECRET_ACCESS_KEY"] not in text and "session-secret" not in text

    # The same failure stops create, and says so.
    refused = api("POST", "/v1/connections", dict(draft(), name="Trail"))
    assert refused.status == 422
    assert refused.json_body()["error"]["code"] == "checks_failed"
    assert svc.store.count("connections") == 0 and svc.store.count("storage_accounts") == 0


def test_a_server_without_aws_credentials_says_so(api, svc, tmp_path):
    svc.clients.environ = {"HOME": str(tmp_path), "AWS_EC2_METADATA_DISABLED": "true"}
    failed = by_id(run(api, draft()))["assume_role"]
    assert failed["detail"] == ("The Trailgrep server has no AWS credentials of its own, so it "
                                "cannot ask for the role.")
    assert "AWS_ACCESS_KEY_ID" in failed["fix"]


def test_discover_and_preview_translate_the_same_failures(api, svc, aws):
    aws.fail["list"] = xml_error(403, "AccessDenied", "Access Denied")
    for path in ("/v1/connections/discover", "/v1/connections/preview"):
        refused = api("POST", path, draft())
        assert refused.status == 422, path
        error = refused.json_body()["error"]
        assert "The role may not list s3://logs-example/" in error["message"]
        assert "Allow s3:ListBucket" in error["message"]


OKTA = {"source_type": "okta:system", "method": "pull",
        "config": {"domain": "example.okta.com", "api_token": "okta-secret-token-0001"}}
PULL_FAILURES = [
    ((401, {"errorSummary": "Invalid token provided"}, None),
     "The vendor rejected the credentials (HTTP 401): they are wrong, expired or revoked.",
     "Create a new credential"),
    ((403, {"errorSummary": "You do not have permission"}, None),
     "recognised the credentials but refused the request (HTTP 403)",
     "Grant what this source needs"),
    ((404, {"errorSummary": "Not found"}, None),
     "The vendor has nothing at that address (HTTP 404).", "Check the domain"),
    ((500, {"errorSummary": "Internal error"}, None),
     "The vendor's API is failing right now (HTTP 500).", "on the vendor's side"),
    ((429, {"errorSummary": "Too many requests"}, {"Retry-After": "45"}),
     "is rate limiting this credential right now (HTTP 429)", "Wait 45 seconds"),
    ((400, {"errorSummary": "Invalid filter okta-secret-token-0001"}, None),
     "The vendor refused the request", "Check each field"),
    ("unreachable", "Trailgrep could not reach the vendor", "Check the domain or URL for a typo"),
]


@pytest.mark.parametrize("answer,detail,fix", PULL_FAILURES,
                         ids=["401", "403", "404", "500", "429", "400", "unreachable"])
def test_each_pull_failure_is_translated(api, svc, transport, answer, detail, fix):
    if answer == "unreachable":
        transport.fail("example.okta.com: name or service not known")
    else:
        transport.add(answer[0], answer[1], answer[2])
    found = run(api, OKTA)
    assert found["ok"] is False
    assert [(item["id"], item["status"]) for item in found["checks"]] == [
        ("config", "pass"), ("read", "fail")]
    failed = found["checks"][1]
    assert detail in failed["detail"] and fix in failed["fix"], failed
    assert "okta-secret-token-0001" not in json.dumps(found)
    assert len(transport.requests) == 1          # one read: no retry, no second page
    assert transport.requests[0].headers["Authorization"] == "SSWS okta-secret-token-0001"


def test_pull_checks_that_pass_and_fields_that_are_missing(api, svc, transport):
    transport.add(200, [])
    quiet = run(api, OKTA)
    assert quiet["ok"] is True and quiet["checks"][1]["detail"].startswith(
        "The vendor accepted the credentials. It has no events from the last")
    transport.add(200, [{"uuid": "u1", "published": "2026-12-20T11:50:00.000Z"},
                        {"uuid": "u2", "published": "2026-12-20T11:51:00.000Z"}])
    busy = run(api, OKTA)
    assert "returned 2 events from the last" in busy["checks"][1]["detail"]

    missing = run(api, {"source_type": "okta:system", "method": "pull",
                        "config": {"domain": "example.okta.com"}})
    assert [(item["id"], item["status"]) for item in missing["checks"]] == [
        ("config", "fail"), ("read", "skipped")]
    assert "missing" in missing["checks"][0]["detail"]
    assert "(api_token)" in missing["checks"][0]["detail"]
    # The fix says which field, what a value looks like and where it is created.
    assert missing["checks"][0]["fix"].startswith(
        "Add it under `config` and test again: `api_token` (API token), for example")
    assert "Okta admin console: Security > API > Tokens" in missing["checks"][0]["fix"]
    assert missing["checks"][0]["fields"] == ["config.api_token"]
    assert missing["checks"][0]["cause"] == "missing_field"
    assert len(transport.requests) == 2          # nothing was sent for the incomplete draft

    push = run(api, {"source_type": "custom:json", "method": "push"})
    assert push["ok"] is True and push["checks"][0]["status"] == "skipped"
    assert "creates the endpoint and its token when you save" in push["checks"][0]["detail"]


class Coded(Exception):
    def __init__(self, code, message):
        Exception.__init__(self, "%s: %s" % (code, message))
        self.code = code


class KafkaConnectionError(Exception):
    pass


class KafkaError(Exception):
    pass


KINESIS = {"source_type": "custom:json", "method": "stream",
           "config": {"kind": "kinesis", "stream": "app-logs", "region": "us-east-1"}}
KAFKA = {"source_type": "custom:json", "method": "stream",
         "config": {"kind": "kafka", "bootstrap": "broker.example.com:9093",
                    "topics": "app-logs,audit", "username": "trailgrep",
                    "password": "kafka-secret-0001", "mechanism": "SCRAM-SHA-512"}}
STREAM_FAILURES = [
    (KINESIS, Coded("ResourceNotFoundException", "Stream app-logs not found"),
     "There is no stream named app-logs in us-east-1.", "Kinesis console"),
    (KINESIS, Coded("AccessDeniedException", "not authorized to perform kinesis:ListShards"),
     "The role may not read the stream.", "kinesis:ListShards"),
    (KAFKA, KafkaConnectionError("broker.example.com:9093: connection refused"),
     "No broker could be reached", "bootstrap servers"),
    (KAFKA, KafkaError("SASL authentication failed for kafka-secret-0001"),
     "The cluster refused: SASL authentication failed for [hidden]", "Describe and Read"),
    (KAFKA, KeyError("bootstrap"), "A stream setting is missing or not usable", "`bootstrap`"),
]


@pytest.mark.parametrize("body,failure,detail,fix", STREAM_FAILURES,
                         ids=["no-stream", "denied", "no-broker", "refused", "missing"])
def test_each_stream_failure_is_translated(api, svc, body, failure, detail, fix):
    def lister(config):
        raise failure
    svc.clients.stream_lister = lister
    found = run(api, body)
    assert found["ok"] is False and len(found["checks"]) == 1
    failed = found["checks"][0]
    assert failed["id"] == "list" and detail in failed["detail"] and fix in failed["fix"]
    assert failed["name"] == ("List shards" if body is KINESIS else "List topics")
    assert "kafka-secret-0001" not in json.dumps(found)


def test_stream_checks_that_pass(api, svc, aws):
    # Kinesis goes through the real client: two shards, one of them closed.
    found = run(api, KINESIS)
    assert found["ok"] is True
    assert found["checks"][0]["detail"] == "Found 2 shards (1 open) in app-logs."
    target = [request.headers["X-Amz-Target"] for request in aws.requests]
    assert target == ["Kinesis_20131202.ListShards"]
    aws.fail["kinesis"] = json_error(400, "ResourceNotFoundException", "Stream not found")
    assert "There is no stream named app-logs" in run(api, KINESIS)["checks"][0]["detail"]

    svc.clients.stream_lister = lambda config: [
        {"kind": "topic", "name": "app-logs", "partitions": 6},
        {"kind": "topic", "name": "audit", "partitions": 1}]
    assert run(api, KAFKA)["checks"][0]["detail"] == (
        "Found app-logs (6 partitions), audit (1 partition).")
    svc.clients.stream_lister = lambda config: [
        {"kind": "topic", "name": "app-logs", "partitions": 6},
        {"kind": "topic", "name": "audit", "partitions": 0}]
    absent = run(api, KAFKA)
    assert absent["ok"] is False
    assert absent["checks"][0]["detail"] == ("The cluster answered, but topic audit has no "
                                             "readable partition.")
    refused = api("POST", "/v1/connections/test", {
        "source_type": "custom:json", "method": "stream", "config": {"kind": "pulsar"}})
    assert refused.status == 400
    assert refused.json_body()["error"]["message"] == (
        "A stream connection needs `config.kind`: kinesis or kafka.")
