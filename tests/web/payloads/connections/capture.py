"""Capture what the connections API really answers, for the web page tests.

    /usr/bin/python3 tests/web/payloads/connections/capture.py

Builds an app with `trailgrep.api.testing.FakeApp`, the connections service around fake
transports (the ones tests/connections uses: an AWS that answers STS, S3 and SQS, and a
queue of vendor replies), registers the connections and collect routes, calls each
handler and writes its JSON next to this file. Nothing opens a socket.

The page tests in tests/web/web_pages_connections*.test.mjs load these files, so the
pages are built on the server's own answers. Run it again after the server changes.
"""

import gzip
import importlib.util
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "src"))

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import collect as collect_routes  # noqa: E402
from trailgrep.api.routes import connections as connection_routes  # noqa: E402
from trailgrep.api.routes import indexes as index_routes  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.collect.errors import AuthError  # noqa: E402
from trailgrep.connections import Clients, ConnectionsService  # noqa: E402
from trailgrep.engine.fake import FakeEngine  # noqa: E402


def _kit():
    """The fakes of tests/connections/conftest.py, loaded under their own name."""
    path = os.path.join(ROOT, "tests", "connections", "conftest.py")
    spec = importlib.util.spec_from_file_location("trailgrep_connections_testkit", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


KIT = _kit()
ACCOUNT = KIT.ACCOUNT
ROLE = "arn:aws:iam::%s:role/trailgrep-logs-example-a7ea" % ACCOUNT
EXTERNAL_ID = "0123456789abcdef0123456789abcdef"
QUEUE = "https://sqs.us-east-1.amazonaws.com/%s/trailgrep-logs-example-events" % ACCOUNT
BUCKET = "logs-example"
S3_ACCOUNT = {"bucket": BUCKET, "region": "us-east-1", "role_arn": ROLE,
              "external_id": EXTERNAL_ID, "queue_url": QUEUE}
S3_DRAFT = {"source_type": "aws:cloudtrail", "method": "s3", "prefix": "AWSLogs/",
            "storage_account": S3_ACCOUNT}
OKTA_DRAFT = {"source_type": "okta:system", "method": "pull", "name": "Okta",
              "config": {"domain": "example.okta.com", "api_token": "00secret-token-value"}}
PUSH_DRAFT = {"source_type": "custom:json", "method": "push", "name": "App logs"}


def okta_event(number, minute):
    return {"uuid": "uuid-%d" % number, "published": "2026-12-20T11:%02d:00.000Z" % minute,
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": "User login to Okta",
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "alice@example.com", "displayName": "Alice Example"},
            "client": {"ipAddress": "198.51.100.24"},
            "outcome": {"result": "SUCCESS"}}


class Capture(object):
    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="trailgrep-capture-connections-")
        self.clock = KIT.Clock()
        self.aws = KIT.FakeAws()
        self.vendor = KIT.FakeTransport()
        self.engine = FakeEngine()
        self.app = FakeApp(os.path.join(self.tmp, "data"), engine=self.engine, now=self.clock,
                           config={"public_url": "https://trailgrep.example.com",
                                   "service_role_arn":
                                       "arn:aws:iam::111122223333:role/trailgrep-service",
                                   "log_access_template_url":
                                       "https://trailgrep-templates.s3.amazonaws.com/"
                                       "trailgrep-log-access.yaml"})
        os.makedirs(self.app.data_dir, exist_ok=True)
        clients = Clients(self.app.config, aws_transport=self.aws,
                          collector_transport=self.vendor, clock=self.clock,
                          sleep=lambda seconds: None,
                          environ=dict(KIT.AWS_ENVIRON, HOME=self.tmp))
        self.svc = ConnectionsService(self.app, clients=clients)
        self.app.services["connections"] = self.svc
        self.router = Router()
        connection_routes.register(self.router)
        collect_routes.register(self.router)
        index_routes.register(self.router)
        self.written = []

    def call(self, method, url, body=None, **options):
        return call(self.app, self.router, method, url, body, **options)

    def save(self, name, response, expect=None):
        """Write one answer. An error answer is saved with its HTTP status beside it."""
        payload = response.json_body()
        if expect is not None and response.status != expect:
            raise SystemExit("%s: expected HTTP %s, got %s: %s"
                             % (name, expect, response.status, json.dumps(payload)[:600]))
        if response.status >= 400:
            payload = {"status": response.status, "body": payload}
        return self.write(name, payload)

    def write(self, name, payload):
        text = json.dumps(payload, indent=1, sort_keys=True, ensure_ascii=False)
        text = text.replace(self.tmp, "/var/lib/trailgrep")
        with open(os.path.join(HERE, name + ".json"), "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
        self.written.append(name)
        return payload

    def trail_object(self, name, records, account=ACCOUNT, region="us-east-1"):
        key = "AWSLogs/%s/CloudTrail/%s/2026/12/20/%s_CloudTrail_%s_%s.json.gz" % (
            account, region, account, region, name)
        self.aws.objects[key] = gzip.compress(json.dumps({"Records": records}).encode("utf-8"))
        return key


def capture_drafts(c):
    """The catalog and everything the setup flow asks before a connection is saved."""
    # Linking an AWS account: with the operator's settings, and without them.
    c.save("link", c.call("POST", "/v1/storage-accounts/link", {
        "bucket": BUCKET, "prefix": "AWSLogs/", "region": "us-east-1",
        "account_id": ACCOUNT, "external_id": EXTERNAL_ID}), 200)
    kept = dict(c.app.config)
    c.app.config.pop("service_role_arn")
    c.app.config.pop("log_access_template_url")
    c.save("link_missing_settings", c.call("POST", "/v1/storage-accounts/link",
                                           {"bucket": BUCKET, "external_id": EXTERNAL_ID}), 200)
    c.app.config.update(kept)
    c.save("error_link_bucket", c.call("POST", "/v1/storage-accounts/link",
                                       {"bucket": "s3://logs-example"}), 400)

    # Test access: all pass, and the ways it fails.
    c.trail_object("20261220T1100Z_old", KIT.trail_records(3, start_minute=10))
    c.trail_object("20261220T1105Z_old2", KIT.trail_records(2, start_minute=20))
    c.aws.objects["AWSLogs/%s/vpcflowlogs/us-east-1/2026/12/20/%s_vpcflowlogs_us-east-1_"
                  "fl-0123456789abcdef0_20261220T1100Z_1a2b3c4d.log.gz" % (ACCOUNT, ACCOUNT)] = \
        gzip.compress(b"version account-id interface-id srcaddr dstaddr srcport dstport "
                      b"protocol packets bytes start end action log-status\n"
                      b"2 111122223333 eni-0a1b2c3d 198.51.100.7 203.0.113.9 44321 443 6 "
                      b"12 4096 1797764400 1797764460 ACCEPT OK\n")
    c.aws.objects["exports/app/2026-12-20.ndjson"] = (
        b'{"time":"2026-12-20T11:00:00Z","level":"info","msg":"started"}\n'
        b'{"time":"2026-12-20T11:00:05Z","level":"warn","msg":"slow request"}\n')
    c.save("test_s3_pass", c.call("POST", "/v1/connections/test", S3_DRAFT), 200)
    c.aws.fail["sts"] = KIT.sts_error(
        403, "AccessDenied", "User: arn:aws:sts::111122223333:assumed-role/trailgrep-service/"
        "trailgrep is not authorized to perform: sts:AssumeRole on resource: %s" % ROLE)
    c.save("test_s3_fail_assume_role", c.call("POST", "/v1/connections/test", S3_DRAFT), 200)
    c.save("error_create_checks_failed",
           c.call("POST", "/v1/connections", dict(S3_DRAFT, name="Production CloudTrail")), 422)
    c.save("error_discover_checks_failed",
           c.call("POST", "/v1/connections/discover", {"storage_account": S3_ACCOUNT}), 422)
    c.aws.fail.clear()
    c.aws.fail["list"] = KIT.xml_error(403, "AccessDenied", "Access Denied")
    c.save("test_s3_fail_list", c.call("POST", "/v1/connections/test", S3_DRAFT), 200)
    c.aws.fail.clear()
    c.aws.fail["sqs"] = KIT.json_error(
        403, "com.amazon.coral.service#AccessDeniedException",
        "not authorized to perform: sqs:receivemessage")
    c.save("test_s3_fail_queue", c.call("POST", "/v1/connections/test", S3_DRAFT), 200)
    c.aws.fail.clear()
    c.save("error_test_role_arn", c.call("POST", "/v1/connections/test", dict(
        S3_DRAFT, storage_account=dict(S3_ACCOUNT, role_arn="trailgrep-log-access"))), 400)
    c.save("error_test_bucket", c.call("POST", "/v1/connections/test", dict(
        S3_DRAFT, storage_account=dict(S3_ACCOUNT, bucket="s3://logs-example"))), 400)

    c.vendor.add(200, [okta_event(1, 50), okta_event(2, 55)])
    c.save("test_pull_pass", c.call("POST", "/v1/connections/test", OKTA_DRAFT), 200)
    c.vendor.add(401, {"errorCode": "E0000011", "errorSummary": "Invalid token provided"})
    c.save("test_pull_fail", c.call("POST", "/v1/connections/test", OKTA_DRAFT), 200)
    c.save("test_pull_missing_field", c.call("POST", "/v1/connections/test", dict(
        OKTA_DRAFT, config={"domain": "example.okta.com"})), 200)
    c.save("test_push", c.call("POST", "/v1/connections/test", PUSH_DRAFT), 200)

    # Discover and preview.
    c.save("discover", c.call("POST", "/v1/connections/discover",
                              {"storage_account": S3_ACCOUNT}), 200)
    c.save("preview_s3", c.call("POST", "/v1/connections/preview", dict(S3_DRAFT, limit=3)), 200)
    c.save("preview_s3_no_files", c.call("POST", "/v1/connections/preview", dict(
        S3_DRAFT, prefix="AWSLogs/000000000000/")), 200)
    c.vendor.add(200, [okta_event(1, 50), okta_event(2, 55)])
    c.save("preview_pull", c.call("POST", "/v1/connections/preview", OKTA_DRAFT), 200)
    c.save("preview_samples", c.call("POST", "/v1/connections/preview", dict(
        PUSH_DRAFT, samples=[
            {"time": "2026-12-20T11:00:00Z", "level": "info", "msg": "started",
             "user": "alice", "src_ip": "198.51.100.7"},
            "this line is not JSON",
            {"level": "warn", "msg": "no time on this one"}])), 200)
    c.save("error_preview_nothing_yet", c.call("POST", "/v1/connections/preview", PUSH_DRAFT),
           400)
    c.save("error_preview_format", c.call("POST", "/v1/connections/preview", dict(
        S3_DRAFT, format="parquet")))

    # The backfill estimate of a draft, before anything is saved.
    c.save("estimate", c.call("POST", "/v1/connections/estimate", S3_DRAFT), 200)
    c.save("error_create_name", c.call("POST", "/v1/connections", S3_DRAFT), 400)
    c.save("error_create_index", c.call("POST", "/v1/connections", dict(
        S3_DRAFT, name="Production CloudTrail", index="AWS CloudTrail")), 400)


def capture_saved(c):
    """Create one connection of each kind, let them run, and read everything back."""
    created = c.save("create_s3", c.call("POST", "/v1/connections", dict(
        S3_DRAFT, name="Production CloudTrail", retention_days=365, backfill=True)), 201)
    c.save("error_create_duplicate", c.call("POST", "/v1/connections", dict(
        S3_DRAFT, name="Production CloudTrail")))
    c.vendor.add(200, [okta_event(1, 50), okta_event(2, 55)])
    okta = c.save("create_pull", c.call("POST", "/v1/connections", OKTA_DRAFT), 201)
    push = c.save("create_push", c.call("POST", "/v1/connections", PUSH_DRAFT), 201)
    c.save("connection_push_waiting", c.call("GET", "/v1/connections/%s" % push["id"]), 200)
    c.save("health_push_waiting", c.call("GET", "/v1/connections/%s/health" % push["id"]), 200)

    # New files arrive and are announced; Okta answers; the hours pass.
    c.vendor.add(200, [okta_event(1, 50), okta_event(2, 55)])
    c.clock.advance(10)
    c.svc.tick(c.clock.now)
    for hour in range(1, 7):
        records = KIT.trail_records(4 + hour, start_minute=hour)
        for number, record in enumerate(records):
            record["eventTime"] = "2026-12-20T%02d:%02d:%02dZ" % (11 + hour, 5, number)
            record["eventID"] = "event-h%d-%d" % (hour, number)
        key = c.trail_object("20261220T%02d05Z_h%d" % (11 + hour, hour), records)
        c.aws.notify(key, "receipt-%d" % hour)
        c.vendor.add(200, [dict(okta_event(10 + hour, 5),
                                published="2026-12-20T%02d:05:00.000Z" % (11 + hour))])
        c.clock.advance(3600)
        for _ in range(3):
            if not c.vendor.queue:
                c.vendor.add(200, [])
            c.svc.tick(c.clock.now)
            c.clock.advance(10)

    c.save("connections", c.call("GET", "/v1/connections"), 200)
    c.save("connection_s3", c.call("GET", "/v1/connections/%s" % created["id"]), 200)
    c.save("health_s3", c.call("GET", "/v1/connections/%s/health" % created["id"]), 200)
    c.save("connection_pull", c.call("GET", "/v1/connections/%s" % okta["id"]), 200)
    c.save("health_pull", c.call("GET", "/v1/connections/%s/health" % okta["id"]), 200)
    c.save("backfills", c.call("GET", "/v1/backfills?connection_id=%s" % created["id"]), 200)
    c.save("backfill_start", c.call("POST", "/v1/backfills", {
        "connection_id": created["id"], "since": "2026-12-01T00:00:00Z",
        "until": "2026-12-20T00:00:00Z"}))
    c.save("storage_accounts", c.call("GET", "/v1/storage-accounts"), 200)
    c.save("sources", c.call("GET", "/v1/sources"), 200)
    c.save("indexes", c.call("GET", "/v1/indexes"))

    # Okta starts rejecting the token: the connection turns failing, with the fix.
    for _ in range(4):
        c.vendor.add(401, {"errorCode": "E0000011", "errorSummary": "Invalid token provided"})
        c.clock.advance(70)
        c.svc.tick(c.clock.now)
    c.save("connection_pull_failing", c.call("GET", "/v1/connections/%s" % okta["id"]), 200)
    c.save("health_pull_failing", c.call("GET", "/v1/connections/%s/health" % okta["id"]), 200)

    # Lifecycle.
    del c.vendor.queue[:]
    c.save("pause", c.call("POST", "/v1/connections/%s/pause" % created["id"]), 200)
    c.save("health_s3_paused", c.call("GET", "/v1/connections/%s/health" % created["id"]), 200)
    c.save("resume", c.call("POST", "/v1/connections/%s/resume" % created["id"]), 200)
    c.save("update", c.call("PUT", "/v1/connections/%s" % created["id"], {
        "name": "Production CloudTrail", "expected_cadence": "30m"}), 200)
    c.save("error_update_source_type", c.call("PUT", "/v1/connections/%s" % created["id"],
                                              {"source_type": "aws:vpcflow"}))
    c.save("rotate_push", c.call("POST", "/v1/connections/%s/rotate" % push["id"]), 200)
    c.vendor.add(401, {"errorCode": "E0000011", "errorSummary": "Invalid token provided"})
    c.save("error_rotate_pull_rejected", c.call(
        "POST", "/v1/connections/%s/rotate" % okta["id"],
        {"config": {"api_token": "00another-bad-token"}}))
    del c.vendor.queue[:]
    c.save("error_rotate_pull_empty", c.call("POST", "/v1/connections/%s/rotate" % okta["id"]))
    c.vendor.add(200, [okta_event(3, 58)])
    c.save("rotate_pull", c.call("POST", "/v1/connections/%s/rotate" % okta["id"],
                                 {"config": {"api_token": "00fresh-token-value"}}), 200)
    c.save("error_delete_name", c.call("DELETE", "/v1/connections/%s" % push["id"]))
    c.save("error_delete_wrong_name", c.call("DELETE", "/v1/connections/%s" % push["id"],
                                             {"name": "app logs"}))
    c.save("delete", c.call("DELETE", "/v1/connections/%s" % push["id"],
                            {"name": "App logs"}), 200)
    c.save("error_not_found", c.call("GET", "/v1/connections/conn_missing"), 404)


def main():
    c = Capture()
    capture_drafts(c)
    capture_saved(c)
    print("wrote %d files to %s" % (len(c.written), HERE))
    for name in c.written:
        print("  " + name + ".json")


if __name__ == "__main__":
    main()
