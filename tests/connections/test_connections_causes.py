"""A check that fails, or passes with a caveat, says why in one word (`cause`) and what
to change. Here: the causes that are not a plain refusal (stale files, files that do not
match, a role that does not need its external id, a clock that is off, a vendor that is
busy or down), the quick-create test of a storage account, and an estimate that reads
only the head of a large object."""

import gzip
import json
import os
import time

import pytest

from connections_conftest import ACCOUNT, TRAIL_PREFIX, FakeAws
from connections_flows import aws_service, by_id, error_of, failing
from trailgrep.aws.http import Response as AwsResponse
from trailgrep.connections import backfill as backfills
from trailgrep.connections.checks import is_clock_skew

ROLE = "arn:aws:iam::111122223333:role/trailgrep-logs-example-a7ea"
EXTERNAL_ID = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
ACCOUNT_BODY = {"bucket": "logs-example", "region": "us-east-1", "role_arn": ROLE,
                "external_id": EXTERNAL_ID}
OKTA = {"source_type": "okta:system", "method": "pull",
        "config": {"domain": "example.okta.com", "api_token": "00secret-token-value"}}


class TrustingAws(FakeAws):
    """An account whose role trusts the Trailgrep service role without an external id."""

    @staticmethod
    def _sts(request=None):
        return FakeAws._sts(None)


def trail_draft(prefix="AWSLogs/"):
    return {"source_type": "aws:cloudtrail", "method": "s3", "prefix": prefix,
            "storage_account": dict(ACCOUNT_BODY)}


def trail_key(name):
    return "%s%s_CloudTrail_us-east-1_%s.json.gz" % (TRAIL_PREFIX, ACCOUNT, name)


def test_files_that_stopped_arriving_are_a_caveat_with_their_age(app, api, clock, transport,
                                                                 tmp_path):
    aws = FakeAws()
    aws_service(app, clock, aws, transport, tmp_path)
    aws.objects[trail_key("20261220T1100Z_a")] = b"x" * 40
    fresh = api("POST", "/v1/connections/test", trail_draft()).json_body()
    assert fresh["ok"] is True and by_id(fresh)["list_prefix"]["cause"] is None

    clock.advance(4 * 86400)           # the newest file is now four days old
    stale = api("POST", "/v1/connections/test", trail_draft()).json_body()
    listed = by_id(stale)["list_prefix"]
    assert stale["ok"] is True and listed["status"] == "pass"       # access works
    assert listed["cause"] == "no_new_files"
    assert "4 days" in listed["detail"]
    assert "still delivers" in listed["fix"] or "still writes" in listed["fix"]


def test_files_that_do_not_look_like_the_source_are_named(app, api, clock, transport,
                                                          tmp_path):
    aws = FakeAws()
    aws_service(app, clock, aws, transport, tmp_path)
    aws.objects["AWSLogs/readme.txt"] = b"hello"
    aws.objects["AWSLogs/111122223333/elasticloadbalancing/us-east-1/app.log.gz"] = b"x" * 9
    found = api("POST", "/v1/connections/test", trail_draft()).json_body()
    listed = by_id(found)["list_prefix"]
    assert listed["cause"] == "no_matching_files"
    assert "None of them is named like the files of AWS CloudTrail" in listed["detail"]
    assert "elasticloadbalancing" in listed["detail"]          # what is there instead
    assert "key_regex" in listed["fix"] and "Discover" in listed["fix"]


def test_a_role_that_does_not_need_its_external_id_is_flagged(app, api, clock, transport,
                                                              tmp_path):
    aws = TrustingAws()
    aws_service(app, clock, aws, transport, tmp_path)
    aws.objects[trail_key("20261220T1100Z_a")] = b"x" * 40
    tested = api("POST", "/v1/storage-accounts/test",
                 {"storage_account": ACCOUNT_BODY, "prefix": "AWSLogs/"}).json_body()
    role = by_id(tested)["assume_role"]
    assert tested["ok"] is True and tested["role_verified"] is True
    assert tested["external_id_required"] is False
    assert role["status"] == "pass" and role["cause"] == "external_id_not_required"
    assert "sts:ExternalId" in role["fix"] and EXTERNAL_ID in role["fix"]
    # The same caveat shows in the connection test, and does not stop the connection.
    found = api("POST", "/v1/connections/test", trail_draft()).json_body()
    assert found["ok"] is True
    assert by_id(found)["assume_role"]["cause"] == "external_id_not_required"


def test_the_quick_create_test_refuses_what_was_not_filled_in(app, api, clock, transport,
                                                              tmp_path):
    aws_service(app, clock, FakeAws(), transport, tmp_path)
    link = api("POST", "/v1/storage-accounts/link", {"bucket": "logs-example"}).json_body()
    # Without the account id the role ARN cannot be known: the answer says what to fill.
    assert link["cloudformation"]["ready"] is False
    assert "storage_account.role_arn" in link["test"]["fill_in"]
    refused = error_of(api("POST", "/v1/storage-accounts/test", link["test"]["body"]))
    assert refused["field"] == "storage_account.role_arn"
    assert "placeholder" in refused["message"] and "Outputs" in refused["message"]
    nothing = error_of(api("POST", "/v1/storage-accounts/test", {}))
    assert nothing["field"] == "storage_account"
    assert "/v1/storage-accounts/link" in nothing["message"]


class Coded(Exception):
    def __init__(self, code, message):
        Exception.__init__(self, message)
        self.code = code


@pytest.mark.parametrize("code,text,skewed", [
    ("RequestTimeTooSkewed", "The difference between the request time and the current "
     "time is too large.", True),
    ("SignatureDoesNotMatch", "Signature expired: 20261220T114500Z is now earlier than "
     "20261220T115500Z", True),
    ("", "Invalid JWT: Token must be a short-lived token (60 minutes) and in a reasonable "
     "timeframe. Check your iat and exp values in the JWT claim.", True),
    ("SignatureDoesNotMatch", "The request signature we calculated does not match the "
     "signature you provided.", False),
    ("AccessDenied", "Access Denied", False),
    ("", "GET https://example.okta.com/api/v1/logs: request timed out", False),
])
def test_a_refusal_about_time_is_told_apart_from_a_wrong_credential(code, text, skewed):
    assert is_clock_skew(Coded(code, text), text) is skewed


PULL_CAUSES = [
    (401, {"error": "invalid_grant", "error_description": "Invalid JWT: Token must be a "
           "short-lived token (60 minutes) and in a reasonable timeframe."}, {},
     "clock_skew", "NTP"),
    (429, {"errorCode": "E0000047", "errorSummary": "API call exceeded rate limit"},
     {"X-Rate-Limit-Reset": "1797768060"}, "rate_limited", "wait"),
    (503, {"errorSummary": "Service unavailable"}, {}, "vendor_down", "status page"),
    (404, {"errorCode": "E0000007", "errorSummary": "Not found"}, {}, "not_found", "domain"),
]


@pytest.mark.parametrize("status,body,headers,cause,fix", PULL_CAUSES,
                         ids=[case[3] for case in PULL_CAUSES])
def test_what_a_vendor_answers_is_sorted_into_a_cause(api, svc, transport, status, body,
                                                      headers, cause, fix):
    transport.add(status, body, headers)
    ident, found, detail, how = failing(api("POST", "/v1/connections/test", OKTA).json_body())
    assert (ident, found) == ("read", cause), detail
    assert fix.lower() in how.lower(), how
    assert "00secret-token-value" not in detail + how


def lines_file(folder, name, count, pack=False):
    """A file of `count` JSON lines; returns `(path, bytes of the events)`."""
    lines = [json.dumps({"timestamp": "2026-12-20T11:%02d:%02dZ" % (number // 60 % 60,
                                                                    number % 60),
                         "user": "alice@example.com", "action": "read", "n": number,
                         "path": "/api/v1/items/%06d" % number,
                         "note": "x" * (number * 7919 % 300)},
                        separators=(",", ":")) for number in range(count)]
    data = ("\n".join(lines) + "\n").encode("utf-8")
    path = os.path.join(str(folder), name)
    with open(path, "wb") as handle:
        handle.write(gzip.compress(data) if pack else data)
    return path, sum(len(line) for line in lines)


def folder_draft(folder, pattern):
    return {"source_type": "custom:json", "method": "s3", "prefix": "", "key_regex": pattern,
            "storage_account": {"type": "local", "path": str(folder)}}


def test_a_large_plain_file_is_estimated_from_its_head(api, svc, bucket, monkeypatch):
    """One large uncompressed file: only its head is read, cut at the last whole line,
    and a plain file is never assumed to expand."""
    monkeypatch.setattr(backfills, "SAMPLE_HEAD_BYTES", 256 * 1024)
    monkeypatch.setattr(backfills, "SAMPLE_FIRST_BYTES", 64 * 1024)
    path, actual = lines_file(bucket, "audit.log", 20000)
    stored = os.path.getsize(path)
    assert stored > 8 * backfills.SAMPLE_HEAD_BYTES
    draft = folder_draft(bucket, r"\.log$")
    started = time.time()
    estimate = api("POST", "/v1/connections/estimate", draft).json_body()
    assert time.time() - started < 2.0
    assert estimate["objects"] == 1 and estimate["sampled_objects"] == 1
    assert abs(estimate["estimated_bytes"] - actual) < 0.1 * actual      # not 8 times it
    assert abs(estimate["estimated_events"] - 20000) < 0.15 * 20000
    assert any(line.startswith("Sampling:") for line in estimate["assumptions"])
    # The preview of the same draft shows the file it read, and events from it.
    shown = api("POST", "/v1/connections/preview", draft).json_body()
    assert [item["key"] for item in shown["files"]] == ["audit.log"] and shown["events"]


def test_a_large_compressed_file_is_estimated_without_reading_all_of_it(api, svc, bucket,
                                                                        monkeypatch):
    monkeypatch.setattr(backfills, "SAMPLE_HEAD_BYTES", 128 * 1024)
    monkeypatch.setattr(backfills, "SAMPLE_FIRST_BYTES", 32 * 1024)
    path, actual = lines_file(bucket, "audit.log.gz", 60000, pack=True)
    assert os.path.getsize(path) > 2 * backfills.SAMPLE_HEAD_BYTES
    estimate = api("POST", "/v1/connections/estimate",
                   folder_draft(bucket, r"\.log\.gz$")).json_body()
    assert estimate["sampled_objects"] == 1
    assert abs(estimate["estimated_bytes"] - actual) < 0.25 * actual
    assert abs(estimate["estimated_events"] - 60000) < 0.25 * 60000
    assert any("head" in line for line in estimate["assumptions"])


def test_a_gzip_file_whose_head_packs_worse_than_the_rest_is_sized_by_its_trailer(
        api, svc, bucket, monkeypatch):
    """The start of the file is random text that hardly compresses, the rest repeats:
    the head says "about twice", the file as a whole is far more. The size a gzip file
    records at its end is the whole file's, and the estimate says it used it."""
    import gzip
    import json
    import random
    monkeypatch.setattr(backfills, "SAMPLE_HEAD_BYTES", 128 * 1024)
    monkeypatch.setattr(backfills, "SAMPLE_FIRST_BYTES", 32 * 1024)
    rng = random.Random(5)
    lines = []
    for number in range(16000):
        noise = "%064x" % rng.getrandbits(256) if number < 6000 else "steady"
        lines.append(json.dumps({"time": "2026-12-20T10:00:00Z", "n": number, "note": noise,
                                 "user": "alice", "action": "read", "path": "/reports/q4"}))
    data = ("\n".join(lines) + "\n").encode("utf-8")
    path = os.path.join(str(bucket), "mixed.log.gz")
    with gzip.open(path, "wb") as handle:
        handle.write(data)
    stored = os.path.getsize(path)
    assert stored > 1.5 * backfills.SAMPLE_HEAD_BYTES
    draft = folder_draft(bucket, r"mixed\.log\.gz$")
    estimate = api("POST", "/v1/connections/estimate", draft).json_body()
    assert estimate["sampled_objects"] == 1
    assert abs(estimate["estimated_bytes"] - len(data)) < 0.15 * len(data), \
        (estimate["estimated_bytes"], len(data))
    said = [line for line in estimate["assumptions"] if line.startswith("Compressed size:")]
    assert len(said) == 1 and "recorded in the last four bytes" in said[0]
    assert "apart" in said[0]                      # and how far off the head was
    # Two gzip streams in one file: the trailer is the size of the last one only. It
    # is set aside, the head's expansion is used, and the estimate says so.
    with open(path, "ab") as handle:
        handle.write(gzip.compress(b'{"time": "2026-12-20T10:00:00Z", "n": 1}\n'))
    again = api("POST", "/v1/connections/estimate", draft).json_body()
    said = [line for line in again["assumptions"] if line.startswith("Compressed size:")]
    assert len(said) == 1 and "several gzip streams" in said[0]
    assert again["estimated_bytes"] > os.path.getsize(path)


def test_the_size_a_gzip_file_records_is_read_from_its_last_four_bytes(bucket):
    import gzip
    from trailgrep.objstore import LocalStore
    store = LocalStore(str(bucket))
    with gzip.open(os.path.join(str(bucket), "a.gz"), "wb") as handle:
        handle.write(b"x" * 123457)
    with open(os.path.join(str(bucket), "plain.gz"), "wb") as handle:
        handle.write(b"not gzip at all, whatever the name says")
    found = dict((item.key, item) for item in store.list(""))
    assert backfills.gzip_size(store, found["a.gz"]) == 123457
    assert backfills.gzip_size(store, found["plain.gz"]) is None

    class Closed(object):                          # a store that cannot open mid-object
        def open(self, key):
            raise AssertionError("not asked")
    assert backfills.gzip_size(Closed(), found["a.gz"]) is None

    class Huge(object):
        key, size = "a.gz", backfills.GZIP_SIZE_LIMIT
    assert backfills.gzip_size(store, Huge()) is None


def test_only_a_name_that_says_compressed_is_assumed_to_expand(api, svc, bucket):
    """Files that cannot be sampled: a plain name counts as its own size, a compressed
    name as eight times it, and the estimate says that it assumed so."""
    assert backfills.looks_compressed("a/b.json.gz") and backfills.looks_compressed("x.zst")
    assert backfills.looks_compressed("part-0.snappy.parquet")
    assert not backfills.looks_compressed("audit.log")
    assert not backfills.looks_compressed("events.jsonl")
    with open(os.path.join(str(bucket), "broken.log"), "wb") as handle:
        handle.write(b"\xff\xfe" * 2000)             # not text: nothing to sample
    plain = api("POST", "/v1/connections/estimate",
                folder_draft(bucket, r"broken\.log$")).json_body()
    assert plain["sampled_objects"] == 0 and plain["estimated_bytes"] == 4000
    with open(os.path.join(str(bucket), "broken.log.gz"), "wb") as handle:
        handle.write(b"\x00" * 4000)                 # says gzip, is not
    packed = api("POST", "/v1/connections/estimate",
                 folder_draft(bucket, r"broken\.log\.gz$")).json_body()
    assert packed["sampled_objects"] == 0 and packed["estimated_bytes"] == 8 * 4000
    assert any("No object could be sampled" in line for line in packed["assumptions"])
