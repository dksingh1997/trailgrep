"""How fast process_object turns CloudTrail-shaped gzip files into events, on one core.

The test writes about 50 MB (before compression) of synthetic CloudTrail records, in the
layout CloudTrail itself uses (`{"Records": [...]}` per gzip file), reads them back
through the whole pipeline (decompress, parse, normalise, timestamp, ids, `_all`) and
prints the rate. It fails only when the rate is below MIN_MB_PER_SECOND.

1 MB here is 1,000,000 bytes of uncompressed input.
"""

import gzip
import json
import random
import time

from trailgrep.ingest.pipeline import IndexRule, ObjectStats, compile_rule, process_object
from trailgrep.objstore import LocalStore
from test_ingest_support import use_source

TOTAL_BYTES = 50 * 1000 * 1000
FILE_BYTES = 2 * 1000 * 1000
MIN_MB_PER_SECOND = 3.0
START = 1797760800  # 2026-12-20T10:00:00Z

NAMES = ["GetObject", "PutObject", "AssumeRole", "DescribeInstances", "ListBuckets",
         "CreateAccessKey", "ConsoleLogin", "GetCallerIdentity", "Decrypt", "GenerateDataKey",
         "RunInstances", "DeleteObject"]
SERVICES = ["s3", "sts", "ec2", "iam", "kms", "signin", "lambda", "logs"]
REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-2"]
AGENTS = ["aws-cli/2.15.30 Python/3.11.8 Linux/5.15 exe/x86_64",
          "Boto3/1.34.69 md/Botocore#1.34.69 ua/2.0 os/linux",
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
          "aws-sdk-go/1.44.298 (go1.21.5; linux; amd64)"]


def make_record(rng, when):
    """One synthetic record with the shape and size of a CloudTrail S3 data event."""
    account = "%012d" % rng.randrange(10 ** 11, 10 ** 12)
    user = "user-%04d" % rng.randrange(2000)
    role = "role-%03d" % rng.randrange(300)
    bucket = "bucket-%05d" % rng.randrange(50000)
    return {
        "eventVersion": "1.09",
        "userIdentity": {
            "type": "AssumedRole",
            "principalId": "AROA%016X:%s" % (rng.getrandbits(64), user),
            "arn": "arn:aws:sts::%s:assumed-role/%s/%s" % (account, role, user),
            "accountId": account,
            "accessKeyId": "ASIA%016X" % rng.getrandbits(64),
            "sessionContext": {
                "sessionIssuer": {"type": "Role", "principalId": "AROA%016X" % rng.getrandbits(64),
                                  "arn": "arn:aws:iam::%s:role/%s" % (account, role),
                                  "accountId": account, "userName": role},
                "attributes": {"creationDate": "2026-12-20T09:%02d:%02dZ" % (rng.randrange(60),
                                                                             rng.randrange(60)),
                               "mfaAuthenticated": rng.choice(["true", "false"])},
            },
        },
        "eventTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when)),
        "eventSource": rng.choice(SERVICES) + ".amazonaws.com",
        "eventName": rng.choice(NAMES),
        "awsRegion": rng.choice(REGIONS),
        "sourceIPAddress": "%d.%d.%d.%d" % (rng.randrange(1, 255), rng.randrange(256),
                                            rng.randrange(256), rng.randrange(1, 255)),
        "userAgent": rng.choice(AGENTS),
        "requestParameters": {"bucketName": bucket, "Host": bucket + ".s3.amazonaws.com",
                              "key": "data/%08x/part-%05d.parquet" % (rng.getrandbits(32),
                                                                      rng.randrange(100000))},
        "responseElements": None,
        "additionalEventData": {"SignatureVersion": "SigV4",
                                "CipherSuite": "ECDHE-RSA-AES128-GCM-SHA256",
                                "bytesTransferredIn": 0, "AuthenticationMethod": "AuthHeader",
                                "x-amz-id-2": "%064x" % rng.getrandbits(256),
                                "bytesTransferredOut": rng.randrange(10 ** 7)},
        "requestID": "%016X" % rng.getrandbits(64),
        "eventID": "%08x-%04x-%04x-%04x-%012x" % (rng.getrandbits(32), rng.getrandbits(16),
                                                  rng.getrandbits(16), rng.getrandbits(16),
                                                  rng.getrandbits(48)),
        "readOnly": rng.random() < 0.8,
        "resources": [{"type": "AWS::S3::Object",
                       "ARN": "arn:aws:s3:::%s/data/%08x" % (bucket, rng.getrandbits(32))},
                      {"accountId": account, "type": "AWS::S3::Bucket",
                       "ARN": "arn:aws:s3:::" + bucket}],
        "eventType": "AwsApiCall",
        "managementEvent": False,
        "recipientAccountId": account,
        "eventCategory": "Data",
        "tlsDetails": {"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256",
                       "clientProvidedHostHeader": bucket + ".s3.amazonaws.com"},
    }


def normalize(event):
    """A mapping to `ecs` of about the size a real source type does."""
    identity = event.get("userIdentity") or {}
    ecs = {
        "event": {"action": event.get("eventName"), "provider": event.get("eventSource"),
                  "outcome": "failure" if event.get("errorCode") else "success"},
        "cloud": {"provider": "aws", "region": event.get("awsRegion"),
                  "account": {"id": event.get("recipientAccountId")}},
    }
    arn = identity.get("arn")
    if arn:
        ecs["user"] = {"id": arn, "name": arn.rsplit("/", 1)[-1]}
    if event.get("sourceIPAddress"):
        ecs["source"] = {"ip": event["sourceIPAddress"]}
    if event.get("userAgent"):
        ecs["user_agent"] = {"original": event["userAgent"]}
    return ecs


def generate(root, seed=20261220):
    """Write the gzip files. Returns the store, the raw byte count and the record count."""
    rng = random.Random(seed)
    store = LocalStore(str(root))
    when, written, records, number = START, 0, 0, 0
    while written < TOTAL_BYTES:
        lines, size = [], 0
        while size < FILE_BYTES:
            when += rng.random() < 0.3  # a few events per second
            line = json.dumps(make_record(rng, when), separators=(",", ":"))
            lines.append(line)
            size += len(line) + 1
        body = ('{"Records":[' + ",".join(lines) + "]}").encode("utf-8")
        key = "AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/20/part-%04d.json.gz" % number
        store.put(key, gzip.compress(body, compresslevel=6))
        written += len(body)
        records += len(lines)
        number += 1
    return store, written, records


def test_process_object_throughput(tmp_path, monkeypatch, capsys):
    use_source(monkeypatch, id="test:throughput", default_format="cloudtrail",
               default_compression="gzip", key_regex=r"/CloudTrail/.*\.json\.gz$",
               timestamp_paths=("eventTime",), normalize=normalize)
    store, raw_bytes, records = generate(tmp_path / "store")
    plan = compile_rule(IndexRule(id="r1", name="Throughput", index="bench",
                                  source_type="test:throughput", prefix="AWSLogs/"))
    infos = [info for info in store.list("AWSLogs/") if plan.matches(info.key)]
    packed_bytes = sum(info.size for info in infos)

    events = read_bytes = bad = fallbacks = 0
    last = None
    wall, cpu = time.perf_counter(), time.process_time()
    for info in infos:
        stats = ObjectStats()
        for event in process_object(store, info, plan, stats=stats):
            events += 1
            last = event
        read_bytes += stats.raw_bytes
        bad += stats.bad_records
        fallbacks += stats.time_fallbacks
    wall, cpu = time.perf_counter() - wall, time.process_time() - cpu

    megabytes = read_bytes / 1e6
    rate = megabytes / wall
    with capsys.disabled():
        print("\ningest throughput: %.1f MB/s on one core (%.1f MB/s of CPU time); "
              "%.1f MB raw, %.1f MB gzip, %d files, %d events, %.2f s, %.1f us per event"
              % (rate, megabytes / cpu, megabytes, packed_bytes / 1e6, len(infos), events,
                 wall, wall / events * 1e6))

    # The run must have done the real work before its speed means anything.
    assert (events, read_bytes, bad, fallbacks) == (records, raw_bytes, 0, 0)
    assert 45e6 < raw_bytes < 60e6
    assert last["_type"] == "test:throughput" and last["_time"].startswith("2026-12-20T")
    assert last["ecs"]["event"]["action"] == last["eventName"]
    assert last["sourceIPAddress"] in last["_all"] and len(last["_id"]) == 16
    assert rate >= MIN_MB_PER_SECOND, "process_object ran at %.2f MB/s" % rate
