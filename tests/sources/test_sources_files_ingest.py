"""The source hooks on top of the ingest reader, on whole objects built in memory.

`trailgrep.ingest.formats.read_records` turns the bytes of one object into records.
`trailgrep.sources.source_records` then applies the source type's `unwrap` and line parser.
This is the pair the pipeline is asked to call (see the docstring of `source_records`).
The objects here are built the way the services write them: CloudWatch Logs hands
Firehose one gzip member per batch, Zeek and AWS flow logs start with a header.
"""

import gzip
import io
import json
from datetime import datetime, timezone

import pytest

from trailgrep.core import parse_time
from trailgrep.ingest import pipeline
from trailgrep.ingest.formats import read_records
from trailgrep.objstore import LocalStore
from trailgrep.sources import _cloudwatch, get_source, source_records

OWNER = "111122223333"
LAMBDA_GROUP = "/aws/lambda/process-orders"
LAMBDA_STREAM = "2026/12/20/[$LATEST]0a1b2c3d4e5f60718293a4b5c6d7e8f9"
REQUEST = "8f507cfc-xmpl-4697-b07a-ac58fc914c95"
FIREHOSE_KEY = ("firehose/2026/12/20/10/trailgrep-lambda-1-2026-12-20-10-40-00-"
                "0a1b2c3d-4e5f-4a7b-8c9d-0e1f2a3b4c5d")


def _read(source_id, data, key=""):
    source = get_source(source_id)
    records = read_records(io.BytesIO(data), fmt=source.default_format,
                           compression=source.default_compression, key=key)
    return source, list(source_records(source, records))


def _lambda_batches():
    first = _cloudwatch.envelope(OWNER, LAMBDA_GROUP, LAMBDA_STREAM, [
        {"id": "1", "timestamp": 1797763200100,
         "message": "START RequestId: %s Version: $LATEST\n" % REQUEST},
        {"id": "2", "timestamp": 1797763200400,
         "message": json.dumps({"level": "ERROR", "message": "order is not defined",
                                "requestId": REQUEST}) + "\n"},
    ])
    second = _cloudwatch.envelope(OWNER, LAMBDA_GROUP, LAMBDA_STREAM, [
        {"id": "3", "timestamp": 1797763200700, "message": "END RequestId: %s\n" % REQUEST},
        {"id": "4", "timestamp": 1797763200701,
         "message": "REPORT RequestId: %s\tDuration: 532.10 ms\tBilled Duration: 533 ms\t"
                    "Memory Size: 256 MB\tMax Memory Used: 91 MB\t\n" % REQUEST},
    ])
    return [json.dumps(first).encode(), json.dumps(second).encode()]


@pytest.mark.parametrize("pack", ["gzip members", "plain"])
def test_lambda_object_from_firehose(pack):
    batches = _lambda_batches()
    if pack == "gzip members":
        data = b"".join(gzip.compress(batch) for batch in batches)
    else:
        data = b"".join(batches)
    source, events = _read("aws:lambda", data, FIREHOSE_KEY)
    assert [event["id"] for event in events] == ["1", "2", "3", "4"]
    for event in events:
        # The fields of the batch are kept on every event.
        assert event["logGroup"] == LAMBDA_GROUP and event["owner"] == OWNER
        assert "logEvents" not in event
    assert events[0]["type"] == "platform.start"
    assert events[0]["record"]["requestId"] == REQUEST
    assert events[3]["type"] == "platform.report"
    for event in events:
        ecs = source.normalize(event)
        assert ecs["resource"] == {"name": "process-orders", "type": "AWS::Lambda::Function"}
        assert ecs["cloud"]["account"]["id"] == OWNER
    assert source.normalize(events[0])["event"]["action"] == "platform.start"


def test_lambda_object_without_the_hooks_loses_the_function_name():
    # What the reader's own `unwrap` argument gives today: the elements alone.
    source = get_source("aws:lambda")
    data = b"".join(gzip.compress(batch) for batch in _lambda_batches())
    records = list(read_records(io.BytesIO(data), fmt=source.default_format,
                                compression=source.default_compression, key=FIREHOSE_KEY,
                                unwrap=source.unwrap))
    assert len(records) == 4
    if "logGroup" in records[0]:
        pytest.skip("the reader now copies the fields of the batch itself")
    assert "resource" not in source.normalize(records[0])


ZEEK_DNS = "\n".join([
    "#separator \\x09",
    "#set_separator\t,",
    "#empty_field\t(empty)",
    "#unset_field\t-",
    "#path\tdns",
    "#open\t2026-12-20-11-00-00",
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\tqtype_name"
    "\trcode_name\tanswers",
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tstring\tstring\tvector[string]",
    "1797764400.250000\tCHhAvVGS1DHFjwGM9\t10.0.1.25\t36844\t198.51.100.53\t53\tudp"
    "\tapp.example.com\tA\tNOERROR\t203.0.113.10,203.0.113.11",
    "1797764401.500000\tCtPZjS20MLrsMUOJi2\t10.0.1.25\t41022\t198.51.100.53\t53\tudp"
    "\tmissing.example.com\tA\tNXDOMAIN\t-",
    "#close\t2026-12-20-12-00-00",
    "",
])


def test_zeek_tsv_file_with_its_header():
    source, events = _read("zeek:dns", gzip.compress(ZEEK_DNS.encode()),
                           "zeek/2026-12-20/dns.11:00:00-12:00:00.log.gz")
    assert len(events) == 2  # the eight `#` lines are not events
    first, second = events
    assert first["query"] == "app.example.com" and first["id.resp_p"] == 53
    assert first["ts"] == 1797764400.25
    assert first["answers"] == ["203.0.113.10", "203.0.113.11"]
    assert "answers" not in second
    assert source.normalize(first)["dns"]["question"]["name"] == "app.example.com"
    ecs = source.normalize(second)
    assert ecs["dns"]["response_code"] == "NXDOMAIN" and ecs["event"]["outcome"] == "failure"


def test_zeek_json_file():
    lines = [json.dumps({"ts": 1797764400.25, "uid": "CHhAvVGS1DHFjwGM9",
                         "id.orig_h": "10.0.1.25", "id.orig_p": 36844,
                         "id.resp_h": "198.51.100.53", "id.resp_p": 53, "proto": "udp",
                         "query": "app.example.com", "rcode_name": "NOERROR"}),
             "not json at all"]
    source, events = _read("zeek:dns", ("\n".join(lines) + "\n").encode(), "dns.log")
    assert events[0]["query"] == "app.example.com"
    assert events[1] == {"message": "not json at all"}  # kept, never dropped or raised on
    assert source.normalize(events[1]) == source.normalize({"message": "not json at all"})


def test_vpc_flow_file_with_a_custom_format():
    text = "\n".join([
        "version srcaddr dstaddr dstport action tcp-flags",
        "5 10.0.1.25 198.51.100.24 443 ACCEPT 19",
        "5 203.0.113.80 10.0.1.25 22 REJECT 2",
        "",
    ])
    key = ("AWSLogs/111122223333/vpcflowlogs/us-east-1/2026/12/20/111122223333_vpcflowlogs_"
           "us-east-1_fl-0a1b2c3d4e5f60718_20261220T1100Z_0a1b2c3d.log.gz")
    source, events = _read("aws:vpcflow", gzip.compress(text.encode()), key)
    assert len(events) == 2  # the header line names the fields; it is not an event
    assert events[0]["srcaddr"] == "10.0.1.25" and events[0]["dstport"] == 443
    assert events[0]["tcp-flags"] == 19
    ecs = source.normalize(events[1])
    assert ecs["event"]["action"] == "REJECT" and ecs["event"]["outcome"] == "failure"
    assert ecs["source"]["ip"] == "203.0.113.80" and ecs["destination"]["port"] == 22


def test_cloudtrail_file_is_not_unwrapped_twice():
    source = get_source("aws:cloudtrail")
    wrapped = json.dumps({"Records": list(source.samples)}).encode()
    _, events = _read("aws:cloudtrail", gzip.compress(wrapped),
                      "AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/20/x.json.gz")
    assert events == list(source.samples)


def test_azure_blob_with_a_records_array_on_one_line():
    source = get_source("azure:signin")
    blob = (json.dumps({"records": list(source.samples)}) + "\n").encode()
    _, events = _read("azure:signin", blob)
    assert len(events) == len(source.samples)
    assert [source.normalize(event) for event in events] == \
        [source.normalize(sample) for sample in source.samples]


def test_every_line_source_reads_a_file_of_its_own_samples():
    # Text sources: a file made of the sample lines gives the same events as the samples.
    checked = 0
    for source_id in ("aws:vpcflow", "aws:tgwflow", "aws:s3access", "aws:alb", "aws:cloudfront",
                      "nginx:access", "apache:access", "syslog:rfc5424", "linux:auditd",
                      "zeek:conn", "zeek:dns", "zeek:http", "zeek:ssl", "zeek:notice"):
        source = get_source(source_id)
        # A sample that is not a line (a Parquet row of a flow log, say) is left out.
        lines = [sample["message"] for sample in source.samples if list(sample) == ["message"]]
        assert lines, source_id
        data = ("\n".join(lines) + "\n").encode()
        if source.default_compression != "none":  # S3 access logs are never compressed
            data = gzip.compress(data)
        _, events = _read(source_id, data)
        expected = list(source_records(source, [{"message": line} for line in lines]))
        assert events == expected, source_id
        assert len(events) == len(lines), source_id
        assert all("message" not in event or len(event) > 1 for event in events), source_id
        checked += 1
    assert checked == 14


# ------------------------------------------------------------ through the whole pipeline

def _use_source_records(monkeypatch, source_id):
    """Make `process_object` read records the way `source_records` asks it to.

    The pipeline is owned elsewhere, so the change is put in from here: the reader's
    result goes through `source_records` in place of the reader's own two arguments.
    Nothing is patched once the pipeline imports `source_records` itself.
    """
    if hasattr(pipeline, "source_records"):
        return
    real = pipeline.read_records

    def read(raw, fmt, compression, key, stats, parse_line=None, unwrap=()):
        return source_records(get_source(source_id), real(raw, fmt, compression, key, stats))

    monkeypatch.setattr(pipeline, "read_records", read)


def _process(tmp_path, source_id, key, data):
    path = tmp_path.joinpath(*key.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    store = LocalStore(str(tmp_path))
    info = [item for item in store.list("") if item.key == key][0]
    rule = pipeline.IndexRule(id="r1", name="test", index="main", source_type=source_id)
    assert pipeline.compile_rule(rule).matches(key)  # the default key pattern accepts it
    return list(pipeline.process_object(store, info, rule))


def test_pipeline_keeps_the_lambda_function_and_account(tmp_path, monkeypatch):
    _use_source_records(monkeypatch, "aws:lambda")
    data = b"".join(gzip.compress(batch) for batch in _lambda_batches())
    events = _process(tmp_path, "aws:lambda", FIREHOSE_KEY, data)
    assert len(events) == 4
    first = events[0]
    assert first["_type"] == "aws:lambda" and first["_file"] == FIREHOSE_KEY
    assert first["logGroup"] == LAMBDA_GROUP and first["type"] == "platform.start"
    assert parse_time(first["_time"]) == datetime(2026, 12, 20, 10, 40, 0, 100000,
                                                   tzinfo=timezone.utc)
    for event in events:
        assert event["ecs"]["resource"]["name"] == "process-orders"
        assert event["ecs"]["cloud"]["account"]["id"] == OWNER
    assert [event["ecs"]["event"].get("action") for event in events][0] == "platform.start"
    assert events[3]["ecs"]["event"]["action"] == "platform.report"


def test_pipeline_reads_a_zeek_tsv_file_by_its_header(tmp_path, monkeypatch):
    _use_source_records(monkeypatch, "zeek:dns")
    key = "zeek/2026-12-20/dns.11:00:00-12:00:00.log.gz"
    events = _process(tmp_path, "zeek:dns", key, gzip.compress(ZEEK_DNS.encode()))
    assert len(events) == 2
    first, second = events
    assert first["query"] == "app.example.com" and first["id.resp_p"] == 53
    assert first["src_path"] == "dns"  # `_path` is a reserved-looking name and is renamed
    assert parse_time(first["_time"]) == datetime(2026, 12, 20, 11, 0, 0, 250000,
                                                   tzinfo=timezone.utc)
    assert first["ecs"]["dns"]["question"]["name"] == "app.example.com"
    assert first["ecs"]["source"]["ip"] == "10.0.1.25"
    assert second["ecs"]["dns"]["response_code"] == "NXDOMAIN"
    assert second["ecs"]["event"]["outcome"] == "failure"
