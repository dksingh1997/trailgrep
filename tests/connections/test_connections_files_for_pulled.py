"""A source type that is pulled from an API also accepts a bucket connection, when its
records can be read from files.

The pull collectors hand the vendor's records on unchanged, as gzip files of JSON lines
that an index rule of the source type reads. So a file of the same records that someone
else wrote (an open-source collector, an export job) is read by the same parser. The
capability is derived from the source type (`trailgrep.sources.reads_files`), not
listed per type; a type whose records cannot come from files is refused and told why.
"""

import dataclasses
import gzip
import json
import os
import re
from datetime import datetime

import pytest

from connections_flows import error_of, guided
from trailgrep.collect import COLLECTORS
from trailgrep.connections import recipes
from trailgrep.connections.catalog import default_index, methods_of
from trailgrep.sources import get_source, list_sources, reads_files

PUBLIC = "https://trailgrep.example.com"
RESERVED = ("_time", "_type", "_id", "_file", "_ingest_time")
DATE = re.compile(
    r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?\Z")

#: Pulled source types that never declared files and accept them now.
GAINED = sorted(source.id for source in list_sources()
                if "s3" not in source.connection and reads_files(source))
#: The only source types a bucket connection is refused for.
REFUSED = sorted(source.id for source in list_sources() if not reads_files(source))


def write_lines(bucket, key, records, extra=None):
    """One gzip file of JSON lines in a bucket folder, the way a collector writes it."""
    path = os.path.join(str(bucket), key)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with gzip.open(path, "wb") as handle:
        for record in records:
            handle.write(json.dumps(dict(record, **(extra or {}))).encode("utf-8") + b"\n")
    return key


def folder_of(source_id):
    return "exports/%s/" % (source_id.replace(":", "_"),)


def draft_for(source_id, bucket, **more):
    body = {"source_type": source_id, "method": "s3", "name": "Files of " + source_id,
            "storage_account": {"type": "local", "path": str(bucket)},
            "prefix": folder_of(source_id)}
    body.update(more)
    return body


def dig(record, path):
    for part in path.split("."):
        if not isinstance(record, dict) or part not in record:
            return None
        record = record[part]
    return record


def seconds_of(value):
    """The epoch seconds of a vendor's time value, read here without Trailgrep's own
    time parser: a number of seconds, or a date and time with or without a zone."""
    if isinstance(value, (int, float)):
        return float(value)
    date, clock, fraction, zone = DATE.match(value.strip()).groups()
    zone = "+00:00" if zone in (None, "Z") else zone[:3] + ":" + zone[-2:]
    fraction = ((fraction or ".") + "000000")[:7]
    return datetime.fromisoformat("%sT%s%s%s" % (date, clock, fraction, zone)).timestamp()


def alike(stored, sent):
    """Whether an event the engine gives back is the record that was sent. The engine
    keeps a string that is a date as an instant and answers in its own notation, so two
    dates are compared as instants; a year it cannot hold comes back as another one."""
    if isinstance(sent, dict):
        return (isinstance(stored, dict) and set(stored) == set(sent)
                and all(alike(stored[name], sent[name]) for name in sent))
    if isinstance(sent, list):
        return (isinstance(stored, list) and len(stored) == len(sent)
                and all(alike(one, other) for one, other in zip(stored, sent)))
    if isinstance(sent, str) and stored != sent and DATE.match(sent):
        return not "1678" <= sent[:4] <= "2261" or abs(
            seconds_of(stored) - seconds_of(sent)) < 0.001
    return stored == sent


def vendor_time(source, record):
    """The time the vendor put on a record: the first of the source type's time fields
    that the record has."""
    found = [dig(record, path) for path in source.timestamp_paths]
    return seconds_of([value for value in found if value is not None][0])


def test_which_source_types_gained_files_is_derived_from_the_source_type():
    assert len(GAINED) >= 5
    for source_id in GAINED:
        source = get_source(source_id)
        # Pulled, JSON records one by one, and no parser of lines or wrapper to undo.
        assert "pull" in source.connection and source_id in COLLECTORS, source_id
        assert source.default_format in ("jsonl", "json_concat", "json_array"), source_id
        assert source.parse_line is None and source.line_parser is None, source_id
        assert not source.unwrap and source.files_instead is None, source_id
        assert source.samples, source_id
        # Pull stays the first way to connect; files come after what the type declares.
        declared = [name for name in ("pull", "push") if name in source.connection]
        assert [name for name in methods_of(source) if name != "stream"] == declared + [
            "s3"], source_id
    # A type that declares files is not changed by the derivation.
    for source in list_sources():
        if "s3" in source.connection:
            assert [name for name in methods_of(source) if name != "stream"] == [
                name for name in ("s3", "pull", "push") if name in source.connection]
    # What is still refused: two types that are only pushed, and two whose vendor
    # writes other records to a bucket.
    assert REFUSED == ["auth0:logs", "crowdstrike:events", "entra:signin", "notion:audit"]


@pytest.mark.parametrize("source_id", GAINED)
def test_files_of_a_pulled_source_type_reach_its_index(source_id, app, api, svc, clock,
                                                       bucket):
    """Every gained source type, over the sample records its own collector is tested
    with: a new file under the connection's prefix is read as that source type."""
    source = get_source(source_id)
    records = list(source.samples)
    checked = api("POST", "/v1/connections/test", draft_for(source_id, bucket))
    assert checked.status == 200 and checked.json_body()["ok"] is True, checked.json_body()
    created = api("POST", "/v1/connections", draft_for(source_id, bucket))
    assert created.status == 201, created.json_body()
    made = created.json_body()
    assert (made["source_type"], made["method"]) == (source_id, "s3")
    assert made["index"] == default_index(source_id) and made["collect_rule_id"] is None

    key = write_lines(bucket, folder_of(source_id) + "2026/12/20/part-0001.json.gz", records)
    write_lines(bucket, "exports/elsewhere/part-0001.json.gz", [{"message": "not ours"}])
    for _ in range(2):
        svc.tick(clock.advance(120))

    events = app.engine.events(made["index"])
    assert len(events) == len(records)
    assert len({event["_id"] for event in events}) == len(events)
    for event, record in zip(events, records):
        assert event["_type"] == source_id and event["_file"] == key and event["_id"]
        assert set(RESERVED) <= set(event)
        # The time is the vendor's, not the arrival's.
        assert abs(seconds_of(event["_time"]) - vendor_time(source, record)) < 0.002, event
        # The record is kept as it was sent, and normalized as the pull normalizes it.
        assert alike({name: value for name, value in event.items()
                      if name not in RESERVED and name != "ecs"}, record), event
        assert alike(event["ecs"], source.normalize(record)), event
        assert source.normalize(record) != source.normalize({})
    # Nothing in them reads as wrong data: the connection is healthy, not a warning.
    health = api("GET", "/v1/connections/%s/health" % made["id"]).json_body()
    quality = health["quality"]
    assert quality["checked_1h"] == len(records) and quality["problems"] == []
    assert (quality["time_fallbacks_1h"], quality["empty_ecs_1h"],
            quality["wrapped_json_1h"], quality["failed_objects_24h"]) == (0, 0, 0, 0)
    assert health["status"] == "healthy", health
    found = app.query(None, '_type="%s" | stats count()' % (source_id,))
    assert found.rows == [[len(records)]]


def test_okta_files_written_by_a_collector_are_read_through_the_recipe(app, api, svc, clock,
                                                                       bucket):
    """The Grove recipe of Okta ends at a bucket connection. Its body is sent as the
    recipe gives it, over files the way Grove is documented to write them: gzip JSON
    lines in folders under the connector's name, each record with one object added."""
    grove = [entry for entry in recipes.recipes_for("okta:system", PUBLIC)
             if entry["id"] == "grove"][0]
    assert grove["available"] and grove["recommended"] and grove["lands_on"] == "s3"
    step = [text for text in grove["steps"] if "\"method\": \"s3\"" in text][0]
    body = json.loads(re.search(r"\{.*?\}", step).group(0))
    assert body == {"source_type": "okta:system", "method": "s3",
                    "prefix": "logs/okta_system_log/"}

    okta = get_source("okta:system")
    added = {"_grove": {"connector": "okta_system_log", "identity": "example"}}
    old = write_lines(bucket, "logs/okta_system_log/example/2026/12/19/a.json.gz",
                      okta.samples[:2], added)
    body.update(name="Okta by Grove", backfill=True,
                storage_account={"type": "local", "path": str(bucket)})
    created = api("POST", "/v1/connections", body)
    assert created.status == 201, created.json_body()
    made = created.json_body()
    assert made["index"] == "okta-system" and made["backfill"]["estimate"]["objects"] == 1
    svc.tick(clock.advance(10))                    # the backfill of what was there
    new = write_lines(bucket, "logs/okta_system_log/example/2026/12/20/b.json.gz",
                      okta.samples[2:], added)
    for _ in range(2):
        svc.tick(clock.advance(120))               # and the file that arrived after

    events = app.engine.events("okta-system")
    assert sorted(event["_file"] for event in events) == [old, old, new]
    for event, record in zip(sorted(events, key=lambda found: found["_file"]),
                             okta.samples):
        assert event["_type"] == "okta:system" and event["_time"] == record["published"]
        assert event["ecs"] == okta.normalize(record)
        assert event["ecs"]["event"]["action"] == record["eventType"]
        # The collector's own field stays, under a name that is not a reserved one.
        assert event["src_grove"] == added["_grove"]
    by_user = app.query(None, '_type="okta:system" ecs.user.name=* | stats count()')
    assert by_user.rows == [[3]]


def test_a_file_that_is_not_gzipped_is_read_too(app, api, svc, clock, bucket):
    source = get_source("duo:auth")
    created = api("POST", "/v1/connections", draft_for("duo:auth", bucket))
    assert created.status == 201, created.json_body()
    path = os.path.join(str(bucket), folder_of("duo:auth"), "part-0001.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        for record in source.samples:
            handle.write(json.dumps(record) + "\n")
    for _ in range(2):
        svc.tick(clock.advance(120))
    events = app.engine.events(default_index("duo:auth"))
    assert [event["_type"] for event in events] == ["duo:auth"] * len(source.samples)
    assert all(alike(event["ecs"], source.normalize(record))
               for event, record in zip(events, source.samples))


def test_the_catalog_offers_files_after_the_api(api):
    entry = api("GET", "/v1/sources/okta:system").json_body()
    assert entry["connection"] == ["pull", "s3"] and entry["setup_minutes"] == 5
    assert [block["method"] for block in entry["methods"]] == ["pull", "s3"]
    files = guided(entry, "s3")
    assert files["request"]["source_type"] == "okta:system"
    assert files["request"]["method"] == "s3"
    # The steps say who writes the files, since Okta does not.
    assert "Run a collector that reads the Okta API" in files["prepare"][0]
    assert "/v1/sources/okta:system/recipes" in files["prepare"][0]
    assert "every file under it is read as this source type" in files["prepare"][1]
    # With no method the draft is still the API pull.
    plain = api("POST", "/v1/connections/test", {"source_type": "okta:system"}).json_body()
    assert plain["method"] == "pull"


@pytest.mark.parametrize("source_id, other", [
    ("crowdstrike:events", "crowdstrike:fdr"), ("entra:signin", "azure:signin")])
def test_a_type_whose_bucket_files_are_other_records_is_refused_and_told_which(
        source_id, other, api, bucket):
    """The vendor does write files to a bucket, with other field names: reading them as
    this source type would index events that no rule of it matches."""
    source = get_source(source_id)
    assert source.files_instead == other and get_source(other) is not None
    assert "s3" in methods_of(get_source(other)) and "s3" not in methods_of(source)
    write_lines(bucket, folder_of(source_id) + "part-0001.json.gz", source.samples)
    for route in ("/v1/connections/test", "/v1/connections"):
        refused = error_of(api("POST", route, draft_for(source_id, bucket)))
        assert refused["field"] == "method" and refused["allowed"] == ["pull"]
        assert refused["use"]["method"] == "pull"
        assert ("%s cannot be connected by `s3`" % (source.title,)) in refused["message"]
        assert ("are not these records: they are %s, the source type %s"
                % (get_source(other).title, other)) in refused["message"]
        assert ("\"source_type\": \"%s\" with \"method\": \"s3\"" % (other,)
                ) in refused["message"]
    assert api("GET", "/v1/connections").json_body()["items"] == []
    # The type it names does take the bucket.
    assert error_of(api("POST", "/v1/connections/test", {
        "source_type": other, "method": "s3"}))["field"] != "method"


@pytest.mark.parametrize("source_id", ["auth0:logs", "notion:audit"])
def test_a_type_that_is_only_pushed_is_refused_as_before(source_id, api, bucket):
    source = get_source(source_id)
    assert not reads_files(source)
    refused = error_of(api("POST", "/v1/connections", draft_for(source_id, bucket)))
    assert refused["field"] == "method" and "s3" not in refused["allowed"]
    assert "is not delivered as files, so there is no bucket to read" in refused["message"]


def test_what_decides_whether_a_pulled_type_reads_files():
    """The rule itself, on made-up source types: no list of ids is involved."""
    okta = get_source("okta:system")
    made = lambda **changes: dataclasses.replace(okta, id="example:made", **changes)  # noqa
    assert reads_files(made())
    assert reads_files(made(connection=("pull", "push")))
    assert reads_files(made(default_format="json_array"))
    assert reads_files(made(connection=("s3",), default_format="text"))   # declared
    assert not reads_files(made(connection=("push",)))                 # nothing pulled
    assert not reads_files(made(default_format="text"))                # not JSON records
    assert not reads_files(made(default_format="csv"))
    assert not reads_files(made(line_parser=lambda line: {}))          # lines need a parser
    assert not reads_files(made(parse_line=lambda line: {}))
    assert not reads_files(made(unwrap="Records"))                     # a wrapper to undo
    assert not reads_files(made(files_instead="azure:signin"))         # other records


def test_the_numbers_on_the_collectors_page_are_the_ones_of_the_code():
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(root, recipes.DOCS_PAGE), encoding="utf-8") as handle:
        page = " ".join(handle.read().split())
    built_in = [row["source_type"] for row in recipes.coverage()
                if row["kind"] == "built_in"]
    with_files = [source_id for source_id in built_in if source_id in GAINED]
    assert "This holds for %d source types." % (len(GAINED),) in page
    assert ("The %d source types that are recommended to use the built-in collector"
            % (len(built_in),)) in page
    assert "%d of them accept a bucket connection all the same." % (len(with_files),) in page
    assert sorted(set(built_in) - set(with_files)) == ["crowdstrike:events", "entra:signin"]
    assert "The other two refuse a bucket connection" in page
    # The refusal quoted on the page is the one the API gives.
    from trailgrep.connections.drafts import _wrong_method
    crowdstrike = get_source("crowdstrike:events")
    said = _wrong_method(crowdstrike, "s3", methods_of(crowdstrike)).to_dict()["error"]
    assert said["message"] in page
