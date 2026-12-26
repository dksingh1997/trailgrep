"""Several bucket sources at once, as on the first day of a deployment.

Every source type keeps to its own files and its own index, a bad record costs only
itself, a second look at the bucket adds nothing, an old file waits for a backfill, a
folder that disappears is an error and not silence, and a collector recipe that writes
files creates a connection that reads those files.
"""

import gzip
import json
import os
import re
import shutil
import time

import pytest

from trailgrep.connections import recipes
from trailgrep.sources import get_source

ACCOUNT = "111122223333"
PUBLIC = "https://trailgrep.example.com"

# source type, prefix, the key one delivery has, whether the file is gzip
FILES = [
    ("aws:cloudtrail", "trail/",
     "trail/AWSLogs/%s/CloudTrail/us-east-1/2026/12/20/%s_CloudTrail_us-east-1_a.json.gz"
     % (ACCOUNT, ACCOUNT), True),
    ("k8s:audit", "k8s/", "k8s/audit-1.log", False),
    ("nginx:access", "nginx/", "nginx/access.log", False),
    ("zeek:dns", "zeek/", "zeek/2026-12-20/dns.11:00:00-12:00:00.log.gz", True),
    ("github:audit", "github/", "github/2026/12/20/11/05/delivery.json.gz", True),
]


def put(bucket, key, text, gz=False, modified=None):
    path = os.path.join(str(bucket), key)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with (gzip.open(path, "wb") if gz else open(path, "wb")) as handle:
        handle.write(text.encode("utf-8"))
    if modified is not None:
        os.utime(path, (modified, modified))
    return key


def body_of(source_id):
    """The reference samples of a source type as the text of one delivered file."""
    samples = get_source(source_id).samples
    if source_id == "aws:cloudtrail":
        return json.dumps({"Records": list(samples)})
    if all(list(sample) == ["message"] for sample in samples):
        return "\n".join(sample["message"] for sample in samples) + "\n"
    if get_source(source_id).default_format == "csv":
        columns = list(samples[0])
        return "\n".join([",".join(columns)] + [
            ",".join(str(sample[column]) for column in columns) for sample in samples]) + "\n"
    return "\n".join(json.dumps(sample) for sample in samples) + "\n"


def connect(api, bucket, source_id, prefix, **more):
    draft = {"source_type": source_id, "method": "s3", "name": source_id, "prefix": prefix,
             "storage_account": {"type": "local", "path": str(bucket)}}
    draft.update(more)
    created = api("POST", "/v1/connections", draft)
    assert created.status == 201, created.json_body()
    return created.json_body()


def health(api, connection):
    return api("GET", "/v1/connections/%s/health" % connection["id"]).json_body()


def run(svc, clock, times=2):
    for _ in range(times):
        svc.tick(clock.advance(70))


def test_five_source_types_in_one_bucket_reach_their_own_indexes(api, svc, app, clock,
                                                               engine, bucket):
    made = {source_id: connect(api, bucket, source_id, prefix)
            for source_id, prefix, _key, _gz in FILES}
    assert len({connection["index"] for connection in made.values()}) == len(FILES)
    for source_id, _prefix, key, gz in FILES:
        put(bucket, key, body_of(source_id), gz=gz)
    run(svc, clock)
    for source_id, connection in made.items():
        events = engine.events(connection["index"])
        assert len(events) == len(get_source(source_id).samples), source_id
        assert {event["_type"] for event in events} == {source_id}
        for event in events:
            assert event["_time"] and event["_id"] and event["_file"], source_id
            assert event["ecs"]["event"]["provider"], source_id
        assert len({event["_id"] for event in events}) == len(events), source_id
        assert health(api, connection)["status"] == "healthy", source_id
        metered = [entry for entry in app.usage_log
                   if entry.get("connection_id") == connection["id"]]
        assert sum(entry["amount"] for entry in metered
                   if entry["metric"] == "events_ingested") == len(events), source_id
        assert sum(entry["amount"] for entry in metered
                   if entry["metric"] == "bytes_ingested") > 0, source_id


def test_a_bad_record_costs_only_itself_and_a_second_look_adds_nothing(api, svc, clock,
                                                                     engine, bucket):
    connection = connect(api, bucket, "k8s:audit", "k8s/")
    good = [json.dumps(sample) for sample in get_source("k8s:audit").samples[:3]]
    put(bucket, "k8s/mixed.log", "\n".join([
        good[0], "{this is not json", "[1, 2, 3]", "", good[1], '"only a string"',
        good[2]]) + "\n")
    run(svc, clock)
    events = engine.events(connection["index"])
    assert len(events) == 3
    listed = api("GET", "/v1/connections/%s/rejects" % connection["id"]).json_body()
    assert len(listed["items"]) == 3
    assert {item["object"] for item in listed["items"]} == {"k8s/mixed.log"}
    seen = api("GET", "/v1/connections/%s" % connection["id"]).json_body()
    assert seen["rejects"]["count_24h"] == 3
    # The same file, listed again and again, is read once.
    run(svc, clock, times=5)
    again = engine.events(connection["index"])
    assert sorted(event["_id"] for event in again) == sorted(event["_id"] for event in events)


def test_an_old_file_waits_for_a_backfill_and_is_then_read_once(api, svc, clock, engine,
                                                               bucket):
    connection = connect(api, bucket, "k8s:audit", "k8s/")
    samples = get_source("k8s:audit").samples
    text = "\n".join(json.dumps(sample) for sample in samples) + "\n"
    put(bucket, "k8s/new.log", text)
    run(svc, clock)
    assert len(engine.events(connection["index"])) == len(samples)
    # A file copied in with the date it had elsewhere is older than the connection, so
    # the live reader leaves it alone.
    put(bucket, "k8s/copied.log", text, modified=time.time() - 7200)
    run(svc, clock)
    assert len(engine.events(connection["index"])) == len(samples)
    started = api("POST", "/v1/backfills", {"connection_id": connection["id"]})
    assert started.status in (200, 201, 202), started.json_body()
    run(svc, clock)
    events = engine.events(connection["index"])
    # The backfill reads the old file and does not read the finished one again.
    assert len(events) == 2 * len(samples)
    assert len({event["_id"] for event in events}) == 2 * len(samples)
    assert {event["_file"] for event in events} == {"k8s/new.log", "k8s/copied.log"}


def test_a_folder_that_disappears_is_an_error_not_silence(api, svc, app, clock, engine,
                                                         tmp_path):
    folder = tmp_path / "mounted"
    (folder / "nginx").mkdir(parents=True)
    connection = connect(api, folder, "nginx:access", "nginx/")
    run(svc, clock)
    assert health(api, connection)["status"] == "waiting"
    shutil.rmtree(str(folder))
    run(svc, clock, times=3)
    found = health(api, connection)
    assert found["status"] == "failing", found
    assert "There is no folder at %s" % (folder,) in found["reason"]
    assert found["errors"]["last_error"]["kind"] == "config"
    assert any(str(folder) in line for line in app.logs)
    # The folder comes back with a file: the connection reads it and is healthy again.
    put(folder, "nginx/access.log", body_of("nginx:access"))
    clock.advance(1800)                      # past the wait that follows repeated errors
    run(svc, clock, times=3)
    assert len(engine.events(connection["index"])) == len(get_source("nginx:access").samples)
    assert health(api, connection)["status"] == "healthy"


def test_a_waiting_connection_says_when_new_files_are_skipped_for_their_names(
        api, svc, clock, engine, bucket):
    connection = connect(api, bucket, "github:audit", "logs/")
    run(svc, clock)
    assert "skipped" not in health(api, connection)["reason"]
    # Not the year/month/day/hour/minute folders of GitHub's own delivery.
    odd = put(bucket, "logs/export/2026-12-20.json.gz", body_of("github:audit"), gz=True)
    run(svc, clock)
    found = health(api, connection)
    assert found["status"] == "waiting" and engine.events(connection["index"]) == []
    assert odd in found["reason"] and "`key_regex`" in found["reason"]
    # A file with the expected name is read, and the connection stops waiting.
    put(bucket, "logs/2026/12/20/11/05/delivery.json.gz", body_of("github:audit"), gz=True)
    run(svc, clock)
    assert len(engine.events(connection["index"])) == len(get_source("github:audit").samples)
    assert health(api, connection)["status"] == "healthy"


# -- recipes that write files -------------------------------------------------------------


def bucket_request(recipe):
    """The request body the recipe's own step tells the reader to send."""
    steps = [step for step in recipe["steps"] if "\"method\": \"s3\"" in step]
    assert len(steps) == 1, recipe["id"]
    return json.loads(re.search(r"with (\{.*?\}) and the storage account", steps[0]).group(1))


def written_key(recipe, request):
    """A key as the tool of a recipe names it. The folders Grove puts between the
    connector and the file are an example; what matters is that they are not the
    year/month/day/hour/minute folders of GitHub's own delivery."""
    if recipe["id"] == "grove":
        return request["prefix"] + "example-org/2026/12/20/all-115900.0.json.gz"
    if recipe["id"] == "vector_bucket":
        return request["prefix"] + "date=2026-12-20/1797768000-0f8fad5b.log.gz"
    assert recipe["id"] == "rclone", recipe["id"]
    name = re.search(r"--include \"([^\"]+)\"", recipe["text"]).group(1)
    return request["prefix"] + "2026-12-20/" + name.replace("*", "11:00:00-12:00:00")


def file_recipes():
    found = []
    for source in sorted(recipes.coverage(), key=lambda row: row["source_type"]):
        for recipe in recipes.recipes_for(source["source_type"], PUBLIC):
            if recipe["id"] in ("grove", "vector_bucket", "rclone") and recipe["available"]:
                found.append((source["source_type"], recipe["id"]))
    return found


def test_there_are_file_recipes_of_every_tool_to_check():
    assert {"grove", "vector_bucket", "rclone"} == {ident for _source, ident in file_recipes()}
    assert ("github:audit", "grove") in file_recipes()


@pytest.mark.parametrize("source_id,ident", file_recipes())
def test_a_connection_made_as_the_recipe_says_reads_the_files_of_its_tool(
        source_id, ident, api, svc, clock, engine, bucket):
    recipe = [found for found in recipes.recipes_for(source_id, PUBLIC)
              if found["id"] == ident][0]
    request = bucket_request(recipe)
    assert request["source_type"] == source_id and request["method"] == "s3"
    connection = connect(api, bucket, source_id, request["prefix"],
                         **{name: value for name, value in request.items()
                            if name not in ("source_type", "method", "prefix")})
    key = written_key(recipe, request)
    put(bucket, key, body_of(source_id), gz=key.endswith(".gz"))
    run(svc, clock)
    events = engine.events(connection["index"])
    assert len(events) == len(get_source(source_id).samples), (key, health(api, connection))
    assert {event["_type"] for event in events} == {source_id}


def test_grove_names_a_key_pattern_only_where_the_source_type_has_its_own():
    github = [found for found in recipes.recipes_for("github:audit", PUBLIC)
              if found["id"] == "grove"][0]
    assert bucket_request(github)["key_regex"] == recipes.GROVE_KEY_REGEX
    assert any("Keep `key_regex`" in step for step in github["steps"])
    okta = [found for found in recipes.recipes_for("okta:system", PUBLIC)
            if found["id"] == "grove"][0]
    assert "key_regex" not in bucket_request(okta)
