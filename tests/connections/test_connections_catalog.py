"""The catalog, AWS account linking, discover and preview: what the setup pages show
before anything is saved."""

import gzip
import json
import os
import re
from urllib.parse import parse_qs, unquote, urlsplit

from connections_conftest import ACCOUNT, trail_records, write_trail
from trailgrep.connections import awslink
from trailgrep.sources import list_sources

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SERVICE_ROLE = "arn:aws:iam::111122223333:role/trailgrep-service"
TEMPLATE_URL = "https://trailgrep-templates.s3.amazonaws.com/trailgrep-log-access.yaml"


def _write(path, text):
    os.makedirs(os.path.dirname(str(path)), exist_ok=True)
    with open(str(path), "w") as handle:
        handle.write(text)


def test_the_catalog_says_what_each_source_needs(api, svc, tmp_path):
    rules = tmp_path / "rules"
    _write(rules / "okta" / "sign-in.yaml",
           "id: okta.sign-in\nquery: |\n  _type=okta:system eventType=user.session.start\n"
           "investigation:\n  - \"_type=github:audit actor=x\"\n")
    _write(rules / "okta" / "two-types.yaml",
           "id: two\nquery: \"_type:(okta:system github:audit) | stats count()\"\n")
    _write(rules / "okta" / "any-okta.yml",
           "id: any\nquery: |\n  _type=okta:* outcome.result=FAILURE\n  | stats count() by actor\n")
    _write(rules / "okta" / "pack.yaml", "id: okta\nname: Okta pack\n")
    _write(rules / "notes.txt", "_type=okta:system")
    svc.rules_dir = str(rules)

    items = api("GET", "/v1/sources").json_body()["items"]
    assert sorted(item["id"] for item in items) == sorted(s.id for s in list_sources())
    by_id = {item["id"]: item for item in items}
    # Rules: files whose query names the type. A type named elsewhere does not count.
    assert by_id["okta:system"]["rules"] == 3 and by_id["github:audit"]["rules"] == 1
    assert by_id["aws:cloudtrail"]["rules"] == 0
    _write(rules / "aws" / "root.yaml", "id: root\nquery: |\n  _type=aws:cloudtrail\n")
    again = {item["id"]: item for item in api("GET", "/v1/sources").json_body()["items"]}
    assert again["aws:cloudtrail"]["rules"] == 1       # a new rule file is seen at once

    for item in items:
        assert item["name"] and item["vendor"] and item["category"], item["id"]
        assert item["connection"] and set(item["connection"]) <= {"s3", "pull", "push", "stream"}
        assert item["connection"] == [method["method"] for method in item["methods"]]
        assert item["connected"] is False and item["connections"] == []
        assert isinstance(item["setup_minutes"], int) and item["setup_minutes"] > 0
        for method in item["methods"]:
            assert method["permissions"] and all(
                isinstance(line, str) and line for line in method["permissions"]), item["id"]
            assert method["available"] or method["unavailable_reason"], item["id"]
            for field in method["fields"]:
                assert field["name"] and field["label"] and field["hint"], (item["id"], field)
                assert isinstance(field["secret"], bool) and "where" in field

    okta = by_id["okta:system"]
    assert (okta["name"], okta["vendor"], okta["category"]) == (
        "Okta System Log", "Okta", "identity")
    # The API first; files of the same records are read too (reads_files).
    assert okta["connection"] == ["pull", "s3"] and okta["setup_minutes"] == 5
    assert "Read-only Administrator" in okta["permissions"][0]
    fields = {field["name"]: field for field in okta["fields"]}
    assert fields["api_token"]["secret"] is True and fields["api_token"]["required"] is True
    assert fields["api_token"]["where"].startswith(
        "Okta admin console: Security > API > Tokens")
    assert fields["api_token"]["example"] and fields["domain"]["example"] == "example.okta.com"
    assert fields["domain"]["secret"] is False and "example.okta.com" in fields["domain"]["hint"]

    trail = by_id["aws:cloudtrail"]
    assert trail["connection"] == ["s3"] and trail["setup_minutes"] == 10
    assert [field["name"] for field in trail["fields"]] == [
        "bucket", "prefix", "region", "external_id", "role_arn", "queue_url"]
    assert any("s3:GetObject" in line for line in trail["permissions"])
    generated = [field["name"] for field in trail["fields"] if field["generated"]]
    assert generated == ["external_id"]

    custom = by_id["custom:json"]
    assert custom["connection"] == ["s3", "push", "stream"]
    push = [method for method in custom["methods"] if method["method"] == "push"][0]
    assert push["fields"] == [] and push["setup_minutes"] == 3
    stream = [method for method in custom["methods"] if method["method"] == "stream"][0]
    assert [field["name"] for field in stream["fields"] if field["secret"]] == ["password"]

    # Narrowing, and what is connected.
    identity = api("GET", "/v1/sources?category=identity").json_body()["items"]
    assert identity and all(item["category"] == "identity" for item in identity)
    assert [item["id"] for item in api("GET", "/v1/sources?q=OKTA").json_body()["items"]] \
        == ["auth0:logs", "okta:system"]              # by name, id or vendor
    made = api("POST", "/v1/connections", {"source_type": "custom:json", "method": "push",
                                           "name": "App logs"}).json_body()
    entry = [item for item in api("GET", "/v1/sources?q=custom:json").json_body()["items"]
             if item["id"] == "custom:json"][0]
    assert entry["connected"] is True and entry["connections"] == [
        {"id": made["id"], "name": "App logs", "state": "active", "status": "waiting"}]
    assert (entry["connection_id"], entry["status"]) == (made["id"], "waiting")
    assert entry["type"] == "custom:json" and entry["kinds"] == entry["connection"]
    assert (by_id["okta:system"]["connection_id"], by_id["okta:system"]["status"]) == (
        None, None)
    assert api("GET", "/v1/sources").json_body()["total"] == len(items)


def test_the_shipped_rules_are_counted_quickly(api, svc):
    """The real rules folder: a thousand files must not make the first page slow, and
    the count is the number of files whose query names the type."""
    from trailgrep.connections import catalog
    import time
    folder = catalog.default_rules_dir()
    started = time.time()
    counts = {item["id"]: item["rules"]
              for item in api("GET", "/v1/sources").json_body()["items"]}
    assert time.time() - started < 5.0
    expected = 0
    for base, _dirs, names in os.walk(folder):
        for name in names:
            if name.endswith((".yaml", ".yml")):
                with open(os.path.join(base, name), encoding="utf-8") as handle:
                    text = handle.read()
                block = re.search(r"^query: \|\n((?:[ \t]+.*\n|\n)*)", text, re.M)
                if block and re.search(r"(?<!not )(?<![-!\w.])_type\s*[=:]\s*\"?"
                                       r"aws:cloudtrail\b", block.group(1)):
                    expected += 1
    assert counts["aws:cloudtrail"] == expected


def test_linking_an_aws_account_gives_one_set_of_parameters(app, api, svc):
    app.config["service_role_arn"] = SERVICE_ROLE
    app.config["log_access_template_url"] = TEMPLATE_URL
    made = api("POST", "/v1/storage-accounts/link", {
        "bucket": "logs-example", "prefix": "AWSLogs/", "region": "us-east-1",
        "account_id": ACCOUNT,
        "kms_key_arns": ["arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"]})
    assert made.status == 200, made.json_body()
    link = made.json_body()
    parameters = link["parameters"]
    assert parameters == {
        "TrailgrepRoleArn": SERVICE_ROLE, "ExternalId": link["external_id"],
        "LogBucketName": "logs-example", "LogBucketPrefix": "AWSLogs/",
        "KmsKeyArns": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "CreateQueue": "true", "RoleName": link["role_name"]}
    assert re.match(r"^[0-9a-f]{32}$", link["external_id"]) and link["missing"] == []
    assert link["role_arn"] == "arn:aws:iam::%s:role/%s" % (ACCOUNT, link["role_name"])

    # The quick-create link carries every parameter.
    url = urlsplit(link["cloudformation"]["url"])
    assert url.netloc == "console.aws.amazon.com" and url.query == "region=us-east-1"
    assert url.fragment.startswith("/stacks/quickcreate?")
    query = parse_qs(url.fragment.split("?", 1)[1], keep_blank_values=True)
    assert query["templateURL"] == [TEMPLATE_URL] and query["stackName"] == [link["stack_name"]]
    assert {name[len("param_"):]: values[0] for name, values in query.items()
            if name.startswith("param_")} == parameters

    # Terraform names the same values.
    terraform = dict(re.findall(r"^\s+(\w+)\s+= (.+)$", link["terraform"], re.M))
    assert terraform.pop("source") == "\"./deploy/terraform/aws-log-source\""
    assert terraform.pop("value").startswith("module.trailgrep_log_access.")
    assert terraform == {
        "name": json.dumps(parameters["RoleName"]),
        "trailgrep_role_arn": json.dumps(SERVICE_ROLE),
        "external_id": json.dumps(parameters["ExternalId"]),
        "log_bucket_name": "\"logs-example\"", "log_bucket_prefix": "\"AWSLogs/\"",
        "kms_key_arns": "[%s]" % json.dumps(parameters["KmsKeyArns"]),
        "create_queue": "true"}

    # And so do the CLI commands.
    deploy = link["cli"][0]
    assert deploy.startswith("aws cloudformation deploy --region us-east-1 --stack-name %s "
                             % link["stack_name"])
    for name, value in parameters.items():
        assert "%s=%s" % (name, value) in deploy, name
    assert "CAPABILITY_NAMED_IAM" in deploy

    # Sending the external id back keeps it; every rendering follows.
    again = api("POST", "/v1/storage-accounts/link", {
        "bucket": "logs-example", "external_id": link["external_id"],
        "create_queue": False}).json_body()
    assert again["external_id"] == link["external_id"]
    assert again["parameters"]["CreateQueue"] == "false"
    assert "create_queue      = false" in again["terraform"]
    assert "CreateQueue=false" in again["cli"][0]
    assert "param_CreateQueue=false" in again["cloudformation"]["url"]
    other = api("POST", "/v1/storage-accounts/link", {"bucket": "other-example"}).json_body()
    assert other["external_id"] != link["external_id"]      # one per storage account
    assert svc.store.count("storage_accounts") == 0          # nothing was saved


def test_link_parameters_match_the_shipped_templates():
    link = awslink.link_instructions("logs-example", "AWSLogs/", trailgrep_role_arn=SERVICE_ROLE)
    with open(os.path.join(ROOT, "deploy", "cloudformation", "trailgrep-log-access.yaml")) as handle:
        template = handle.read()
    section = template.split("\nParameters:\n", 1)[1].split("\nConditions:\n", 1)[0] \
        if "\nConditions:\n" in template else template.split("\nParameters:\n", 1)[1]
    declared = set(re.findall(r"^  (\w+):\s*$", section, re.M))
    assert set(link["parameters"]) <= declared
    with open(os.path.join(ROOT, "deploy", "terraform", "aws-log-source", "variables.tf")) as handle:
        variables = set(re.findall(r'^variable "(\w+)"', handle.read(), re.M))
    used = set(re.findall(r"^\s+(\w+)\s+= ", link["terraform"], re.M)) - {"source", "value"}
    assert used <= variables


def test_link_says_what_is_missing_and_refuses_bad_input(api, monkeypatch):
    monkeypatch.delenv("TRAILGREP_SERVICE_ROLE_ARN", raising=False)
    monkeypatch.delenv("TRAILGREP_LOG_ACCESS_TEMPLATE_URL", raising=False)
    link = api("POST", "/v1/storage-accounts/link", {"bucket": "logs-example"}).json_body()
    assert [item["setting"] for item in link["missing"]] == [
        "TRAILGREP_SERVICE_ROLE_ARN", "TRAILGREP_LOG_ACCESS_TEMPLATE_URL"]
    assert all(item["fix"] for item in link["missing"])
    assert link["cloudformation"]["url"] is None and "AWS CLI" in link["cloudformation"]["note"]
    assert "<TRAILGREP_SERVICE_ROLE_ARN>" in link["cli"][0] and link["role_arn"] is None
    for body, words in (({}, "bucket"), ({"bucket": "s3://logs-example"}, "bucket"),
                        ({"bucket": "logs-example", "prefix": "/x"}, "prefix"),
                        ({"bucket": "logs-example", "region": "virginia"}, "us-east-1"),
                        ({"bucket": "logs-example", "account_id": "12"}, "12-digit"),
                        ({"bucket": "logs-example", "kms_key_arns": ["alias/logs"]},
                         "not an alias"),
                        ({"bucket": "logs-example", "external_id": "x"}, "external")):
        refused = api("POST", "/v1/storage-accounts/link", body)
        assert refused.status == 400, body
        assert words in refused.json_body()["error"]["message"], refused.json_body()


def test_discover_names_what_lies_under_each_prefix(api, bucket):
    account = {"storage_account": {"type": "local", "path": str(bucket)}}
    empty = api("POST", "/v1/connections/discover", account).json_body()
    assert empty["prefixes"] == [] and "Nothing is stored under this prefix yet" in empty["note"]

    write_trail(bucket, "20261220T1100Z_a", trail_records(1))
    write_trail(bucket, "20261220T1105Z_b", trail_records(1))
    _write(bucket / "app" / "2026" / "12" / "20" / "events-01.ndjson.gz", "x")
    _write(bucket / "exports" / "users.csv", "id,name\n1,alice\n")
    _write(bucket / "misc" / "readme.bin", "x")
    found = api("POST", "/v1/connections/discover", account).json_body()
    assert [item["prefix"] for item in found["prefixes"]] == [
        "AWSLogs/", "app/", "exports/", "misc/"]
    by_prefix = {item["prefix"]: item["source_types"] for item in found["prefixes"]}
    trail = by_prefix["AWSLogs/"][0]
    assert (trail["source_type"], trail["confidence"], trail["matched"]) == (
        "aws:cloudtrail", "pattern", 2)
    assert trail["prefix"] == "AWSLogs/%s/CloudTrail/" % ACCOUNT
    assert trail["sample_key"].endswith("T1105Z_b.json.gz")
    assert [(kind["source_type"], kind["confidence"]) for kind in by_prefix["app/"]] == [
        ("custom:json", "guess")]
    assert by_prefix["exports/"][0]["source_type"] == "custom:csv"
    assert by_prefix["misc/"] == []
    assert found["suggestions"][0]["source_type"] == "aws:cloudtrail"   # patterns first
    assert found["scanned"]["truncated"] is False and found["scanned"]["objects"] == 5

    # Below a prefix, and the refusals.
    below = api("POST", "/v1/connections/discover", dict(account, prefix="app/")).json_body()
    assert below["prefix"] == "app/" and below["suggestions"][0]["source_type"] == "custom:json"
    assert api("POST", "/v1/connections/discover", {}).status == 400
    gone = {"storage_account": {"type": "local", "path": str(bucket) + "-gone"}}
    for path, body in (("/v1/connections/discover", gone),
                       ("/v1/connections/preview", dict(
                           gone, source_type="custom:json", method="s3"))):
        missing = api("POST", path, body)
        assert missing.status == 422, path
        message = missing.json_body()["error"]["message"]
        assert "There is no folder at" in message and "Create the folder" in message


def test_preview_updates_with_format_compression_and_steps(api, svc, bucket):
    lines = ["2026-12-20T11:00:01Z host=web-1 status=200 path=/login user=alice",
             "2026-12-20T11:00:02Z host=web-2 status=500 path=/pay user=bob",
             "not a log line at all"]
    os.makedirs(str(bucket / "app"))
    with gzip.open(str(bucket / "app" / "web.log.gz"), "wb") as handle:
        handle.write("\n".join(lines).encode("utf-8"))
    draft = {"source_type": "custom:text", "method": "s3", "prefix": "app/",
             "storage_account": {"type": "local", "path": str(bucket)}}

    plain = api("POST", "/v1/connections/preview", draft).json_body()
    assert plain["origin"] == "files" and plain["format"] == "text"
    assert plain["compression"] == "auto" and plain["transforms"] == [{"type": "normalize"}]
    assert plain["summary"]["events"] == 3 and plain["summary"]["unparsed"] == 3
    assert [event["raw"] for event in plain["events"]] == lines
    first = plain["events"][0]
    assert first["parsed"] == {"message": lines[0]} and first["file"] == "app/web.log.gz"
    assert any("not split into fields" in warning for warning in first["warnings"])
    assert plain["files"][0]["key"] == "app/web.log.gz" and plain["files"][0]["events"] == 3
    assert plain["files"][0]["modified_at"] == plain["files"][0]["last_modified"]

    # Steps added on the page: the same call shows their effect.
    steps = [{"type": "parse_kv", "field": "message"},
             {"type": "extract_timestamp", "fields": ["message"], "regex": r"^(\S+)"}]
    shaped = api("POST", "/v1/connections/preview", dict(draft, transforms=steps))
    assert shaped.status == 200, shaped.json_body()
    shaped = shaped.json_body()
    event = shaped["events"][0]
    assert event["parsed"]["host"] == "web-1" and event["parsed"]["status"] == "200"
    assert event["warnings"] == [] and event["timestamp"] == {
        "value": "2026-12-20T11:00:01.000Z", "source": "transform", "field": None,
        "explanation": "Set by an extract_timestamp step."}
    assert shaped["events"][2]["timestamp"]["source"] == "previous_event"
    assert shaped["transforms"] == steps + [{"type": "normalize"}]

    # The wrong compression or format says so instead of failing.
    wrong = api("POST", "/v1/connections/preview", dict(draft, compression="none"))
    assert wrong.status == 200
    wrong = wrong.json_body()
    assert wrong["compression"] == "none" and wrong["events"] == []
    assert wrong["warnings"] == ["app/web.log.gz: This file is gzip-compressed, but the "
                                 "compression is set to none. Choose gzip or auto."]
    as_json = api("POST", "/v1/connections/preview", dict(draft, format="jsonl")).json_body()
    assert as_json["format"] == "jsonl" and as_json["events"] == []
    assert as_json["summary"]["bad_records"] == 3
    assert as_json["warnings"] == ["3 records could not be parsed as jsonl and would be "
                                   "skipped. Check the format."]
    with open(str(bucket / "app" / "plain.log"), "w") as handle:
        handle.write(lines[0] + "\n")
    os.utime(str(bucket / "app" / "plain.log"), (1900000000, 1900000000))   # the newest
    # A file stored unpacked under a source that is set to gzip is read as it is.
    packed = api("POST", "/v1/connections/preview", dict(draft, compression="gzip")).json_body()
    assert packed["warnings"] == [] and packed["files"][0]["key"] == "app/plain.log"
    assert packed["files"][0]["events"] == 1

    # A step that cannot be used, a limit out of range: refused in words.
    refused = api("POST", "/v1/connections/preview", dict(draft, transforms=[{"type": "nope"}]))
    assert refused.status == 400 and "transform" in refused.json_body()["error"]["message"]
    refused = api("POST", "/v1/connections/preview", dict(draft, limit=0))
    assert refused.status == 400 and "`limit`" in refused.json_body()["error"]["message"]
    assert svc.store.count("connections") == 0 and svc.store.count("index_rules") == 0


def test_preview_of_pasted_samples_and_of_a_vendor_read(api, svc, transport):
    push = {"source_type": "custom:json", "method": "push"}
    nothing = api("POST", "/v1/connections/preview", push)
    assert nothing.status == 400
    assert "Paste one or more events into `samples`" in nothing.json_body()["error"]["message"]

    samples = [{"time": "2026-12-20T11:30:00Z", "user": "alice", "action": "login"},
               {"user": "bob", "action": "logout"}]
    shown = api("POST", "/v1/connections/preview", dict(push, samples=samples)).json_body()
    assert shown["origin"] == "samples" and len(shown["events"]) == 2
    first, second = shown["events"]
    assert json.loads(first["raw"]) == samples[0] and first["parsed"]["user"] == "alice"
    assert (first["time"], first["time_source"]) == (first["timestamp"]["value"], "time")
    assert shown["events"][1]["time_source"] == "previous_event"
    assert first["timestamp"]["source"] == "field" and first["timestamp"]["field"] == "time"
    assert first["timestamp"]["value"].startswith("2026-12-20T11:30:00")
    assert first["warnings"] == []
    assert second["timestamp"]["source"] == "previous_event"
    assert any("No timestamp was found" in warning for warning in second["warnings"])
    dropped = api("POST", "/v1/connections/preview", dict(push, samples=samples, transforms=[
        {"type": "drop", "expression": "action == \"logout\""}]))
    assert dropped.status == 200, dropped.json_body()
    events = dropped.json_body()["events"]
    assert events[0]["dropped"] is False
    assert events[1]["dropped"] is True and events[1]["parsed"] is None
    assert json.loads(events[1]["raw"]) == samples[1] and events[1]["time"] is None
    assert "would not be indexed" in events[1]["warnings"][-1]
    assert api("POST", "/v1/connections/preview", dict(push, samples=[1])).status == 400

    # A pull draft is previewed with one read from the vendor.
    okta = {"source_type": "okta:system", "method": "pull",
            "config": {"domain": "example.okta.com", "api_token": "okta-secret-token-0001"}}
    transport.add(200, [{"uuid": "u1", "published": "2026-12-20T11:50:00.000Z",
                         "eventType": "user.session.start",
                         "actor": {"alternateId": "alice@example.com"}}])
    seen = api("POST", "/v1/connections/preview", okta).json_body()
    assert seen["origin"] == "vendor" and len(seen["events"]) == 1
    event = seen["events"][0]
    assert json.loads(event["raw"])["uuid"] == "u1"
    assert event["timestamp"]["field"] == "published" and event["time_source"] == "published"
    assert event["normalised"]
    transport.add(401, {"errorSummary": "Invalid token provided"})
    refused = api("POST", "/v1/connections/preview", okta)
    assert refused.status == 422
    message = refused.json_body()["error"]["message"]
    assert "could not read sample events from the vendor" in message and "HTTP 401" in message
    assert "okta-secret-token-0001" not in json.dumps(refused.json_body())
    transport.add(200, [])
    quiet = api("POST", "/v1/connections/preview", okta).json_body()
    assert quiet["events"] == [] and "returned no events" in quiet["warnings"][0]
