"""Collector recipes: every source type has an open-source or vendor-native way in, and
each configuration points at this deployment."""

import json
import os
import re

import pytest
import yaml

from trailgrep.collect import COLLECTORS
from trailgrep.connections import recipes
from trailgrep.connections.catalog import methods_of
from trailgrep.connections.errors import ConnectionsError
from trailgrep.connections.receivers import parse_hec_events
from trailgrep.intake import endpoints
from trailgrep.sources import get_source, list_sources, source_records

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PUBLIC = "https://trailgrep.example.com"
HOST = "trailgrep.example.com"
TOKEN = "trailgrep_push_0123456789abcdef"
RECEIVER = "cr_01ma9n5cg029tnnqh2k267vgx3"
PUSH_ROUTES = ("hec", "http", "otlp", "elastic")
SOURCE_IDS = sorted(source.id for source in list_sources())


def _by_id(source_id, **given):
    return {entry["id"]: entry for entry in recipes.recipes_for(source_id, PUBLIC, **given)}


def _heredoc(text):
    """The body of the first here-document of a shell snippet."""
    found = re.search(r"<<'EOF'\n(.*?)\nEOF", text, re.S)
    assert found, text
    return found.group(1)


def test_every_source_type_has_one_recommended_recipe_that_works_today():
    assert len(SOURCE_IDS) > 50
    for source_id in SOURCE_IDS:
        entries = recipes.recipes_for(source_id, PUBLIC)
        assert entries, source_id
        chosen = [entry for entry in entries if entry["recommended"]]
        assert len(chosen) == 1, source_id
        assert entries[0] is chosen[0], source_id       # the recommended one comes first
        assert chosen[0]["available"], source_id
        assert chosen[0]["source_type"] == source_id     # and keeps the type's parser
        assert len({entry["id"] for entry in entries}) == len(entries), source_id


def test_every_recipe_names_its_tool_licence_route_and_documentation():
    for source_id in SOURCE_IDS:
        for entry in recipes.recipes_for(source_id, PUBLIC):
            where = "%s/%s" % (source_id, entry["id"])
            tool = recipes.TOOLS[entry["tool"]]
            assert entry["tool_name"] == tool["name"], where
            assert entry["licence"] == tool["licence"] and entry["licence"].strip(), where
            assert entry["home"] == tool["home"], where
            assert entry["title"].strip() and entry["text"].strip(), where
            assert entry["kind"] in recipes.KINDS, where
            assert entry["language"] in recipes.LANGUAGES, where
            assert entry["route"] == recipes.ROUTES[entry["route_id"]], where
            assert entry["docs_url"].startswith(("https://", "docs/site/")), where
            assert entry["steps"] and all(isinstance(step, str) and step.strip()
                                          for step in entry["steps"]), where
            assert (entry["unavailable_reason"] is None) == entry["available"], where
            if entry["docs_url"].startswith("docs/site/"):
                assert os.path.exists(os.path.join(ROOT, entry["docs_url"])), where


def test_the_tools_table_is_complete():
    for name, tool in recipes.TOOLS.items():
        for field in ("name", "licence", "home", "good_at", "checked"):
            assert isinstance(tool[field], str) and tool[field].strip(), (name, field)
        assert tool["home"].startswith(("https://", "docs/site/")), name
    collectors = [name for name, tool in recipes.TOOLS.items()
                  if name not in ("vendor", "trailgrep")]
    assert {"vector", "fluent_bit", "otel_collector", "grove"} <= set(collectors)
    for name in collectors:      # a licence by its SPDX name, not a sentence
        assert re.match(r"^(MPL|Apache|MIT|GPL)", recipes.TOOLS[name]["licence"]), name


def test_every_configuration_parses_as_its_format():
    seen = set()
    for source_id in SOURCE_IDS:
        for entry in recipes.recipes_for(source_id, PUBLIC, token=TOKEN,
                                         receiver_id=RECEIVER):
            where = "%s/%s" % (source_id, entry["id"])
            seen.add(entry["language"])
            if entry["language"] == "yaml":
                assert isinstance(yaml.safe_load(entry["text"]), dict), where
            elif entry["language"] == "json":
                assert isinstance(json.loads(entry["text"]), dict), where
            else:
                assert entry["language"] == "shell", where
                assert "\t" not in entry["text"], where
                if entry["tool"] == "grove":
                    document = json.loads(_heredoc(entry["text"]))
                    assert sorted(document) == ["connector", "identity", "key", "name"]
                elif entry["tool"] == "rsyslog":
                    assert "action(type=\"omfwd\"" in _heredoc(entry["text"]), where
                else:
                    assert entry["text"].count("rclone copy ") == 1, where
    assert seen == {"yaml", "json", "shell"}


def test_addresses_come_from_the_public_url():
    for source_id in SOURCE_IDS:
        for entry in recipes.recipes_for(source_id, PUBLIC, receiver_id=RECEIVER):
            where = "%s/%s" % (source_id, entry["id"])
            everything = entry["text"] + "\n" + "\n".join(entry["steps"])
            assert "127.0.0.1" not in everything and "localhost" not in everything, where
            assert endpoints.HOST not in everything, where
            assert PUBLIC in everything, where     # the steps name this deployment
            if entry["route_id"] in PUSH_ROUTES + ("syslog",):
                assert HOST in entry["text"], where
            if entry["route_id"] in ("otlp", "elastic", "http"):
                assert RECEIVER in entry["text"], where
    # Without a public URL the host is a placeholder, never a guess.
    entry = recipes.recipes_for("suricata:eve")[0]
    assert endpoints.HOST in entry["text"] and "127.0.0.1" not in entry["text"]
    other = recipes.recipes_for("suricata:eve", "http://logs.example.com:8280")[0]
    assert yaml.safe_load(other["text"])["sinks"]["trailgrep"]["endpoint"] \
        == "http://logs.example.com:8280"


def test_no_token_appears_unless_one_is_given():
    for source_id in SOURCE_IDS:
        without = recipes.recipes_for(source_id, PUBLIC)
        given = recipes.recipes_for(source_id, PUBLIC, token=TOKEN)
        assert [entry["id"] for entry in without] == [entry["id"] for entry in given]
        for bare, filled in zip(without, given):
            where = "%s/%s" % (source_id, bare["id"])
            assert "trailgrep_push_" not in json.dumps(bare), where
            assert bare["token_included"] is False, where
            if bare["route_id"] in PUSH_ROUTES:
                assert endpoints.TOKEN in bare["text"], where
                assert TOKEN in filled["text"] and filled["token_included"], where
                assert endpoints.TOKEN not in filled["text"], where
            else:
                # A bucket, a pull and a syslog listener take no push token at all.
                assert TOKEN not in filled["text"] and not filled["token_included"], where


def test_the_vector_recipe_uses_the_hec_endpoint_of_this_deployment():
    found = _by_id("suricata:eve", token=TOKEN)
    document = yaml.safe_load(found["vector"]["text"])
    assert document["sources"]["logs"] == {
        "type": "file", "include": ["/var/log/suricata/eve.json"], "read_from": "end"}
    assert document["transforms"]["events"]["source"] == ". = parse_json!(.message)"
    sink = document["sinks"]["trailgrep"]
    assert sink["type"] == "splunk_hec_logs" and sink["inputs"] == ["events"]
    assert sink["endpoint"] == PUBLIC and sink["default_token"] == TOKEN
    assert sink["encoding"] == {"codec": "json"} and sink["timestamp_key"] == ""
    assert found["vector"]["recommended"] and found["vector"]["licence"] == "MPL-2.0"

    # A source of plain lines sends the line alone and needs no transform.
    plain = yaml.safe_load(_by_id("linux:auditd")["vector"]["text"])
    assert "transforms" not in plain
    assert plain["sinks"]["trailgrep"]["inputs"] == ["logs"]
    assert plain["sinks"]["trailgrep"]["encoding"] == {"codec": "text"}


def test_the_fluent_bit_and_collector_recipes_match_the_hec_door():
    door = {item["id"]: item for item in endpoints.catalog(PUBLIC)["items"]}["splunk_hec"]
    found = _by_id("osquery:results")
    bit = yaml.safe_load(found["fluent_bit"]["text"])
    assert bit["parsers"] == [{"name": "json", "format": "json"}]
    tail = bit["pipeline"]["inputs"][0]
    assert tail["name"] == "tail" and tail["parser"] == "json"
    assert tail["path"] == "/var/log/osquery/osqueryd.results.log"
    output = bit["pipeline"]["outputs"][0]
    assert (output["name"], output["host"], output["port"], output["tls"]) \
        == ("splunk", HOST, 443, True)
    assert output["splunk_token"] == endpoints.TOKEN and output["match"] == "trailgrep.*"
    assert tail["tag"].startswith("trailgrep.")

    otel = yaml.safe_load(found["otel_collector"]["text"])
    exporter = otel["exporters"]["splunk_hec/trailgrep"]
    assert exporter == {"token": endpoints.TOKEN, "endpoint": door["url"]}
    assert otel["receivers"]["filelog"]["operators"] == [
        {"type": "json_parser", "parse_to": "body"}]
    pipeline = otel["service"]["pipelines"]["logs"]
    assert pipeline == {"receivers": ["filelog"], "exporters": ["splunk_hec/trailgrep"]}

    # Plain lines: Fluent Bit names the line `message`, the collector leaves the body.
    plain = _by_id("syslog:rfc3164")
    tail = yaml.safe_load(plain["fluent_bit"]["text"])["pipeline"]["inputs"][0]
    assert tail["key"] == "message" and "parser" not in tail
    assert "operators" not in yaml.safe_load(
        plain["otel_collector"]["text"])["receivers"]["filelog"]
    plain_http = yaml.safe_load(recipes.recipes_for(
        "linux:auditd", "http://logs.example.com:8280")[1]["text"])
    assert plain_http["pipeline"]["outputs"][0]["port"] == 8280
    assert plain_http["pipeline"]["outputs"][0]["tls"] is False


def test_what_the_collectors_send_is_what_the_source_types_read():
    """The shapes the recipes produce, through the HEC receiver and the source type."""
    auditd = get_source("linux:auditd")
    line = auditd.samples[0]["message"]
    sent = json.dumps({"event": line, "host": "web-1"}).encode("utf-8")
    parsed = list(source_records(auditd, parse_hec_events(sent)))
    assert len(parsed) == 1 and len(parsed[0]) > 2 and parsed[0].get("message") != line

    eve = get_source("suricata:eve")
    event = dict(eve.samples[0])
    sent = json.dumps({"event": event}).encode("utf-8")
    assert list(source_records(eve, parse_hec_events(sent))) == [event]


def test_windows_arrives_through_winlogbeat_and_the_elastic_door():
    for source_id, channel in recipes.WINDOWS_CHANNELS.items():
        entries = recipes.recipes_for(source_id, PUBLIC, receiver_id=RECEIVER)
        assert [entry["id"] for entry in entries] == ["winlogbeat"]
        entry = entries[0]
        assert entry["route_id"] == "elastic" and entry["licence"] == "Apache-2.0"
        document = yaml.safe_load(entry["text"])
        assert document["winlogbeat.event_logs"] == [{"name": channel}]
        door = {item["id"]: item
                for item in endpoints.catalog(PUBLIC, RECEIVER)["items"]}["elastic"]
        beats = [found for found in door["snippets"] if found["id"] == "filebeat"][0]
        for name, value in yaml.safe_load(beats["text"]).items():
            assert document[name] == value       # the same output as every other Beat
        assert document["output.elasticsearch"]["path"] == \
            "/v1/collect/elastic/%s" % (RECEIVER,)


def test_syslog_goes_to_a_listener_in_the_format_of_its_source_type():
    modern = _by_id("syslog:rfc5424")["rsyslog"]
    assert modern["recommended"] and modern["route_id"] == "syslog"
    assert "RSYSLOG_SyslogProtocol23Format" in modern["text"]
    assert "target=\"%s\" port=\"5514\"" % (HOST,) in modern["text"]
    classic = _by_id("syslog:rfc3164")["rsyslog"]
    assert "RSYSLOG_TraditionalForwardFormat" in classic["text"]
    assert not classic["recommended"]
    assert any("/v1/intake/listeners" in step for step in modern["steps"])


def test_logs_that_need_whole_files_are_copied_not_tailed():
    for source_id, (folder, pattern) in recipes.WHOLE_FILES.items():
        entries = recipes.recipes_for(source_id, PUBLIC)
        assert [entry["id"] for entry in entries] == ["rclone"], source_id
        text = entries[0]["text"]
        assert "rclone copy \"%s\"" % (folder,) in text
        assert "--include \"%s\"" % (pattern,) in text and "--min-age" in text
        key = get_source(source_id).key_regex
        if key:     # the copied names still match the source type's key pattern
            name = pattern.replace("*", "10:00:00-11:00:00")
            assert re.search(key, "zeek/2026-12-24/" + name), source_id
    bucket = _by_id("nginx:access")["vector_bucket"]
    sink = yaml.safe_load(bucket["text"])["sinks"]["bucket"]
    assert sink["type"] == "aws_s3" and sink["encoding"] == {"codec": "text"}
    assert sink["key_prefix"].startswith("nginx-access/")
    assert any("\"prefix\": \"nginx-access/\"" in step for step in bucket["steps"])


def test_the_vendors_own_delivery_is_recommended_where_the_vendor_writes_files():
    for source_id in ("aws:cloudtrail", "aws:vpcflow", "cloudflare:http", "gcp:audit",
                      "azure:activity", "crowdstrike:fdr", "github:audit"):
        entry = recipes.recipes_for(source_id, PUBLIC)[0]
        assert (entry["id"], entry["kind"], entry["route_id"]) \
            == ("vendor_bucket", "vendor", "bucket"), source_id
        body = json.loads(entry["text"])
        assert body["source_type"] == source_id and body["method"] == "s3"
    assert json.loads(recipes.recipes_for("gcp:audit")[0]["text"])[
        "storage_account"]["type"] == "gcs"
    assert json.loads(recipes.recipes_for("azure:activity")[0]["text"])[
        "storage_account"]["type"] == "azure"
    # A vendor that can only post is recommended to post.
    for source_id in ("auth0:logs", "notion:audit", "wiz:issues"):
        entry = recipes.recipes_for(source_id, PUBLIC, receiver_id=RECEIVER)[0]
        assert entry["id"] == "vendor_push" and entry["kind"] == "vendor", source_id
        body = json.loads(entry["text"])
        assert body["url"] == "%s/v1/collect/http/%s" % (PUBLIC, RECEIVER)
        assert body["splunk_hec"]["url"] == PUBLIC + "/services/collector/event"


def test_the_built_in_collector_is_listed_last_as_the_fallback():
    for source_id in SOURCE_IDS:
        entries = recipes.recipes_for(source_id, PUBLIC)
        built_in = [entry for entry in entries if entry["kind"] == "built_in"]
        assert len(built_in) == (1 if source_id in COLLECTORS else 0), source_id
        if not built_in:
            continue
        entry = built_in[0]
        assert entry["tool"] == "trailgrep" and entry["route_id"] == "pull"
        assert json.loads(entry["text"])["method"] == "pull"
        others = [found for found in entries
                  if found["available"] and found["source_type"] == source_id
                  and found is not entry]
        # It is recommended only when nothing else can keep the source type's parser.
        assert entry["recommended"] == (not others), source_id
        if others:
            assert entries[-1] is entry, source_id


def test_a_recipe_works_today_only_when_the_source_type_accepts_its_connection():
    for source_id in SOURCE_IDS:
        for entry in recipes.recipes_for(source_id, PUBLIC):
            allowed = methods_of(get_source(entry["source_type"]))
            assert entry["available"] == (entry["lands_on"] in allowed), \
                "%s/%s" % (source_id, entry["id"])
    # Okta's records are read from files as well as from its API, so the collector that
    # writes them to a bucket works today and comes before the built-in collector.
    okta = _by_id("okta:system")
    assert methods_of(get_source("okta:system")) == ["pull", "s3"]
    assert okta["grove"]["available"] and okta["grove"]["recommended"]
    assert okta["grove"]["unavailable_reason"] is None
    assert okta["built_in"]["available"] and not okta["built_in"]["recommended"]
    assert list(okta) == ["grove", "built_in"]
    document = json.loads(_heredoc(okta["grove"]["text"]))
    assert document["connector"] == "okta_system_log"
    assert "GROVE_OUTPUT_HANDLER=aws_s3" in okta["grove"]["text"]
    assert any("\"prefix\": \"logs/okta_system_log/\"" in step
               for step in okta["grove"]["steps"])
    # GitHub writes its audit log to a bucket itself, which comes before a collector.
    github = _by_id("github:audit")
    assert github["grove"]["available"] and not github["grove"]["recommended"]
    # Every Grove recipe works today: each of its source types reads files.
    for source_id in recipes.GROVE_CONNECTORS:
        assert _by_id(source_id)["grove"]["available"], source_id
    # The same logs exported to storage are another source type and never recommended.
    entra = _by_id("entra:signin")["vendor_export"]
    assert entra["source_type"] == "azure:signin" and entra["available"]
    assert not entra["recommended"] and "azure:signin" in entra["note"]
    # The pairs are the ones the source types name themselves.
    assert recipes.SEE_ALSO == {source.id: source.files_instead for source in list_sources()
                                if source.files_instead}
    assert sorted(recipes.SEE_ALSO) == ["crowdstrike:events", "entra:signin"]


def test_a_recipe_that_ends_at_a_refused_connection_says_why():
    """No shipped recipe is in this state today. The words are kept for the day one is:
    a collector that writes files for a source type that reads none."""
    crowdstrike = get_source("crowdstrike:events")
    assert "s3" not in methods_of(crowdstrike)
    reason = recipes._availability(crowdstrike, {"route": "bucket", "source_type": None})
    assert reason.startswith("CrowdStrike Falcon Event Streams accepts only API pull "
                             "connections today, so Trailgrep refuses the bucket connection")
    assert "indexed as custom:json" in reason
    assert recipes._availability(crowdstrike, {"route": "pull", "source_type": None}) is None
    for row in recipes.coverage(PUBLIC):
        assert row["waiting"] == [], row


def test_grove_connector_names_are_the_ones_it_registers():
    # From the entry points of Grove's pyproject.toml, read in December 2026.
    registered = {
        "atlassian_audit_events", "github_audit_log", "gsuite_activities", "gsuite_alerts",
        "okta_system_log", "onepassword_events_audit", "onepassword_events_itemusages",
        "onepassword_events_signinattempts", "slack_audit_logs",
        "snowflake_login_history", "snowflake_query_history"}
    assert set(recipes.GROVE_CONNECTORS.values()) <= registered
    for source_id in recipes.GROVE_CONNECTORS:
        assert get_source(source_id) is not None, source_id


def test_coverage_names_a_route_for_every_source_type():
    rows = recipes.coverage(PUBLIC)
    assert [row["source_type"] for row in rows] == SOURCE_IDS
    for row in rows:
        first = recipes.recipes_for(row["source_type"], PUBLIC)[0]
        assert (row["tool"], row["route_id"], row["kind"]) \
            == (first["tool"], first["route_id"], first["kind"])
        assert row["tool_name"] not in row["alternatives"]
    counts = recipes.coverage_summary()
    assert sum(counts.values()) == len(SOURCE_IDS)
    assert counts["collector"] > 0 and counts["vendor"] > 0
    # Only a source type that is pulled from an API, and that no open-source collector
    # is known for, falls back to the built-in.
    for row in rows:
        if row["kind"] == "built_in":
            assert "pull" in methods_of(get_source(row["source_type"])), row
            assert row["source_type"] not in recipes.GROVE_CONNECTORS, row
    for source_id in recipes.GROVE_CONNECTORS:
        row = [found for found in rows if found["source_type"] == source_id][0]
        assert row["kind"] != "built_in", row


def test_the_documentation_page_holds_the_generated_table_and_every_tool():
    with open(os.path.join(ROOT, recipes.DOCS_PAGE), encoding="utf-8") as handle:
        page = handle.read()
    assert recipes.coverage_markdown() in page, (
        "docs/site/ingestion/open-source-collectors.md is out of date: replace its "
        "source type table with the output of "
        "trailgrep.connections.recipes.coverage_markdown()")
    counts = recipes.coverage_summary()
    flat = " ".join(page.split())
    assert ("Of the %d source types, %d are recommended to arrive by the vendor's own "
            "delivery, %d by an open-source collector and %d by the built-in collector."
            % (len(SOURCE_IDS), counts["vendor"], counts["collector"], counts["built_in"])
            ) in flat
    for name, tool in recipes.TOOLS.items():
        assert tool["name"] in page, name
        if name not in ("vendor",):
            assert tool["licence"] in page, name
            assert tool["checked"] in page or name == "trailgrep", name
    assert "was run against the tool" in flat    # the page says what was not tested


@pytest.mark.parametrize("source_id, ident", [
    ("suricata:eve", "vector"), ("linux:auditd", "vector"),
    ("osquery:results", "fluent_bit"), ("k8s:audit", "otel_collector"),
    ("windows:security", "winlogbeat"), ("github:audit", "grove"),
    ("syslog:rfc5424", "rsyslog"), ("zeek:conn", "rclone"),
    ("aws:cloudtrail", "vendor_bucket")])
def test_the_worked_examples_of_the_page_are_what_the_module_returns(source_id, ident):
    with open(os.path.join(ROOT, recipes.DOCS_PAGE), encoding="utf-8") as handle:
        page = handle.read()
    entry = [found for found in recipes.recipes_for(source_id) if found["id"] == ident][0]
    tag = {"shell": "bash"}.get(entry["language"], entry["language"])
    assert "```%s\n%s\n```" % (tag, entry["text"]) in page, (
        "the %s example of %s on the page is not what the module returns"
        % (ident, source_id))


def test_an_unknown_source_type_is_a_404_that_suggests_one():
    with pytest.raises(ConnectionsError) as caught:
        recipes.recipes_for("okta")
    assert caught.value.status == 404 and caught.value.code == "not_found"
    assert "okta:system" in caught.value.to_dict()["error"]["suggestions"]
    with pytest.raises(ConnectionsError):
        recipes.recipes_for(None)


def test_the_api_answer_never_carries_a_token():
    reply = recipes.answer("suricata:eve", PUBLIC, RECEIVER)
    assert reply["source_type"] == "suricata:eve" and reply["next"] is None
    assert reply["total"] == len(reply["items"]) and reply["recommended"] == "vector"
    assert all(item["token_included"] is False for item in reply["items"])
    assert sorted(reply["tools"]) == ["fluent_bit", "otel_collector", "vector"]
    assert reply["placeholders"]["token"] == endpoints.TOKEN
    assert reply["docs"] == recipes.DOCS_PAGE
    json.dumps(reply)     # plain data, ready to send


def test_the_api_lists_the_recipes_of_a_source_type(api, router):
    reply = api("GET", "/v1/sources/suricata:eve/recipes")
    assert reply.status == 200
    body = reply.json_body()
    assert body == recipes.answer("suricata:eve", PUBLIC)   # the server's public URL
    assert body["items"][0]["recommended"] and PUBLIC in body["items"][0]["text"]

    filled = api("GET", "/v1/sources/windows:security/recipes?receiver_id=%s" % RECEIVER)
    assert RECEIVER in filled.json_body()["items"][0]["text"]

    missing = api("GET", "/v1/sources/okta/recipes")
    assert missing.status == 404
    assert "okta:system" in missing.json_body()["error"]["suggestions"]
    wrong = api("GET", "/v1/sources/custom:json/recipes?receiver_id=a%20b")
    assert wrong.status == 400 and wrong.json_body()["error"]["field"] == "receiver_id"

    # The same permission as the catalog itself.
    route, _ = router.match("GET", "/v1/sources/suricata:eve/recipes")
    catalog, _ = router.match("GET", "/v1/sources/suricata:eve")
    assert route.pattern == "/v1/sources/{id}/recipes"
    assert route.permission == catalog.permission == ("connections:read",)


@pytest.mark.parametrize("name, source_id, public_url", [
    ("recipes_suricata", "suricata:eve", PUBLIC),
    ("recipes_okta", "okta:system", PUBLIC),
    ("recipes_cloudtrail", "aws:cloudtrail", PUBLIC),
    ("recipes_suricata_no_host", "suricata:eve", None)])
def test_the_payloads_of_the_web_page_tests_are_what_the_server_answers(name, source_id,
                                                                        public_url):
    """tests/web/payloads/connections/recipes_*.json feed the page tests. To write one
    again: json.dumps(recipes.answer(source_id, public_url), indent=1,
    ensure_ascii=False) and a final newline."""
    path = os.path.join(ROOT, "tests", "web", "payloads", "connections", name + ".json")
    with open(path, encoding="utf-8") as handle:
        assert json.load(handle) == recipes.answer(source_id, public_url), name
