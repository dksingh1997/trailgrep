"""Every catalogue entry tells a newcomer what the source is, what to prepare, what to
type, which permissions are needed and when the first event shows; and the answers
around it (one source, a mistyped id, an example sent unchanged) need no second request.
"""

import json
import re

import pytest

from trailgrep.connections import guide
from trailgrep.connections.catalog import did_you_mean, methods_of, suggest
from trailgrep.sources import get_source, list_sources

PLACEHOLDER = re.compile(r"^<[^<>]+>$")


@pytest.fixture
def catalogue(api):
    found = api("GET", "/v1/sources?limit=500").json_body()
    assert set(found) == {"items", "next", "total"}
    assert found["total"] == len(found["items"]) == len(list_sources())
    return found["items"]


def test_every_entry_says_what_the_source_is_and_when_events_show(catalogue):
    for entry in catalogue:
        ident = entry["id"]
        assert entry["title"] == entry["name"] and entry["name"], ident
        assert len(entry["about"]) >= 30 and entry["about"].endswith("."), ident
        assert entry["vendor"] and entry["category"], ident
        assert entry["methods"], ident
        assert any(method["available"] for method in entry["methods"]), ident
        # The entry's own summary is the first way that can be used.
        first = [method for method in entry["methods"] if method["available"]][0]
        assert entry["prepare"] == first["prepare"], ident
        assert entry["first_event"] == first["first_event"], ident
        assert entry["request"] == first["request"], ident
        assert entry["permissions"] == first["permissions"], ident


def test_every_way_to_connect_lists_steps_fields_permissions_and_time(catalogue):
    for entry in catalogue:
        for method in entry["methods"]:
            where = "%s by %s" % (entry["id"], method["method"])
            if not method["available"]:
                assert method["unavailable_reason"], where
                continue
            # What to prepare on the vendor's side, in order.
            assert isinstance(method["prepare"], list) and method["prepare"], where
            assert all(isinstance(step, str) and len(step) > 10 for step in method["prepare"]), \
                where
            # The least privilege, in the vendor's own words.
            assert method["permissions"] and all(
                isinstance(line, str) and len(line) > 10 for line in method["permissions"]), where
            # When the first event shows.
            first = method["first_event"]
            assert isinstance(first["seconds"], int) and 0 < first["seconds"] <= 3600, where
            assert first["text"] and first["text"].endswith("."), where
            # The requests to make, and a body to start from.
            assert method["flow"] and all(isinstance(step, str) for step in method["flow"]), where
            request = method["request"]
            assert request["source_type"] == entry["id"], where
            assert request["method"] == method["method"] and request["name"], where
            assert method["cost"], where


def test_every_field_has_an_example_and_says_where_to_find_it(catalogue):
    for entry in catalogue:
        for method in entry["methods"]:
            names = []
            for field in method["fields"]:
                where = "%s by %s: %s" % (entry["id"], method["method"], field["name"])
                names.append(field["name"])
                assert field["label"] and field["label"] != field["name"], where
                assert field["example"] and isinstance(field["example"], str), where
                assert field["where"] and len(field["where"]) > 8, where
                assert isinstance(field["secret"], bool) and isinstance(field["required"], bool)
                # An example never looks like a live credential.
                assert not re.search(r"AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----\n\S",
                                     field["example"]), where
            assert len(names) == len(set(names)), "%s by %s" % (entry["id"], method["method"])
            if method["method"] == "pull" and method["available"]:
                # Every required field is in the body to start from, as a placeholder
                # that names it.
                config = method["request"]["config"]
                required = [field["name"] for field in method["fields"] if field["required"]]
                assert set(required) <= set(config), entry["id"]
                assert all(PLACEHOLDER.match(str(config[name])) for name in required), entry["id"]


def test_one_source_is_read_by_its_id_and_matches_the_list(api, catalogue):
    listed = {entry["id"]: entry for entry in catalogue}
    for ident in ("aws:cloudtrail", "okta:system", "k8s:audit", "notion:audit", "wiz:issues",
                  "google:workspace", "teleport:audit"):
        one = api("GET", "/v1/sources/%s" % ident)
        assert one.status == 200, ident
        assert one.json_body() == listed[ident], ident
    missing = api("GET", "/v1/sources/no:such")
    assert missing.status == 404
    assert "GET /v1/sources lists them" in missing.json_body()["error"]["message"]


@pytest.mark.parametrize("typed,meant", [
    ("okta", ["okta:system"]), ("cloudtrail", ["aws:cloudtrail"]), ("k8s", ["k8s:audit"]),
    ("kubernetes", ["k8s:audit"]), ("aws:cloudtrial", ["aws:cloudtrail"]),
    ("Notion", ["notion:audit"]), ("wiz", ["wiz:audit", "wiz:issues"])])
def test_a_mistyped_source_id_is_answered_with_the_one_that_was_meant(api, typed, meant):
    assert suggest(typed)[:len(meant)] == meant
    assert meant[0] in did_you_mean(typed)
    missing = api("GET", "/v1/sources/%s" % typed).json_body()["error"]
    assert missing["suggestions"][:len(meant)] == meant and meant[0] in missing["message"]
    refused = api("POST", "/v1/connections/test", {"source_type": typed})
    assert refused.status == 400
    error = refused.json_body()["error"]
    assert error["field"] == "source_type" and error["suggestions"][:len(meant)] == meant
    assert "Did you mean %s" % meant[0] in error["message"]


def test_nothing_close_gives_no_suggestion(api):
    assert suggest("xyzzy") == [] and did_you_mean("") == ""
    error = api("GET", "/v1/sources/xyzzy").json_body()["error"]
    assert "suggestions" not in error and "Did you mean" not in error["message"]


def test_an_example_sent_unchanged_names_the_field_to_replace(api, catalogue):
    """The body the catalogue hands out holds placeholders. Sent as it is, the answer
    names the first one, with an example and where the value is found, for every source
    and every way that asks for something."""
    checked = 0
    for entry in catalogue:
        for method in entry["methods"]:
            if not method["available"] or method["method"] == "push":
                continue
            answer = api("POST", "/v1/connections/test", method["request"])
            where = "%s by %s" % (entry["id"], method["method"])
            assert answer.status == 400, where
            error = answer.json_body()["error"]
            assert error["reason"] == "placeholder", where
            prefix = "storage_account." if method["method"] == "s3" else "config."
            assert error["field"].startswith(prefix), where
            name = error["field"][len(prefix):]
            field = [item for item in method["fields"] if item["name"] == name][0]
            assert field["label"] in error["message"], where
            assert "Where to find it:" in error["message"], where
            checked += 1
    assert checked >= 80


def test_first_event_times_follow_how_the_source_delivers():
    assert guide.first_event(get_source("okta:system"), "pull")["seconds"] <= 60
    assert guide.first_event(get_source("notion:audit"), "push")["seconds"] <= 60
    assert guide.first_event(get_source("k8s:audit"), "stream")["seconds"] <= 60
    trail = guide.first_event(get_source("aws:cloudtrail"), "s3")
    assert trail["seconds"] <= 60 and "newest file" in trail["text"]
    assert "backfill" in trail["text"]
    for source in list_sources():
        for method in methods_of(source):
            found = guide.first_event(source, method)
            assert found["seconds"] > 0 and found["text"], (source.id, method)
            json.dumps(found)
