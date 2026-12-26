"""Rule version history: every change keeps the previous body, with who and when, and a
kept version can be brought back."""

import io
import os
import sys
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import BULK_READ_RULE, SPEC_RULE, T0  # noqa: E402
from test_detect_routes import KEY_RULE, Env, doc  # noqa: E402

from trailgrep.detect import service as detect_service  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.state import MAX_VERSIONS, DetectState  # noqa: E402

BASE = "/v1/rules/" + KEY_RULE
QUERY = ("_type=aws:cloudtrail eventName=CreateAccessKey\n"
         "| where `userIdentity.userName` != `requestParameters.userName`")


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


def numbers(listing):
    return [item["version"] for item in listing["items"]]


def test_every_change_is_kept_with_who_when_and_what(env):
    env.ok("POST", "/v1/rules", doc(), role="detection_engineer", status=201)
    env.clock.time = T0 + 60
    env.ok("PUT", BASE, doc(description="Clearer words."), role="agent")
    env.clock.time = T0 + 120
    env.ok("PUT", BASE, doc(description="Clearer words.", query=QUERY, severity="critical"),
           role="detection_engineer")
    listing = env.ok("GET", BASE + "/versions", role="reader")
    assert numbers(listing) == [3, 2, 1] and listing["total"] == 3
    assert listing["kept"] == MAX_VERSIONS and listing["next"] is None
    newest, middle, first = listing["items"]
    assert (newest["by"], newest["change"], newest["current"]) == (
        "detection_engineer-user", "update", True)
    assert newest["changed"] == ["query", "severity"] and newest["severity"] == "critical"
    assert (middle["by"], middle["changed"], middle["current"]) == (
        "agent-user", ["description"], False)
    assert (first["by"], first["change"], first["changed"]) == (
        "detection_engineer-user", "create", [])
    assert [item["at"] is not None for item in listing["items"]] == [True, True, True]
    assert "rule" not in newest                             # the list has no documents
    # The rule page says which version it is.
    assert env.ok("GET", BASE)["history_version"] == 3


def test_one_version_has_the_document_as_it_was(env):
    env.ok("POST", "/v1/rules", doc(), role="detection_engineer", status=201)
    env.ok("PUT", BASE, doc(query=QUERY), role="detection_engineer")
    first = env.ok("GET", BASE + "/versions/1", role="reader")
    assert first["rule"]["query"] == doc()["query"] and first["rule"]["id"] == KEY_RULE
    assert first["rule"]["tests"][0]["events"]              # the whole rule, tests included
    assert "updated_by" not in first["rule"] and first["promoted_by"] == "detection_engineer-user"
    assert "CreateAccessKey" in first["yaml"] and first["current"] is False
    second = env.ok("GET", BASE + "/versions/2")
    assert second["rule"]["query"] == QUERY and second["changed"] == ["query"] and second["current"]
    env.refused("GET", BASE + "/versions/3", status=404)
    env.refused("GET", BASE + "/versions/zero", status=404)
    env.refused("GET", "/v1/rules/no.such-rule/versions", status=404)
    env.refused("GET", "/v1/rules/no.such-rule/versions/1", status=404)


def test_revert_brings_a_version_back_as_a_new_version(env):
    env.ok("POST", "/v1/rules", doc(), role="detection_engineer", status=201)
    env.ok("PUT", BASE, doc(query=QUERY, severity="low", status="paused"),
           role="detection_engineer")
    reverted = env.ok("POST", BASE + "/revert", {"version": 1}, role="detection_engineer")
    assert reverted["query"] == doc()["query"] and reverted["severity"] == "high"
    assert reverted["status"] == "paused"                   # the status is kept, not reverted
    assert reverted["notes"][0] == "Reverted to version 1. The status was kept."
    assert reverted["history_version"] == 3
    stored = env.app.store.get("rules", KEY_RULE).body
    assert stored["query"] == doc()["query"] and stored["status"] == "paused"
    listing = env.ok("GET", BASE + "/versions")
    assert numbers(listing) == [3, 2, 1]
    assert listing["items"][0]["change"] == "revert to version 1"
    assert listing["items"][0]["by"] == "detection_engineer-user"
    assert listing["items"][0]["changed"] == ["query", "severity"]
    # It is audited, with the version that came back.
    audit = [item for item in env.app.audit_log if item["action"] == "rule.revert"]
    assert len(audit) == 1 and audit[0]["target"] == {"kind": "rules", "id": KEY_RULE}
    assert audit[0]["detail"] == {"reverted_to": 1, "version": 3, "status": "paused"}
    # Nothing to do, no such version, not a version.
    assert env.refused("POST", BASE + "/revert", {"version": 3}, status=409)["code"] == \
        "nothing_to_revert"
    env.refused("POST", BASE + "/revert", {"version": 9}, status=404)
    assert env.refused("POST", BASE + "/revert", {"version": "1"}, status=400)["field"] == "version"
    assert env.refused("POST", BASE + "/revert", {}, status=400)["field"] == "version"
    env.refused("POST", "/v1/rules/no.such-rule/revert", {"version": 1}, status=404)
    assert len([item for item in env.app.audit_log if item["action"] == "rule.revert"]) == 1


def test_revert_follows_the_rules_of_any_change(env):
    env.ok("POST", "/v1/rules", doc(), role="detection_engineer", status=201)
    env.ok("PUT", BASE, doc(query=QUERY), role="detection_engineer")
    # Reading rules is not enough.
    error = env.refused("POST", BASE + "/revert", {"version": 1}, role="reader")
    assert error["needs"] == ["rules:write"]
    env.refused("POST", BASE + "/revert", {"version": 1}, role="analyst")
    # Without rules:promote, reverting what an active rule detects sends it to staging.
    demoted = env.ok("POST", BASE + "/revert", {"version": 1}, role="agent")
    assert demoted["status"] == "staging" and demoted["query"] == doc()["query"]
    assert "went back to staging" in demoted["notes"][1]
    assert env.app.store.get("rules", KEY_RULE).body["status"] == "staging"
    # ... and never promotes: version 2 was active, the rule stays in staging.
    again = env.ok("POST", BASE + "/revert", {"version": 2}, role="agent")
    assert again["status"] == "staging" and again["query"] == QUERY
    env.refused("GET", BASE + "/versions", role="ingest")


def test_history_is_bounded_per_rule(tmp_path):
    env = Env(tmp_path)
    state = DetectState(max_versions=3)
    env.service = detect_service.DetectService(env.app, transport=env.transport,
                                               sleep=lambda seconds: None, lag=0, state=state)
    env.app.services["detect"] = env.service
    env.ok("POST", "/v1/rules", doc(), status=201)
    for number in range(5):
        env.ok("PUT", BASE, doc(description="Wording %d." % number))
    listing = env.ok("GET", BASE + "/versions")
    assert numbers(listing) == [6, 5, 4]                    # the numbers go on; the oldest go
    assert env.ok("GET", BASE + "/versions/4")["rule"]["description"] == "Wording 2."
    env.refused("GET", BASE + "/versions/3", status=404)
    env.refused("POST", BASE + "/revert", {"version": 1}, status=404)


def test_saving_a_rule_unchanged_makes_no_version(env):
    env.ok("POST", "/v1/rules", doc(), status=201)
    page = env.ok("GET", BASE)
    env.ok("PUT", BASE, page, role="detection_engineer")    # the page as it was read
    assert numbers(env.ok("GET", BASE + "/versions")) == [1]


def archive(files):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as handle:
        for name, text in files.items():
            handle.writestr(name, text)
    return data.getvalue()


def test_changes_by_a_sync_and_by_other_writers_are_kept_too(env):
    env.ok("POST", "/v1/rules", doc(), status=201)
    changed = SPEC_RULE.replace("severity: high", "severity: medium")
    env.ok("POST", "/v1/rules/sync", archive({"rules/key.yaml": changed,
                                              "rules/read.yaml": BULK_READ_RULE}),
           role="admin", headers={"Content-Type": "application/zip"})
    listing = env.ok("GET", BASE + "/versions")
    assert numbers(listing) == [2, 1]
    assert (listing["items"][0]["by"], listing["items"][0]["change"]) == ("admin-user", "sync")
    assert listing["items"][0]["changed"] == ["severity"]
    created = env.ok("GET", "/v1/rules/aws.s3.bulk-object-read/versions")["items"]
    assert [(item["version"], item["change"]) for item in created] == [(1, "sync")]
    # A writer that goes to the store directly (a pack install) is seen at the next tick.
    body = dict(env.app.store.get("rules", KEY_RULE).body, name="Renamed by a pack",
                updated_by="packer")
    env.app.store.update("rules", KEY_RULE, body)
    env.service.tick(T0 + 60)
    newest = env.ok("GET", BASE + "/versions")["items"][0]
    assert (newest["version"], newest["by"], newest["changed"]) == (3, "packer", ["name"])
    # ... and at once, with the caller's name, when the writer says so.
    body = dict(env.app.store.get("rules", KEY_RULE).body, name="Renamed again")
    env.app.store.update("rules", KEY_RULE, body)
    env.service.rules_changed(env.user("detection_engineer"), "pack demo 1.2.0")
    newest = env.ok("GET", BASE + "/versions")["items"][0]
    assert (newest["version"], newest["by"], newest["change"]) == (
        4, "detection_engineer-user", "pack demo 1.2.0")


def test_a_rule_stored_before_history_keeps_its_body_at_the_first_change(tmp_path):
    env = Env(tmp_path)
    from trailgrep.detect.rules import storage_doc, validate_rule
    env.app.store.create("rules", storage_doc(validate_rule(doc())), id=KEY_RULE)
    # No tick and no reload saw the rule yet; the first change keeps both bodies.
    env.ok("PUT", BASE, doc(severity="low"), role="detection_engineer")
    listing = env.ok("GET", BASE + "/versions")
    assert numbers(listing) == [2, 1] and listing["items"][0]["changed"] == ["severity"]
    assert env.ok("GET", BASE + "/versions/1")["rule"]["severity"] == "high"


def test_versions_survive_a_restart_and_go_with_the_rule(tmp_path):
    env = Env(tmp_path)
    env.ok("POST", "/v1/rules", doc(), status=201)
    env.ok("PUT", BASE, doc(severity="low"))
    restarted = Env(tmp_path)
    assert numbers(restarted.ok("GET", BASE + "/versions")) == [2, 1]
    assert restarted.ok("GET", BASE + "/versions/1")["rule"]["severity"] == "high"
    # Deleting the rule forgets its history; the same id starts again at version 1.
    restarted.ok("DELETE", BASE)
    assert restarted.service.state.versions(KEY_RULE) == []
    restarted.ok("POST", "/v1/rules", doc(severity="medium"), status=201)
    listing = restarted.ok("GET", BASE + "/versions")
    assert numbers(listing) == [1] and listing["items"][0]["severity"] == "medium"
    assert listing["items"][0]["at"] == restarted.app.store.get("rules", KEY_RULE).updated_at
    assert iso(T0)[:10] == "2026-12-20"
