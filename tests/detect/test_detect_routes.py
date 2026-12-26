"""The rule routes: shapes (as in web/mock), staging and promotion, refusals."""

import io
import json
import os
import sys
import zipfile

import pytest
import yaml

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import (BULK_READ_RULE, SPEC_RULE, T0, Transport, arn, key_event,  # noqa: E402
                             read_event)

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import detections as routes  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.auth import Principal  # noqa: E402
from trailgrep.detect import service as detect_service  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402

KEY_RULE = "aws.iam.access-key-created-for-another-user"
READ_RULE = "aws.s3.bulk-object-read"
MOCK = os.path.join(os.path.dirname(__file__), "..", "..", "web", "mock")


class Clock(object):
    def __init__(self):
        self.time = float(T0)

    def __call__(self):
        return self.time


class Env(object):
    def __init__(self, tmp_path):
        self.clock = Clock()
        self.app = FakeApp(tmp_path, now=self.clock)
        self.transport = Transport()
        self.service = detect_service.DetectService(self.app, transport=self.transport,
                                                    sleep=lambda seconds: None, lag=0)
        self.app.services["detect"] = self.service
        self.router = Router()
        routes.register(self.router)
        self._users = {}

    def user(self, role):
        if role not in self._users:
            record = self.app.auth.create_user("%s-user" % role, roles=[role])
            self._users[role] = Principal("user", user_id=record.id, username="%s-user" % role)
        return self._users[role]

    def call(self, method, url, body=None, role=None, **options):
        principal = self.user(role) if role else None
        if isinstance(body, bytes):                     # sent as it is, not as JSON
            return call(self.app, self.router, method, url, None, principal=principal,
                        body=body, **options)
        return call(self.app, self.router, method, url, body, principal=principal, **options)

    def ok(self, method, url, body=None, role=None, status=200, **options):
        response = self.call(method, url, body, role, **options)
        assert response.status == status, (response.status, response.json_body())
        return response.json_body()

    def refused(self, method, url, body=None, role=None, status=403, **options):
        response = self.call(method, url, body, role, **options)
        assert response.status == status, (response.status, response.json_body())
        return response.json_body()["error"]


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


def doc(text=SPEC_RULE, **changes):
    found = yaml.safe_load(text)
    found.update(changes)
    return found


def fixture_keys(name, *path):
    """Keys of an example response in web/mock, or None when it is not there."""
    try:
        with open(os.path.join(MOCK, name)) as handle:
            found = json.load(handle)
    except (OSError, ValueError):
        return None
    try:
        for step in path:
            found = found[step]
    except (IndexError, KeyError, TypeError):
        return None                     # the example has no such part (an empty list, say)
    return set(found) if isinstance(found, dict) else None


def has_keys(response, name, *path):
    """The response has the keys the web app's example of it has, as far as the example is
    one this test can be held to. The examples in web/mock are now captured from the real
    server over whatever the capture created (a pack rule carries `pack` and `version`,
    a sink a `description`), so only the keys that every such object has are required:
    the ones in `ALWAYS`."""
    wanted = fixture_keys(name, *path)
    if wanted is not None:
        wanted = wanted - OPTIONAL_KEYS
        assert wanted <= set(response), sorted(wanted - set(response))


OPTIONAL_KEYS = {"pack", "version", "data_sources", "false_positives", "investigation",
                 "description", "references", "runbook", "runbook_url", "author"}


# --------------------------------------------------------------------------- rules CRUD


def test_create_read_list_update_delete(env):
    created = env.ok("POST", "/v1/rules", doc(), status=201)
    has_keys(created, "POST_v1_rules.json")
    assert created["id"] == KEY_RULE and created["status"] == "active"
    assert created["type"] == "event" and created["mode"] == "stream"
    assert created["techniques"] == ["T1098.001"] and created["tactics"] == ["Persistence"]
    assert created["source_types"] == ["aws:cloudtrail"] and created["schedule"] == "every 1m"
    assert created["runbook_url"] == "https://example.com/runbooks/iam-keys"
    assert created["tests"][0] == {"name": "fires when the target differs", "expect": "alert",
                                   "expected_alerts": 1, "expected_groups": None, "events": 1}
    assert yaml.safe_load(created["yaml"])["tests"][0]["events"][0]["eventName"] == "CreateAccessKey"
    assert created["updated_by"] and created["exceptions_count"] == 0

    one = env.ok("GET", "/v1/rules/" + KEY_RULE)
    has_keys(one, "GET_v1_rules_ID.json")
    assert one["query"].startswith("_type=aws:cloudtrail") and one["window"] == "5m"

    env.ok("POST", "/v1/rules", doc(BULK_READ_RULE), status=201)
    listed = env.ok("GET", "/v1/rules")
    assert set(listed) >= {"items", "total", "next"} and listed["total"] == 2
    has_keys(listed["items"][0], "GET_v1_rules.json", "items", 0)
    assert [item["type"] for item in listed["items"]] == ["threshold", "event"]
    assert env.ok("GET", "/v1/rules?status=staging")["items"] == []
    assert [i["id"] for i in env.ok("GET", "/v1/rules?tag=attack.t1530")["items"]] == [READ_RULE]
    assert [i["id"] for i in env.ok("GET", "/v1/rules?q=access+key")["items"]] == [KEY_RULE]
    assert [i["id"] for i in env.ok("GET", "/v1/rules?type=threshold&severity=medium")["items"]] \
        == [READ_RULE]
    page = env.ok("GET", "/v1/rules?limit=1")
    assert len(page["items"]) == 1 and page["next"] == "o1"
    assert len(env.ok("GET", "/v1/rules?limit=1&cursor=o1")["items"]) == 1

    # What GET returned can be sent back, changed.
    one["severity"] = "critical"
    updated = env.ok("PUT", "/v1/rules/" + KEY_RULE, one)
    has_keys(updated, "PUT_v1_rules_ID.json")
    assert updated["severity"] == "critical" and updated["status"] == "active"
    stored = env.app.store.get("rules", KEY_RULE).body
    assert len(stored["tests"]) == 2 and stored["tests"][0]["events"]      # tests kept whole
    assert "yaml" not in stored and "hits_7d" not in stored

    deleted = env.ok("DELETE", "/v1/rules/" + KEY_RULE)
    assert deleted == {"deleted": True, "id": KEY_RULE}
    env.refused("GET", "/v1/rules/" + KEY_RULE, status=404)
    env.refused("DELETE", "/v1/rules/" + KEY_RULE, status=404)
    env.refused("PUT", "/v1/rules/" + KEY_RULE, doc(), status=404)


def test_rules_as_yaml(env):
    created = env.ok("POST", "/v1/rules", body=SPEC_RULE.encode("utf-8"),
                     headers={"content-type": "application/yaml"}, status=201)
    assert created["id"] == KEY_RULE and len(created["tests"]) == 2
    other = env.ok("POST", "/v1/rules", {"yaml": BULK_READ_RULE}, status=201)
    assert other["id"] == READ_RULE
    edited = created["yaml"].replace("severity: high", "severity: low")
    assert env.ok("PUT", "/v1/rules/" + KEY_RULE, {"yaml": edited})["severity"] == "low"
    env.refused("POST", "/v1/rules", body=b"id: [unclosed", status=400,
                headers={"content-type": "application/yaml"})


def test_invalid_rules_name_the_field(env):
    error = env.refused("POST", "/v1/rules", doc(severity="urgent", window="5 minutes"),
                        status=400)
    assert error["code"] == "invalid_rule" and error["field"] == "severity"
    assert [problem["field"] for problem in error["errors"]] == ["severity", "window"]
    error = env.refused("POST", "/v1/rules", doc(query="_type=a:b | nosuchstage"), status=400)
    assert error["field"] == "query" and isinstance(error["position"], int)
    env.refused("POST", "/v1/rules", ["not", "a", "rule"], status=400)
    env.ok("POST", "/v1/rules", doc(), status=201)
    assert env.refused("POST", "/v1/rules", doc(), status=409)["code"]
    error = env.refused("PUT", "/v1/rules/" + KEY_RULE, doc(id="another.rule-id"), status=400)
    assert error["field"] == "id"
    assert env.app.store.count("rules") == 1


def test_validate_and_test(env):
    good = env.ok("POST", "/v1/rules/validate", doc())
    has_keys(good, "POST_v1_rules_validate.json")
    assert good["valid"] and good["errors"] == []
    assert good["plan"]["mode"] == "stream" and good["plan"]["streaming"] is True
    assert any(w["field"] == "sinks" for w in good["warnings"])        # no such sink yet
    assert good["rule"]["dedup"] == "1h"
    bad = env.ok("POST", "/v1/rules/validate", doc(every="10m"))
    assert bad["valid"] is False and bad["errors"][0]["field"] == "every"
    assert env.app.store.count("rules") == 0

    report = env.ok("POST", "/v1/rules/test", doc())
    has_keys(report, "POST_v1_rules_test.json")
    has_keys(report["tests"][0], "POST_v1_rules_test.json", "tests", 0)
    assert report["passed"] == 2 and report["failed"] == 0
    assert [(t["expected"], t["actual"], t["passed"]) for t in report["tests"]] == [
        ("alert", "alert", True), ("no_alert", "no_alert", True)]
    wrong = doc()
    wrong["tests"][1]["expect"] = {"alerts": 1}
    report = env.ok("POST", "/v1/rules/test", wrong)
    assert report["failed"] == 1 and report["tests"][1]["actual"] == "no_alert"
    assert "expected 1 alert" in report["tests"][1]["message"]
    env.ok("POST", "/v1/rules", doc(), status=201)
    assert env.ok("POST", "/v1/rules/test", {"id": KEY_RULE})["passed"] == 2
    env.refused("POST", "/v1/rules/test", {"id": "no.such-rule"}, status=404)


# --------------------------------------------------------------------------- staging, promotion


def test_without_promote_a_new_rule_is_saved_in_staging(env):
    created = env.ok("POST", "/v1/rules", doc(), role="agent", status=201)
    assert created["status"] == "staging" and "staging" in created["notes"][0]
    assert env.app.store.get("rules", KEY_RULE).body["status"] == "staging"
    # ... and stays there whatever the caller asks for.
    again = env.ok("PUT", "/v1/rules/" + KEY_RULE, doc(status="active"), role="agent")
    assert again["status"] == "staging" and again["notes"]
    error = env.refused("POST", "/v1/rules/%s/promote" % KEY_RULE, role="agent")
    assert error["needs"] == ["rules:promote"]
    # Someone who may promote can.
    promoted = env.ok("POST", "/v1/rules/%s/promote" % KEY_RULE, role="detection_engineer")
    has_keys(promoted, "POST_v1_rules_ID_promote.json")
    assert promoted["status"] == "active" and promoted["tests_passed"] == 2
    assert promoted["promoted_by"] == "detection_engineer-user"
    assert promoted["promoted_at"] == iso(T0)
    env.refused("POST", "/v1/rules/no.such-rule/promote", role="detection_engineer", status=404)


def test_changing_an_active_rules_query_sends_it_back_to_staging(env):
    env.ok("POST", "/v1/rules", doc(), role="detection_engineer", status=201)
    assert env.app.store.get("rules", KEY_RULE).body["status"] == "active"
    # A change of wording keeps it active.
    kept = env.ok("PUT", "/v1/rules/" + KEY_RULE, doc(description="Clearer words."), role="agent")
    assert kept["status"] == "active" and "notes" not in kept
    # A change of what it detects does not.
    query = ("_type=aws:cloudtrail eventName=CreateAccessKey\n"
             "| where `userIdentity.userName` != `requestParameters.userName`")
    demoted = env.ok("PUT", "/v1/rules/" + KEY_RULE, doc(query=query), role="agent")
    assert demoted["status"] == "staging" and "went back to staging" in demoted["notes"][0]
    assert env.app.store.get("rules", KEY_RULE).body["query"] == query
    # With the permission the same change leaves the rule active.
    env.ok("POST", "/v1/rules/%s/promote" % KEY_RULE, role="detection_engineer")
    stays = env.ok("PUT", "/v1/rules/" + KEY_RULE, doc(window="10m", status="active"),
                   role="detection_engineer")
    assert stays["status"] == "active" and stays["window"] == "10m"
    for change in ({"severity": "low"}, {"sinks": []}, {"group_by": []}, {"dedup": "5m"}):
        env.ok("POST", "/v1/rules/%s/promote" % KEY_RULE, role="detection_engineer")
        assert env.ok("PUT", "/v1/rules/" + KEY_RULE, doc(window="10m", **change),
                      role="agent")["status"] == "staging", change


def test_pausing_and_deleting_active_rules_need_promote(env):
    env.ok("POST", "/v1/rules", doc(), role="detection_engineer", status=201)
    error = env.refused("PUT", "/v1/rules/" + KEY_RULE, doc(status="paused"), role="agent")
    assert "rules:promote" in error["message"]
    env.refused("DELETE", "/v1/rules/" + KEY_RULE, role="agent")
    assert env.app.store.get("rules", KEY_RULE).body["status"] == "active"
    env.ok("PUT", "/v1/rules/" + KEY_RULE, doc(status="paused"), role="detection_engineer")
    env.refused("DELETE", "/v1/rules/" + KEY_RULE, role="agent")          # paused: still not
    env.ok("PUT", "/v1/rules/" + KEY_RULE, doc(status="staging"), role="detection_engineer")
    assert env.ok("DELETE", "/v1/rules/" + KEY_RULE, role="agent")["deleted"] is True


def test_promotion_is_refused_when_an_inline_test_fails(env):
    wrong = doc(status="staging")
    wrong["tests"][0]["expect"] = {"alerts": 3}
    env.ok("POST", "/v1/rules", wrong, status=201)
    error = env.refused("POST", "/v1/rules/%s/promote" % KEY_RULE, status=409)
    assert error["code"] == "tests_failed" and error["tests"][0]["name"]
    assert env.app.store.get("rules", KEY_RULE).body["status"] == "staging"


def test_route_refusals_without_permission(env):
    env.ok("POST", "/v1/rules", doc(), status=201)
    for method, url, body in [
            ("POST", "/v1/rules", doc(BULK_READ_RULE)),
            ("PUT", "/v1/rules/" + KEY_RULE, doc()),
            ("DELETE", "/v1/rules/" + KEY_RULE, None),
            ("POST", "/v1/rules/test", doc()),
            ("POST", "/v1/rules/sync", None),
            ("POST", "/v1/rules/%s/promote" % KEY_RULE, None),
            ("POST", "/v1/rules/%s/backtest" % KEY_RULE, {}),
            ("POST", "/v1/rules/%s/exceptions" % KEY_RULE, {"filter": "a=b", "reason": "x"}),
            ("DELETE", "/v1/rules/%s/exceptions/exc_1" % KEY_RULE, None),
            ("PATCH", "/v1/alerts/alr_1", {"status": "closed"}),
            ("PATCH", "/v1/alerts", {"ids": ["alr_1"], "status": "closed"}),
            ("POST", "/v1/sinks", {"name": "x", "type": "slack", "config": {}}),
            ("PUT", "/v1/sinks/snk_1", {}),
            ("DELETE", "/v1/sinks/snk_1", None),
            ("POST", "/v1/sinks/snk_1/test", None)]:
        error = env.refused(method, url, body, role="reader")
        assert error["code"] == "forbidden" and error["needs"], (method, url)
    # A reader reads.
    for url in ("/v1/rules", "/v1/rules/" + KEY_RULE, "/v1/rules/coverage", "/v1/rules/noise",
                "/v1/rules/%s/exceptions" % KEY_RULE, "/v1/alerts"):
        env.ok("GET", url, role="reader")
    env.ok("POST", "/v1/rules/validate", doc(), role="reader")
    # An ingest key reads nothing here; an analyst triages but does not write rules.
    env.refused("GET", "/v1/rules", role="ingest")
    env.refused("GET", "/v1/alerts", role="ingest")
    env.refused("POST", "/v1/rules", doc(BULK_READ_RULE), role="analyst")
    env.refused("POST", "/v1/rules/sync", role="agent")
    assert env.app.store.count("rules") == 1
    # Without the service the routes say so.
    del env.app.services["detect"]
    assert env.refused("GET", "/v1/rules", status=503)["code"]


# --------------------------------------------------------------------------- exceptions


def test_exceptions(env):
    env.ok("POST", "/v1/rules", doc(), status=201)
    base = "/v1/rules/%s/exceptions" % KEY_RULE
    made = env.ok("POST", base, {"filter": "userIdentity.userName=alice", "author": "mallory",
                                 "reason": "The deploy pipeline does this.",
                                 "expires_at": "2027-03-18T12:00:00Z"},
                  role="detection_engineer", status=201)    # an active rule: rules:promote
    has_keys(made, "POST_v1_rules_ID_exceptions.json")
    assert made["author"] == "detection_engineer-user" and made["rule_id"] == KEY_RULE
    assert made["author"] != "mallory"
    assert made["expires_at"] == "2027-03-18T12:00:00.000Z" and made["id"].startswith("exc_")
    listed = env.ok("GET", base)
    assert listed["total"] == 1
    has_keys(listed["items"][0], "GET_v1_rules_ID_exceptions.json", "items", 0)
    assert env.ok("GET", "/v1/rules/" + KEY_RULE)["exceptions_count"] == 1
    # It is applied from now on.
    env.clock.time = T0 + 700
    env.service.observe(key_event(650, actor="alice", _id="k1"))
    env.service.observe(key_event(651, actor="bob", _id="k2"))
    assert [d["group"]["userIdentity.arn"] for d in env.service.tick(T0 + 720)] == [arn("bob")]

    for body, field in [({"filter": "a=b | stats count()", "reason": "x"}, "filter"),
                        ({"filter": "a=b"}, "reason"),
                        ({"filter": "*", "reason": "x"}, "filter"),
                        ({"filter": "a=b", "reason": "x", "expires_at": "soon"}, "expires_at"),
                        ({"filter": "a=b", "reason": "x", "expires_at": "2020-01-01T00:00:00Z"},
                         "expires_at")]:
        assert env.refused("POST", base, body, status=400)["field"] == field, body
    env.refused("POST", "/v1/rules/no.such-rule/exceptions",
                {"filter": "a=b", "reason": "x"}, status=404)
    env.refused("GET", "/v1/rules/no.such-rule/exceptions", status=404)
    env.refused("DELETE", "/v1/rules/another.rule/exceptions/" + made["id"], status=404)
    gone = env.ok("DELETE", base + "/" + made["id"])
    assert gone == {"deleted": True, "id": made["id"]}
    assert env.ok("GET", base)["items"] == []
    # Deleting a rule removes its exceptions.
    env.ok("POST", base, {"filter": "a=b", "reason": "x"}, status=201)
    env.ok("DELETE", "/v1/rules/" + KEY_RULE)
    assert env.app.store.count("rule_exceptions") == 0


# --------------------------------------------------------------------------- backtest, sync, reports


def test_backtest(env):
    env.ok("POST", "/v1/rules", doc(), status=201)
    env.app.engine.create_index("main")
    env.app.engine.add("main", [key_event(-86400 + 60, actor="alice", _id="a"),
                                key_event(-3600, actor="bob", _id="b"),
                                key_event(-3590, actor="bob", target="bob", _id="c")])
    found = env.ok("POST", "/v1/rules/%s/backtest" % KEY_RULE,
                   {"start": iso(T0 - 2 * 86400), "end": iso(T0)})
    has_keys(found, "POST_v1_rules_ID_backtest.json")
    assert found["rule_id"] == KEY_RULE and found["would_raise"] == 2
    assert found["range"] == {"start": iso(T0 - 2 * 86400), "end": iso(T0)}
    assert [(day["day"], day["alerts"]) for day in found["by_day"]] == [
        ("2026-12-18T00:00:00Z", 0), ("2026-12-19T00:00:00Z", 1), ("2026-12-20T00:00:00Z", 1)]
    assert found["events_scanned"] == 3 and isinstance(found["took_ms"], int)
    assert found["samples"][0]["group_value"] == arn("alice") and found["samples"][0]["count"] == 1
    assert found["notes"]
    # Nothing was written.
    assert env.app.store.count("detections") == 0 and env.app.store.count("alerts") == 0
    # The default range is the last 7 days; `days` and relative times work too.
    assert env.ok("POST", "/v1/rules/%s/backtest" % KEY_RULE)["would_raise"] == 2
    assert env.ok("POST", "/v1/rules/%s/backtest" % KEY_RULE, {"days": 0.5})["would_raise"] == 1
    assert env.ok("POST", "/v1/rules/%s/backtest" % KEY_RULE,
                  {"range": {"start": "-2h", "end": "now"}})["would_raise"] == 1
    # An unsaved edit can be tried before it is saved.
    edit = doc(query="_type=aws:cloudtrail eventName=CreateAccessKey", group_by=[])
    assert env.ok("POST", "/v1/rules/%s/backtest" % KEY_RULE,
                  {"rule": edit, "days": 2})["would_raise"] == 2
    assert env.app.store.get("rules", KEY_RULE).body["group_by"] == ["userIdentity.arn"]
    for body, field in [({"start": "yesterday-ish"}, "start"), ({"days": -1}, "days"),
                        ({"start": iso(T0), "end": iso(T0 - 60)}, "end"),
                        ({"start": iso(T0 - 400 * 86400)}, "start")]:           # over a year
        assert env.refused("POST", "/v1/rules/%s/backtest" % KEY_RULE, body,
                           status=400)["field"] == field
    env.refused("POST", "/v1/rules/no.such-rule/backtest", {}, status=404)


def _zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return buffer.getvalue()


def test_sync(env):
    archive = _zip({"rules/key.yaml": SPEC_RULE, "rules/read.yaml": BULK_READ_RULE})
    headers = {"content-type": "application/zip"}
    done = env.ok("POST", "/v1/rules/sync?commit=9f3c2ab", body=archive, headers=headers,
                  role="detection_engineer")
    has_keys(done, "POST_v1_rules_sync.json")
    assert (done["created"], done["updated"], done["deleted"], done["unchanged"]) == (2, 0, 0, 0)
    assert done["errors"] == [] and done["commit"] == "9f3c2ab" and done["synced_at"] == iso(T0)
    assert sorted(done["changes"]["created"]) == [KEY_RULE, READ_RULE]
    assert env.ok("GET", "/v1/rules")["total"] == 2
    assert sorted(rule.id for rule in env.service.rules()) == [KEY_RULE, READ_RULE]

    # One bad rule: nothing changes, and every problem is listed.
    bad = _zip({"rules/key.yaml": SPEC_RULE.replace("severity: high", "severity: low"),
                "rules/broken.yaml": "id: x.y.z\nname: Broken\nseverity: urgent\nquery: '*'\n"})
    error = env.refused("POST", "/v1/rules/sync", body=bad, headers=headers, status=400)
    assert error["code"] == "invalid_rules"
    assert error["errors"] == [{"file": "rules/broken.yaml", "field": "severity",
                                "message": error["errors"][0]["message"]}]
    assert env.app.store.get("rules", KEY_RULE).body["severity"] == "high"
    assert env.ok("GET", "/v1/rules")["total"] == 2

    unsafe = _zip({"rules/key.yaml": SPEC_RULE, "../../etc/rule.yaml": SPEC_RULE})
    assert env.refused("POST", "/v1/rules/sync", body=unsafe, headers=headers,
                       status=400)["code"] == "unsafe_archive"
    assert env.refused("POST", "/v1/rules/sync", body=b"not an archive", headers=headers,
                       status=400)["code"] == "bad_archive"

    # A dry run, as base64 in JSON; then the same file from a form.
    import base64
    smaller = _zip({"rules/key.yaml": SPEC_RULE})
    dry = env.ok("POST", "/v1/rules/sync?dry_run=true",
                 {"archive": base64.b64encode(smaller).decode("ascii")})
    assert dry["applied"] is False and dry["deleted"] == 1 and dry["unchanged"] == 1
    assert env.ok("GET", "/v1/rules")["total"] == 2
    boundary = "xxBOUNDARYxx"
    form = (b"--" + boundary.encode() + b"\r\nContent-Disposition: form-data; name=\"file\"; "
            b"filename=\"rules.zip\"\r\nContent-Type: application/zip\r\n"
            b"Content-Transfer-Encoding: binary\r\n\r\n" + smaller + b"\r\n--"
            + boundary.encode() + b"--\r\n")
    kept = env.ok("POST", "/v1/rules/sync?prune=false", body=form,
                  headers={"content-type": "multipart/form-data; boundary=" + boundary})
    assert kept["applied"] and kept["deleted"] == 0 and kept["unchanged"] == 1


def test_coverage_and_noise(env):
    env.ok("POST", "/v1/rules", doc(), status=201)
    env.ok("POST", "/v1/rules", doc(BULK_READ_RULE, status="staging"), status=201)
    found = env.ok("GET", "/v1/rules/coverage")
    has_keys(found, "GET_v1_rules_coverage.json")
    has_keys(found["summary"], "GET_v1_rules_coverage.json", "summary")
    persistence = [column for column in found["tactics"] if column["id"] == "TA0003"][0]
    has_keys(persistence, "GET_v1_rules_coverage.json", "tactics", 0)
    has_keys(persistence["techniques"][0], "GET_v1_rules_coverage.json", "tactics", 0,
             "techniques", 0)
    assert persistence["name"] == "Persistence"
    assert persistence["techniques"][0]["id"] == "T1098.001"
    assert persistence["techniques"][0]["rules_active"] == 1
    assert found["summary"]["tactics_covered"] == 1 and found["summary"]["tactics_total"] == 14
    assert [gap["id"] for gap in found["gaps"]["techniques_without_active_rule"]] == ["T1530"]

    env.clock.time = T0 + 700
    for number in range(3):
        env.service.observe(key_event(650 + number, actor="user%d" % number, _id="k%d" % number))
    env.clock.time = T0 + 730
    env.service.tick(T0 + 720)
    noise = env.ok("GET", "/v1/rules/noise")
    assert [(row["rule_id"], row["alerts"]) for row in noise["rules"]] == [(KEY_RULE, 3)]
    assert noise["rules"][0]["false_positive_rate"] is None
    listed = {item["id"]: item for item in env.ok("GET", "/v1/rules")["items"]}
    assert listed[KEY_RULE]["hits_7d"] == 3 and listed[KEY_RULE]["last_fired_at"] == iso(T0 + 720)
    assert listed[KEY_RULE]["noise"] == {"alerts_per_day": 0.43, "false_positive_share": 0.0}
    assert listed[READ_RULE]["hits_7d"] == 0


# --------------------------------------------------------------------------- alerts


def _three_alerts(env):
    """Three people make keys for someone else: three alerts of the spec rule."""
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    env.clock.time = T0 + 700
    for number, actor in enumerate(("alice", "bob", "carol")):
        env.service.observe(key_event(650 + number, actor=actor, _id="k%d" % number))
    env.service.tick(T0 + 720)
    env.service.drain()
    env.clock.time = T0 + 730
    return env.ok("GET", "/v1/alerts")["items"]


def test_alert_list_and_page(env):
    items = _three_alerts(env)
    listed = env.ok("GET", "/v1/alerts")
    assert listed["total"] == 3 and listed["next"] is None and len(items) == 3
    has_keys(items[0], "GET_v1_alerts.json", "items", 0)
    first = [item for item in items if item["group_value"] == arn("alice")][0]
    assert first["status"] == "open" and first["severity"] == "high" and first["count"] == 1
    assert first["rule_id"] == KEY_RULE and first["group_field"] == "userIdentity.arn"
    assert first["title"] == "Access key created for deploy-bot by " + arn("alice")
    assert first["source_type"] == "aws:cloudtrail" and first["created_at"] == iso(T0 + 720)
    assert first["first_event_at"] == iso(T0 + 650) and first["case_id"] is None
    assert first["entities"] == [{"kind": first["entities"][0]["kind"],
                                  "field": "userIdentity.arn", "value": arn("alice")}]
    assert "attack.t1098.001" in first["tags"]

    page = env.ok("GET", "/v1/alerts/" + first["id"], role="reader")
    has_keys(page, "GET_v1_alerts_ID.json")
    has_keys(page["why"], "GET_v1_alerts_ID.json", "why")
    assert page["why"]["query"].startswith("_type=aws:cloudtrail")
    assert page["why"]["window"] == "5m" and page["why"]["count"] == 1
    assert page["sample_events"][0]["_id"] == "k0"
    assert page["runbook_url"] == "https://example.com/runbooks/iam-keys"
    assert page["fields"] == [{"label": "Source IP", "value": page["fields"][0]["value"]}]
    assert page["notes"] == [] and page["earlier"] == []
    env.refused("GET", "/v1/alerts/alr_missing", status=404)

    # Filters and pages.
    assert env.ok("GET", "/v1/alerts?status=closed")["items"] == []
    assert env.ok("GET", "/v1/alerts?status=open,closed&severity=high")["total"] == 3
    assert env.ok("GET", "/v1/alerts?severity=low")["total"] == 0
    assert env.ok("GET", "/v1/alerts?rule_id=" + KEY_RULE)["total"] == 3
    assert env.ok("GET", "/v1/alerts?tag=attack.persistence")["total"] == 3
    assert env.ok("GET", "/v1/alerts?start=%s" % iso(T0 + 721))["total"] == 0
    assert env.ok("GET", "/v1/alerts?start=-1h&end=now")["total"] == 3
    one = env.ok("GET", "/v1/alerts?limit=2")
    assert len(one["items"]) == 2 and one["next"] and one["total"] == 3
    rest = env.ok("GET", "/v1/alerts?limit=2&cursor=" + one["next"])
    assert len(rest["items"]) == 1 and rest["next"] is None
    assert {i["id"] for i in one["items"] + rest["items"]} == {i["id"] for i in items}
    assert env.refused("GET", "/v1/alerts?start=whenever", status=400)["field"] == "start"


def test_alert_triage(env):
    items = _three_alerts(env)
    first, second, third = [item["id"] for item in items]
    url = "/v1/alerts/" + first

    seen = env.ok("PATCH", url, {"action": "acknowledge"}, role="analyst")
    has_keys(seen, "PATCH_v1_alerts_ID.json")
    assert seen["status"] == "acknowledged" and seen["acknowledged_at"] == iso(T0 + 730)
    assert seen["acknowledged_by"] == "analyst-user" and seen["closed_at"] is None

    env.clock.time = T0 + 800
    mine = env.ok("PATCH", url, {"assignee": "analyst-user", "note": " Looking at it. "},
                  role="analyst")
    assert mine["assignee"] == "analyst-user" and mine["status"] == "acknowledged"
    assert mine["notes"] == [{"id": "n1", "author": "analyst-user", "text": "Looking at it.",
                              "time": iso(T0 + 800), "at": iso(T0 + 800)}]
    has_keys(mine["notes"][0], "GET_v1_alerts_ID.json", "notes", 0)

    env.clock.time = T0 + 900
    done = env.ok("PATCH", url, {"status": "closed", "verdict": "false_positive",
                                 "note": "The deploy pipeline."}, role="analyst")
    assert done["status"] == "closed" and done["closed_at"] == iso(T0 + 900)
    assert done["resolution"] == "false_positive" and done["verdict"] == "false_positive"
    assert done["closed_by"] == "analyst-user" and len(done["notes"]) == 2
    assert done["acknowledged_at"] == iso(T0 + 730)                    # kept from before
    stored = env.app.store.get("alerts", first).body
    assert stored["status"] == "closed" and stored["resolution"] == "false_positive"

    again = env.ok("PATCH", url, {"action": "reopen", "resolution": None, "assignee": None})
    assert again["status"] == "open" and again["closed_at"] is None
    assert again["resolution"] is None and again["assignee"] is None
    linked = env.ok("PATCH", url, {"case_id": "case_42"})
    assert linked["case_id"] == "case_42"
    assert env.ok("GET", "/v1/alerts?assignee=none")["total"] == 3

    # The false-positive rate of the rule follows the verdicts.
    env.ok("PATCH", url, {"status": "closed", "verdict": "false_positive"})
    env.ok("PATCH", "/v1/alerts/" + second, {"status": "closed", "verdict": "true_positive"})
    noise = env.ok("GET", "/v1/rules/noise")["rules"][0]
    assert noise["alerts"] == 3 and noise["false_positive"] == 1 and noise["judged"] == 2
    assert noise["false_positive_rate"] == 0.5

    for body, field in [({"status": "resolved"}, "status"), ({"verdict": "meh"}, "verdict"),
                        ({"severity": "low"}, "severity"), ({"note": "  "}, "note"),
                        ({"assignee": 7}, "assignee"), ({"action": "explode"}, "action"),
                        ({"verdict": "benign", "resolution": "true_positive"}, "verdict")]:
        error = env.refused("PATCH", "/v1/alerts/" + third, body, status=400)
        assert error["field"] == field, body
    env.refused("PATCH", "/v1/alerts/" + third, {}, status=400)
    env.refused("PATCH", "/v1/alerts/alr_missing", {"status": "closed"}, status=404)
    assert env.ok("GET", "/v1/alerts/" + third)["status"] == "open"
    # A reader may look but not triage.
    env.refused("PATCH", "/v1/alerts/" + third, {"status": "closed"}, role="reader")
    assert env.ok("GET", "/v1/alerts/" + third)["status"] == "open"


def test_alert_bulk_change(env):
    ids = [item["id"] for item in _three_alerts(env)]
    done = env.ok("PATCH", "/v1/alerts", {"ids": ids + ["alr_missing", ids[0]],
                                           "status": "closed", "verdict": "benign",
                                           "note": "A planned key rotation."}, role="analyst")
    assert done["updated"] == 3 and len(done["items"]) == 3
    assert done["failed"] == [{"id": "alr_missing", "error": "No such alert."}]
    assert {item["status"] for item in done["items"]} == {"closed"}
    assert {item["resolution"] for item in done["items"]} == {"benign"}
    assert all(item["notes_count"] == 1 for item in done["items"])     # once, not twice
    assert env.ok("GET", "/v1/alerts?status=closed")["total"] == 3
    # A wrong change is refused before anything happens.
    error = env.refused("PATCH", "/v1/alerts", {"ids": ids, "status": "gone"}, status=400)
    assert error["field"] == "status"
    for body in ({"status": "open"}, {"ids": [], "status": "open"}, {"ids": "all"},
                 {"ids": [1, 2], "status": "open"}):
        assert env.refused("PATCH", "/v1/alerts", body, status=400)["field"] == "ids"
    assert env.ok("GET", "/v1/alerts?status=closed")["total"] == 3
    again = env.ok("PATCH", "/v1/alerts", {"ids": ids[:2], "action": "reopen"})
    assert again["updated"] == 2 and env.ok("GET", "/v1/alerts?status=open")["total"] == 2


def test_staging_rules_raise_no_alerts(env):
    env.ok("POST", "/v1/rules", doc(status="staging", sinks=[]), status=201)
    env.clock.time = T0 + 700
    env.service.observe(key_event(650, actor="alice", _id="k0"))
    found = env.service.tick(T0 + 720)
    assert len(found) == 1 and found[0]["status"] == "staging"
    assert env.ok("GET", "/v1/alerts")["items"] == []
    assert env.app.store.count("detections") == 1
    assert env.ok("GET", "/v1/rules/" + KEY_RULE)["hits_7d"] == 1      # what it would raise


# --------------------------------------------------------------------------- sinks

HOOK = "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXX"


def _sink(name="secops-slack", **changes):
    body = {"name": name, "type": "slack", "config": {"webhook_url": HOOK}}
    body.update(changes)
    return body


def test_sinks_crud_never_shows_the_secret(env):
    made = env.ok("POST", "/v1/sinks", _sink(min_severity="medium"), status=201)
    has_keys(made, "POST_v1_sinks.json")
    assert made["id"].startswith("snk_") and made["name"] == "secops-slack"
    assert made["kind"] == "slack" and made["type"] == "slack" and made["status"] == "healthy"
    assert made["routes"] == [{"severity": ["critical", "high", "medium"]}]
    assert made["failures_24h"] == 0 and made["last_delivery_at"] is None
    assert made["config"]["webhook_url"] and made["config"]["webhook_url"] != HOOK
    url = "/v1/sinks/" + made["id"]

    listed = env.ok("GET", "/v1/sinks", role="reader")
    assert listed["total"] == 1 and listed["next"] is None
    has_keys(listed["items"][0], "GET_v1_sinks.json", "items", 0)
    one = env.ok("GET", url)
    has_keys(one, "GET_v1_sinks_ID.json")

    # What GET returned is sent back with one change: the secret is kept.
    one["routes"] = [{"severity": ["critical", "high"]}]
    one.pop("min_severity")
    changed = env.ok("PUT", url, one)
    has_keys(changed, "PUT_v1_sinks_ID.json")
    assert changed["min_severity"] == "high"
    assert changed["routes"] == [{"severity": ["critical", "high"]}]
    assert env.app.store.reveal("sinks", made["id"]).body["config"]["webhook_url"] == HOOK
    for response in (made, listed, one, changed):
        assert HOOK not in json.dumps(response)

    # Refusals name the field.
    for body, field in [(_sink("other", type="carrier-pigeon"), "type"),
                        (_sink("other", config=None), "config"),
                        (_sink("other", config={"webhook_url": "http://198.51.100.9/hook"}),
                         "webhook_url"),
                        (_sink("other", min_severity="loud"), "min_severity")]:
        error = env.refused("POST", "/v1/sinks", body, status=400)
        assert error["code"] == "invalid_sink" and error["field"] == field, (body, error)
    env.refused("POST", "/v1/sinks", _sink(), status=409)             # the name is taken
    env.refused("PUT", url, _sink(config={"webhook_url": "not a url"}), status=400)
    assert env.app.store.count("sinks") == 1
    env.refused("GET", "/v1/sinks/snk_missing", status=404)
    env.refused("PUT", "/v1/sinks/snk_missing", _sink(), status=404)
    env.refused("POST", "/v1/sinks/snk_missing/test", status=404)

    assert env.ok("DELETE", url) == {"deleted": True, "id": made["id"]}
    env.refused("DELETE", url, status=404)
    assert env.ok("GET", "/v1/sinks")["items"] == []


def test_sink_test_goes_through_the_injected_transport(env):
    made = env.ok("POST", "/v1/sinks", _sink(), status=201)
    url = "/v1/sinks/%s/test" % made["id"]
    sent = env.ok("POST", url)
    has_keys(sent, "POST_v1_sinks_ID_test.json")
    assert sent["delivered"] is True and sent["status"] == 200 and sent["fix"] is None
    assert "secops-slack" in sent["detail"] and sent["attempts"] == 1
    assert len(env.transport.requests) == 1
    assert env.transport.requests[0].url == HOOK              # the real address, server side
    assert HOOK not in json.dumps(sent)

    # A destination that keeps failing: said plainly, with what to do.
    env.transport.answers = [500] * 20
    failed = env.ok("POST", url)
    assert failed["delivered"] is False and failed["status"] == 500 and failed["fix"]
    assert "not delivered" in failed["detail"] and HOOK not in json.dumps(failed)
    env.transport.answers = [404]
    assert "address" in env.ok("POST", url)["fix"]
    # A test changes no alert and raises none.
    assert env.ok("GET", "/v1/alerts")["items"] == []
    # An analyst cannot send one; someone who manages sinks can.
    env.refused("POST", url, role="analyst")
    count = len(env.transport.requests)
    env.transport.answers = []
    assert env.ok("POST", url, role="admin")["delivered"] is True
    assert len(env.transport.requests) == count + 1


def test_sink_types_and_a_preview_that_sends_nothing(env):
    types = env.ok("GET", "/v1/sink-types", role="reader")
    names = [item["type"] for item in types["items"]]
    assert names == sorted(names) and types["total"] == len(names) >= 14
    assert {"slack", "pagerduty", "webhook", "email", "jira"} <= set(names)
    slack = types["items"][names.index("slack")]
    assert slack["label"] and slack["summary"] and slack["transport"]
    hook = [field for field in slack["fields"] if field["name"] == "webhook_url"][0]
    assert hook["secret"] is True and hook["type"] == "url" and hook["help"]
    pager = types["items"][names.index("pagerduty")]
    assert [field["name"] for field in pager["fields"] if field["required"]]

    # With nothing but the type: the type's example config and the built-in sample.
    shown = env.ok("POST", "/v1/sinks/preview", {"type": "slack"})
    assert shown["ok"] is True and shown["title"] and shown["body_format"] == "slack"
    assert shown["request"]["method"] == "POST"
    # With the form's own config: the secret address is hidden in what comes back.
    mine = env.ok("POST", "/v1/sinks/preview", {"type": "slack", "config": {"webhook_url": HOOK}})
    assert mine["ok"] is True and HOOK not in json.dumps(mine)
    # A rule author tries a title template; a broken one is an answer, not an error.
    titled = env.ok("POST", "/v1/sinks/preview", {
        "type": "webhook", "rule": {"alert": {"title": "Trail deleted by {{ group_value }}"}}})
    assert titled["ok"] is True and titled["title"].startswith("Trail deleted by")
    broken = env.ok("POST", "/v1/sinks/preview", {
        "type": "slack", "rule": {"alert": {"title": "{{ nope( }}"}}})
    assert broken["ok"] is False and broken["error"]["message"]
    unknown = env.ok("POST", "/v1/sinks/preview", {"type": "carrier-pigeon"})
    assert unknown["ok"] is False
    assert len(env.transport.requests) == 0                        # nothing was sent
    for bad in ({}, {"type": ""}, {"type": "slack", "config": "x"},
                {"type": "slack", "action": "explode"}, {"type": "slack", "extra": 1}):
        assert env.call("POST", "/v1/sinks/preview", bad).status == 400, bad


def test_alerts_are_delivered_to_the_rules_sinks(env):
    sink = env.ok("POST", "/v1/sinks", _sink(), status=201)
    other = env.ok("POST", "/v1/sinks", _sink("audit-channel"), status=201)
    env.ok("POST", "/v1/rules", doc(), status=201)                    # sinks: [secops-slack]
    assert env.ok("POST", "/v1/rules/validate", doc())["warnings"] == []
    env.clock.time = T0 + 700
    env.service.observe(key_event(650, actor="alice", _id="k0"))
    env.service.tick(T0 + 720)
    env.service.drain()
    assert [request.url for request in env.transport.requests] == [HOOK]
    alert = env.ok("GET", "/v1/alerts")["items"][0]
    page = env.ok("GET", "/v1/alerts/" + alert["id"])
    assert [(d["sink_id"], d["sink_name"], d["status"]) for d in page["deliveries"]] == [
        (sink["id"], "secops-slack", "delivered")]
    has_keys(page["deliveries"][0], "GET_v1_alerts_ID.json", "deliveries", 0)
    assert HOOK not in json.dumps(page)
    assert env.ok("GET", "/v1/sinks/" + sink["id"])["last_delivery_at"]
    assert env.ok("GET", "/v1/sinks/" + other["id"])["last_delivery_at"] is None

    # A staging rule delivers nowhere.
    env.ok("PUT", "/v1/rules/" + KEY_RULE, doc(status="staging"))
    env.clock.time = T0 + 4400
    env.service.observe(key_event(4350, actor="bob", _id="k1"))
    assert len(env.service.tick(T0 + 4380)) == 1
    env.service.drain()
    assert len(env.transport.requests) == 1


def test_the_module_registers_with_the_other_route_modules():
    from trailgrep.api.routes import load_all
    report = load_all(Router())
    assert report["detections"] == "ok"
    mine = ("/v1/rules", "/v1/alerts", "/v1/sinks")
    assert [text for text in report.values()
            if "registered twice" in text and any(path in text for path in mine)] == []
    router = Router()
    routes.register(router)
    wanted = {("GET", "/v1/rules"), ("POST", "/v1/rules"), ("POST", "/v1/rules/validate"),
              ("POST", "/v1/rules/test"), ("POST", "/v1/rules/sync"),
              ("GET", "/v1/rules/coverage"), ("GET", "/v1/rules/{id}"),
              ("PUT", "/v1/rules/{id}"), ("DELETE", "/v1/rules/{id}"),
              ("POST", "/v1/rules/{id}/promote"), ("POST", "/v1/rules/{id}/backtest"),
              ("GET", "/v1/rules/{id}/exceptions"), ("POST", "/v1/rules/{id}/exceptions"),
              ("DELETE", "/v1/rules/{id}/exceptions/{eid}"), ("GET", "/v1/alerts"),
              ("PATCH", "/v1/alerts"), ("GET", "/v1/alerts/{id}"), ("PATCH", "/v1/alerts/{id}"),
              ("GET", "/v1/sinks"), ("POST", "/v1/sinks"), ("GET", "/v1/sinks/{id}"),
              ("PUT", "/v1/sinks/{id}"), ("DELETE", "/v1/sinks/{id}"),
              ("POST", "/v1/sinks/{id}/test"), ("GET", "/v1/sink-types"),
              ("POST", "/v1/sinks/preview")}
    found = {(route.method, route.pattern) for route in router.routes()}
    assert wanted <= found, sorted(wanted - found)
    for route in router.routes():
        assert route.permission, route.pattern                    # nothing is left open
        reads = ("/v1/rules/validate", "/v1/rules/test", "/v1/rules/{id}/backtest",
                 "/v1/sinks/preview")
        if route.method != "GET" and route.pattern not in reads:      # these change nothing
            assert route.audit and "." in route.audit, route.pattern
