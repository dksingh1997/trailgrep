"""Every place that shows or counts alerts holds an alert of the audit log to `audit:read`.

`tests/detect/test_detect_built_in_index_alerts.py` says who is shown such an alert in the
alert list. An alert is read in many other places: when it is changed, in the figures
beside its rule, in system health, on Home, in a search of `_detections`, in the runs of
a playbook, in the evidence of a compliance pack. Each of them asked whether the caller's
roles limit indexes, rows or fields, and showed or counted every alert when they do not.
A role that holds `*` is not limited in that sense and still reads no built-in index.

Three callers hold the index pattern `*` and every permission but these: the auditor
lacks `usage:read`, and triage lacks `audit:read` as well. The whole server answers
(every route module, every service), through `App.handle`.
"""

import itertools
import re

import pytest
from built_in_world import (ADDRESSES, EVENTS, RULE, WHO, audit_event, by_search, opened,
                            people, rule_doc, run, says)
from scope_world import whole_app

from detect_fixtures import T0

from trailgrep.detect.alerting import iso

RANGE = {"start": iso(T0 - 86400), "end": iso(T0 + 86400), "limit": 200}


@pytest.fixture
def app(tmp_path, logs, clock):
    made = whole_app(tmp_path, logs, clock)
    yield made
    made.close()


@pytest.fixture
def staff(app, admin):
    return people(app, admin)


@pytest.fixture
def alert_id(app, admin, staff, clock):
    """One alert of a rule that reads `_audit`, with sample events."""
    return by_search(app, admin, clock, "events")[0]


def stored(app, alert_id):
    return app.store.get("alerts", alert_id).body


# -- changing an alert -----------------------------------------------------------------------


@pytest.mark.parametrize("change", [
    {"action": "acknowledge"}, {"note": "seen"}, {"assignee": "triage@example.com"},
    {"action": "close", "resolution": "false_positive"}], ids=lambda change: sorted(change)[0])
def test_an_alert_that_is_not_shown_cannot_be_changed(app, staff, alert_id, change):
    before = stored(app, alert_id)
    answer = staff["triage"].patch("/v1/alerts/" + alert_id, change)
    assert answer.status == 404 and not says(answer)
    many = staff["triage"].patch("/v1/alerts", dict(change, ids=[alert_id]))
    assert many.status == 200 and not says(many), many.data()
    assert many.json_body()["failed"] == [{"id": alert_id, "error": "No such alert."}]
    assert stored(app, alert_id) == before
    done = staff["auditor"].patch("/v1/alerts/" + alert_id, change)
    assert done.status == 200, done.data()
    assert stored(app, alert_id) != before


def test_the_alert_metrics_count_what_the_alert_list_shows(staff, admin, alert_id):
    for who, count in ((staff["triage"], 0), (staff["auditor"], 1), (admin, 1)):
        body = who.get("/v1/alerts/metrics").json_body()
        assert body["totals"]["open"] == count
        assert len(body["groups"]) == count


def test_the_metrics_page_counts_every_alert_so_it_is_for_who_sees_them_all(staff, admin,
                                                                           alert_id):
    """`GET /metrics` counts the alerts of the whole server. Triage and the auditor
    hold `settings:read` and `*`, and each lacks the permission of a built-in index."""
    for name in ("triage", "auditor"):
        refused = staff[name].get("/metrics")
        assert refused.status == 403 and not says(refused), name
        assert refused.json_body()["error"]["reason"] == "data_scope"
        assert "trailgrep_alerts" not in refused.data().decode("utf-8"), name
    for who in (staff["lead"], admin):
        page = who.get("/metrics")
        assert page.status == 200
        assert re.search(r'^trailgrep_alerts\{status="open"\} 1(\.0)?$',
                         page.data().decode("utf-8"), re.M)


# -- the figures beside a rule, and system health --------------------------------------------


def figures(who):
    """Every figure the rule routes, system health and Home make from alerts, for the
    rule that reads `_audit`."""
    def row(url, key="rule_id", lists="items"):
        body = who.get(url).json_body()
        return ([item for item in body[lists] if item[key] == RULE] or [{}])[0]

    listed, page = row("/v1/rules", key="id"), who.get("/v1/rules/" + RULE).json_body()
    noise = who.get("/v1/rules/noise").json_body()
    tuning, health = row("/v1/rules/health"), row("/v1/health/rules?refresh=true")
    home = who.get("/v1/home").json_body()
    return {
        "alert list": who.get("/v1/alerts").json_body()["total"],
        "rule list": (listed["hits_7d"], listed["last_fired_at"] is not None,
                      listed["noise"]["alerts_per_day"] > 0),
        "rule page": (page["hits_7d"], page["last_fired_at"] is not None,
                      page["noise"]["alerts_per_day"] > 0),
        "noise": (noise["totals"]["alerts"], len(noise["rules"])),
        "rule health": (tuning["alerts"], tuning["alerts_7d"], tuning["alerts_per_day"] > 0,
                        tuning["last_fired_at"] is not None),
        "system health": (health["alerts"], health["alerts_per_day"] > 0,
                          health["last_fired_at"] is not None),
        "home": sum(home["alerts"]["open"].values()),
    }


def every(count):
    some = count > 0
    return {"alert list": count, "rule list": (count, some, some),
            "rule page": (count, some, some), "noise": (count, count),
            "rule health": (count, count, some, some), "system health": (count, some, some),
            "home": count}


def test_the_figures_of_a_rule_count_what_the_alert_list_shows(staff, admin, alert_id):
    assert figures(staff["triage"]) == every(0)
    assert figures(staff["auditor"]) == every(1)
    assert figures(staff["lead"]) == every(1)
    assert figures(admin) == every(1)


def test_the_built_in_roles_without_the_permission_count_none(app, admin, member, alert_id):
    """`analyst` and `reader` hold `*` and `alerts:read`, and not `audit:read`. The
    detection engineer reads every built-in index."""
    for number, (role, count) in enumerate((("analyst", 0), ("reader", 0),
                                            ("detection_engineer", 1))):
        who = member("built-in-%d@example.com" % number, role)
        assert figures(who) == every(count), role
        assert who.get("/v1/alerts/" + alert_id).status == (200 if count else 404), role


def test_the_usage_index_counts_for_those_who_read_it(app, admin, staff, clock):
    clock.now = T0
    doc = rule_doc("events", query="_index=_usage metric=ingest_bytes user=%s" % WHO)
    assert admin.post("/v1/rules", doc).status == 201
    app.engine.add("usage", [audit_event(-300 + number, number, _type="trailgrep:usage",
                                         metric="ingest_bytes") for number in range(EVENTS)])
    run(app, clock)
    opened(app, clock)
    assert figures(staff["lead"]) == every(1)
    assert figures(staff["auditor"]) == every(0)
    assert figures(staff["triage"]) == every(0)


def test_home_and_the_status_say_nothing_of_the_alert(staff, alert_id):
    for url in ("/v1/home", "/v1/status", "/v1/health", "/v1/health/rules"):
        answer = staff["triage"].get(url)
        assert answer.status == 200 and not says(answer), url
    home = staff["triage"].get("/v1/home").json_body()
    assert (home["top_entities"]["users"], home["top_entities"]["ips"]) == ([], [])
    assert sum(home["alerts"]["open"].values()) == 0
    seen = staff["auditor"].get("/v1/home").json_body()
    assert sum(seen["alerts"]["open"].values()) == 1
    assert [item["value"] for item in seen["top_entities"]["users"]] == [WHO]


# -- a search of `_detections` ---------------------------------------------------------------


@pytest.fixture
def indexed(app, alert_id):
    """The detection is in the `_detections` index, as the server writes it."""
    writer = app.services["sysindex"]
    writer.drain_outbox()
    assert writer.flush()
    assert "detections" in app.engine.list_indexes()
    return alert_id


QUERIES = ["_index=_detections *",
           "_index=_detections rule_id=%s" % RULE,
           "_index=_detections %s" % WHO,
           "_index=_detections | stats count() as n by title",
           "_index=_detections | stats count() as n, values(samples.src) as seen by rule_id",
           "_index=_detections samples._index=audit",
           "_index=_detections provenance.indexes=audit | stats count() as n",
           "_index=_detections not provenance.indexes=main",
           "_index=_detections _index=main rule_id=*",
           "_index=_detections | head 5"]
#: With a subquery: `(query, what triage is told, what the auditor is told)`.
NESTED = [
    ("let n = toscalar({{ _index=_detections | stats count() }}); "
     "_index=_detections | stats count() as here | eval inside = $n", [[0, 0]], [[1, 1]]),
    ("_index=main msg:hello | join type=left {{ _index=_detections | fields rule_id, title }} "
     "on rule_id | stats count() as events, values(title) as titles", None, None),
    ("let users = {{ _index=_detections | fields group.user }}; "
     "_index=copies user in $users | stats count() as n", [[0]], [[EVENTS]]),
]


@pytest.mark.parametrize("query", QUERIES)
def test_a_search_of_detections_leaves_out_those_made_from_the_audit_log(staff, admin,
                                                                         indexed, query):
    for who in (staff["triage"],):
        found = who.post("/v1/query", dict(RANGE, query=query))
        assert found.status == 200, found.data()
        assert not says(found) and RULE not in found.data().decode("utf-8")
        body = found.json_body()
        assert not body.get("events") and not [
            row for row in body.get("rows") or [] if any(row) and row != [0]], body
    for who in (staff["auditor"], admin):
        found = who.post("/v1/query", dict(RANGE, query=query))
        assert found.status == 200, found.data()
        assert RULE in found.data().decode("utf-8") or "count" in query or " n" in query


@pytest.mark.parametrize("query,hidden,seen", NESTED, ids=["both", "join", "in"])
def test_a_subquery_over_detections_leaves_them_out_too(app, staff, indexed, query, hidden,
                                                        seen):
    """Also beside an ordinary index: such a query runs for both callers as before."""
    app.engine.add("copies", [dict(audit_event(-300 + number, number), src="192.0.2.99",
                                       ecs={}) for number in range(EVENTS)])
    for who, rows in ((staff["triage"], hidden), (staff["auditor"], seen)):
        found = who.post("/v1/query", dict(RANGE, query=query))
        assert found.status == 200, found.data()
        assert not any(address in found.data().decode("utf-8") for address in ADDRESSES)
        if rows is not None:
            assert found.json_body()["rows"] == rows, found.data()


def test_the_same_search_as_a_file_and_as_a_histogram(staff, indexed):
    body = dict(RANGE, query="_index=_detections *")
    body.pop("limit")
    for url, extra in (("/v1/query/export", {"format": "ndjson"}), ("/v1/query/histogram", {})):
        hidden = staff["triage"].post(url, dict(body, **extra))
        assert hidden.status == 200, hidden.data()
        assert not says(hidden) and RULE not in hidden.data().decode("utf-8"), url
    seen = staff["auditor"].post("/v1/query/export", dict(body, format="ndjson"))
    assert seen.status == 200 and says(seen)
    counted = staff["triage"].post("/v1/query/histogram", body).json_body()
    assert sum(bucket.get("count", 0) for bucket in counted.get("buckets") or []) == 0


def test_the_index_list_counts_the_detections_the_caller_finds(staff, admin, indexed):
    """The figures of `_detections` in the index list and its field list are made by
    searches run as the caller, so they say what a search says."""
    for who, count in ((staff["triage"], 0), (staff["auditor"], 1), (admin, 1)):
        one = who.get("/v1/indexes/_detections")
        assert one.status == 200 and one.json_body()["events"] == count
        assert (one.json_body()["latest_at"] is not None) is bool(count)
        listed = [item for item in who.get("/v1/indexes").json_body()["items"]
                  if item["name"] == "_detections"]
        assert [item["events"] for item in listed] == [count]
        fields = who.get("/v1/indexes/_detections/fields")
        assert fields.status == 200 and fields.json_body()["matched"] == count
        assert says(fields) is bool(count)


def test_the_detections_of_other_rules_are_still_found(app, admin, staff, clock, indexed):
    """The control: the search of `_detections` loses nothing else."""
    clock.now = T0 + 3600
    doc = rule_doc("events", query="action=auth.login_failed", id="main.refused")
    assert admin.post("/v1/rules", doc).status == 201
    app.engine.add("main", [dict(audit_event(3600 - 300 + number, number),
                                 _id="m-%d" % number) for number in range(EVENTS)])
    run(app, clock, T0 + 3600)
    opened(app, clock)
    app.services["sysindex"].flush()
    for who, rules in ((staff["triage"], ["main.refused"]),
                       (staff["auditor"], [RULE, "main.refused"])):
        found = who.post("/v1/query", dict(
            RANGE, query="_index=_detections | stats count() as n by rule_id | sort rule_id"))
        assert found.status == 200, found.data()
        assert sorted(row[0] for row in found.json_body()["rows"]) == sorted(rules)


def test_a_role_that_reads_a_part_of_the_audit_log_finds_none_of_them(app, admin, indexed):
    """No filter on `_detections` can say which detections a part of `_audit` made."""
    from scope_world import add_role, sign_in
    add_role(admin, "part", ["alerts:read", "audit:read", "query:run"], indexes=["*"],
             restriction_filter="action=auth.login_failed")
    add_role(admin, "all-else", ["query:run"], indexes=["*"])
    who = sign_in(app, admin, "part@example.com", "part", "all-else")
    found = who.post("/v1/query", dict(RANGE, query="_index=_detections *"))
    assert found.status == 200 and not says(found), found.data()


# -- playbook runs ---------------------------------------------------------------------------


def test_the_run_of_a_playbook_for_the_alert(app, admin, staff, alert_id):
    made = admin.post("/v1/playbooks", {
        "name": "Note the refused sign-ins",
        "steps": [{"id": "note", "action": "add_alert_note",
                   "params": {"note": "Refused: {{ alert.group.user }}"}}]})
    assert made.status == 201, made.data()
    playbook = made.json_body()["id"]
    refused = staff["triage"].post("/v1/playbooks/%s/run" % playbook, {"alert_id": alert_id})
    assert refused.status == 404 and not says(refused), refused.data()
    assert staff["triage"].post("/v1/playbooks/%s/dry-run" % playbook,
                                {"alert_id": alert_id}).status == 404
    started = staff["auditor"].post("/v1/playbooks/%s/run" % playbook, {"alert_id": alert_id})
    assert started.status == 201, started.data()
    run_id = started.json_body()["id"]
    for url in ("/v1/playbook-runs", "/v1/playbooks/%s/runs" % playbook,
                "/v1/playbook-runs?alert_id=" + alert_id):
        hidden = staff["triage"].get(url)
        assert hidden.status == 200 and not says(hidden), url
        assert hidden.json_body()["items"] == [] and hidden.json_body()["total"] == 0, url
        assert [item["id"] for item in staff["auditor"].get(url).json_body()["items"]] \
            == [run_id], url
    assert staff["triage"].get("/v1/playbook-runs/" + run_id).status == 404
    assert staff["triage"].post("/v1/playbook-runs/%s/cancel" % run_id).status == 404
    assert staff["auditor"].get("/v1/playbook-runs/" + run_id).status == 200
    # A run that was started for no alert holds nothing of one: shown as before.
    plain = staff["auditor"].post("/v1/playbooks/%s/dry-run" % playbook, {})
    assert plain.status in (200, 201, 400), plain.data()


# -- compliance evidence ---------------------------------------------------------------------


def test_the_evidence_of_a_compliance_pack_counts_what_the_caller_sees(staff, alert_id):
    def alerts_in(who):
        answer = who.get("/v1/compliance/packs/soc2/evidence?start=%s&end=%s"
                         % (iso(T0 - 86400), iso(T0 + 86400)))
        assert answer.status == 200, answer.data()
        return answer

    def handled(who):
        """The rows of the item that counts the alerts of the period by severity."""
        found = []

        def walk(node):
            if isinstance(node, dict):
                if (node.get("columns") or [None])[:2] == ["severity", "opened"]:
                    found.append((node["rows"], node["note"]))
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)

        walk(alerts_in(who).json_body())
        assert found
        return found

    for rows, note in handled(staff["triage"]):
        assert rows == [] and "data scope shows are counted" in note
    for rows, note in handled(staff["auditor"]):
        assert [row[:2] for row in rows] == [["high", 1]]
        assert "data scope shows are counted" in note    # the auditor lacks `usage:read`
    for rows, note in handled(staff["lead"]):
        assert [row[:2] for row in rows] == [["high", 1]]
        assert "data scope shows are counted" not in note
    assert not says(alerts_in(staff["triage"]))


# -- every route that answers a GET ----------------------------------------------------------


def test_no_page_of_the_server_tells_of_the_audit_events(app, admin, staff, indexed):
    """Each GET route of the server, with the ids and names of this world in its path,
    as the caller without `audit:read`: no answer holds a value of the audit events.
    A page that only repeats the words of its own address back is not counted."""
    alert_id = indexed
    case = admin.post("/v1/cases", {"title": "Refused sign-ins", "alerts": [alert_id]})
    assert case.status == 201, case.data()
    known = {"id": [alert_id, case.json_body()["id"], RULE], "alert_id": [alert_id],
             "kind": ["user", "ip"], "value": ["someone", "198.51.100.1"]}
    asked = told = 0
    for route in app.router.routes():
        if route.method != "GET":
            continue
        for chosen in itertools.product(*[known.get(name, ["x"]) for name in route.names]):
            url = route.pattern
            for name, value in zip(route.names, chosen):
                url = re.sub(r"\{%s(:path)?\}" % name, value, url)
            answer = staff["triage"].get(url)
            asked += 1
            assert answer.status < 500, (url, answer.status)
            assert not says(answer), (url, answer.status)
            if says(staff["lead"].get(url)):
                told += 1
    assert asked > 100
    assert told >= 4, "the control: the caller with every permission is told on some pages"
    assert all(address not in WHO for address in ADDRESSES)
