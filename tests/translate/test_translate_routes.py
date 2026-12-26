"""The translation routes: POST /v1/query/translate and POST /v1/rules/import-sigma.

Requests go through `dispatch` with a fake app: a real store and real access control, no
socket and no search engine.
"""

import base64
import io
import zipfile

import pytest
import yaml

from trailgrep.api import Router
from trailgrep.api.routes import translate as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.query import parse

YAML = {"Content-Type": "application/yaml"}
ZIP = {"Content-Type": "application/zip"}

LOGIN = """
title: Console login without MFA
id: 5a3e1f7c-1111-4222-8333-444455556666
status: test
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventName: ConsoleLogin
    additionalEventData.MFAUsed: 'No'
  condition: selection
level: high
tags:
  - attack.initial_access
"""
NEEDS_LIST = """
title: Needs a list
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    userIdentity.userName|expand: '%admins%'
  condition: selection
level: low
"""
RETIRED = """
title: Retired rule
status: deprecated
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventType: user.session.start
  condition: selection
level: low
"""
LOGIN_ID = "sigma.console-login-without-mfa-5a3e1f7c"


@pytest.fixture
def app(tmp_path):
    app = FakeApp(tmp_path)
    routes.register(app.router)
    yield app
    app.store.close()


def principal(app, role):
    user = app.auth.create_user("%s-user" % role, roles=[role])
    return Principal("user", user_id=user.id, username="%s-user" % role)


def error(response):
    return response.json_body()["error"]


def translate(app, body, **kwargs):
    return call(app, None, "POST", "/v1/query/translate", body, **kwargs)


def import_sigma(app, text=None, query="", headers=None, **kwargs):
    body = text.encode("utf-8") if isinstance(text, str) else text
    return call(app, None, "POST", "/v1/rules/import-sigma" + query, body=body,
                headers=headers or (YAML if body is not None else None), **kwargs)


def stored_rules(app):
    return {record.id: record.body for record in app.store.list("rules").items}


def make_zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files:
            archive.writestr(name, text)
    return buffer.getvalue()


# ---------------------------------------------------------------------------- the route table


def test_routes_and_their_permissions():
    router = Router()
    routes.register(router)
    assert sorted((route.pattern, route.method, route.permission, route.audit)
                  for route in router.routes()) == [
        ("/v1/query/translate", "POST", ("query:run",), None),
        ("/v1/rules/import-sigma", "POST", ("rules:write",), "rule.import_sigma")]


def test_the_module_is_loaded_with_the_other_route_modules():
    from trailgrep.api.routes import load_all
    report = load_all(Router())
    assert report["translate"] == "ok"


# ---------------------------------------------------------------------------- /v1/query/translate


def test_translate_spl(app):
    response = translate(app, {
        "query": "index=aws sourcetype=aws:cloudtrail eventName=ConsoleLogin "
                 "| stats count by sourceIPAddress", "source": "spl"})
    assert response.status == 200
    data = response.json_body()
    assert data["source"] == "spl" and data["detected"] is False
    assert data["complete"] is True and data["unsupported"] == [] and data["rule"] is None
    assert parse(data["query"]) == parse(
        '_index=aws _type=aws:cloudtrail eventName:"ConsoleLogin" '
        '| where lower(eventName) == "consolelogin" | stats count() by sourceIPAddress')
    assert any("ignores case in SPL" in note for note in data["notes"])


def test_translate_detects_the_language(app):
    data = translate(app, {"query": "@index=aws eventName: ConsoleLogin | count"}).json_body()
    assert data["source"] == "scanner" and data["detected"] is True
    assert data["query"] == "_index=aws eventName:ConsoleLogin\n| stats count()"
    assert translate(app, {"query": "index=aws error", "source": "auto"}).json_body()[
        "source"] == "spl"


def test_translate_accepts_from_as_the_name_of_the_source(app):
    data = translate(app, {"query": "user=alice", "from": "scanner"}).json_body()
    assert data["source"] == "scanner"


def test_translate_options(app):
    data = translate(app, {"query": "user=alice", "source": "spl",
                           "case_sensitive": True}).json_body()
    assert data["query"] == 'user="alice"'
    unknown = LOGIN.replace("product: aws", "product: acme")
    refused = translate(app, {"query": unknown, "source": "sigma"}).json_body()
    assert refused["rule"] is None and refused["complete"] is False
    assert refused["refused"][0]["title"] == "Console login without MFA"
    converted = translate(app, {"query": unknown, "source": "sigma",
                                "source_type": "acme:trail", "index": "acme"}).json_body()
    assert converted["rule"]["query"].startswith("_index=acme _type=acme:trail ")


def test_translate_a_sigma_rule_returns_the_rule(app):
    data = translate(app, {"query": LOGIN}).json_body()
    assert data["source"] == "sigma"
    assert data["rule"]["id"] == LOGIN_ID and data["rule"]["origin"] == "sigma"
    assert data["query"] == data["rule"]["query"].strip()


def test_translate_reports_what_was_left_out(app):
    data = translate(app, {"query": "index=web | transaction session_id | stats count",
                           "source": "spl"}).json_body()
    assert data["query"] == "_index=web" and data["complete"] is False
    assert any("the command `transaction`" in line for line in data["unsupported"])


def test_translate_returns_the_time_range_beside_the_query(app):
    data = translate(app, {"query": "index=web earliest=-4h latest=now error",
                           "source": "spl"}).json_body()
    assert data["time_range"] == {"start": "-4h", "end": "now"}
    assert data["query"] == "_index=web error"


def test_translate_text_that_cannot_be_read_is_a_400_with_the_position(app):
    response = translate(app, {"query": 'index=web user="unclosed', "source": "spl"})
    assert response.status == 400
    assert error(response)["code"] == "untranslatable"
    assert error(response)["position"] == 24
    assert "a double quote is never closed" in error(response)["message"]


@pytest.mark.parametrize("body,field", [
    ({}, "query"), ({"query": ""}, "query"), ({"query": 5}, "query"),
    ({"query": "error", "source": "kql"}, "source"),
    ({"query": "error", "source": 7}, "source"),
    ({"query": "error", "case_sensitive": "maybe"}, "case_sensitive"),
    ({"query": "error", "source_type": ["a"]}, "source_type"),
    ({"query": "error", "index": " padded "}, "index"),
])
def test_translate_bad_requests(app, body, field):
    response = translate(app, body)
    assert response.status == 400
    assert error(response)["field"] == field


def test_translate_needs_a_json_object(app):
    response = call(app, None, "POST", "/v1/query/translate", body=b"index=aws",
                    headers={"Content-Type": "text/plain"})
    assert response.status in (400, 415)


def test_translate_needs_the_query_permission(app):
    # The `ingest` role may send events and nothing else.
    response = translate(app, {"query": "error"}, principal=principal(app, "ingest"))
    assert response.status == 403
    assert error(response)["needs"] == ["query:run"]
    allowed = translate(app, {"query": "error"}, principal=principal(app, "reader"))
    assert allowed.status == 200


# ------------------------------------------------------------------- /v1/rules/import-sigma


def test_import_one_rule_as_yaml(app):
    response = import_sigma(app, LOGIN)
    assert response.status == 200
    data = response.json_body()
    assert (data["converted"], data["refused_count"]) == (1, 0)
    assert data["refused"] == [] and "saved" not in data
    entry = data["rules"][0]
    assert entry["title"] == "Console login without MFA"
    assert entry["sigma_id"] == "5a3e1f7c-1111-4222-8333-444455556666"
    assert entry["rule"]["id"] == LOGIN_ID
    assert entry["rule"]["status"] == "staging" and entry["rule"]["severity"] == "high"
    assert entry["rule"]["origin"] == "sigma" and entry["rule"]["license"] == "DRL-1.1"
    assert entry["rule"]["tags"] == ["attack.initial-access"]
    assert isinstance(entry["notes"], list)
    assert yaml.safe_load(entry["yaml"]) == entry["rule"]
    assert "saved" not in entry
    parse(entry["rule"]["query"])
    assert stored_rules(app) == {}              # nothing is stored without `save`


def test_import_several_documents_reports_refusals(app):
    data = import_sigma(app, LOGIN + "---" + NEEDS_LIST + "---" + RETIRED).json_body()
    assert (data["converted"], data["refused_count"]) == (2, 1)
    assert [entry["title"] for entry in data["rules"]] == ["Console login without MFA",
                                                           "Retired rule"]
    assert data["refused"][0]["title"] == "Needs a list"
    assert "the `expand` modifier" in data["refused"][0]["reasons"][0]


def test_import_and_save_stores_rules_in_staging(app):
    response = import_sigma(app, LOGIN + "---" + NEEDS_LIST + "---" + RETIRED, "?save=true")
    assert response.status == 200
    data = response.json_body()
    assert data["saved"] == 2
    assert [(entry["saved"], entry["status"]) for entry in data["rules"]] == [
        (True, "staging"), (True, "paused")]
    stored = stored_rules(app)
    assert sorted(stored) == [LOGIN_ID, "sigma.retired-rule"]
    assert stored[LOGIN_ID]["status"] == "staging"
    assert stored[LOGIN_ID]["origin"] == "sigma"
    assert stored["sigma.retired-rule"]["status"] == "paused"
    # The store records who created each rule; the server adds `rule.import_sigma` for
    # the call itself (see the route table test).
    created = [event for event in app.store.drain_audit(100)
               if (event.get("resource") or {}).get("kind") == "rules"
               or (event.get("resource") or {}).get("id") in stored]
    assert len(created) == 2


def test_importing_again_does_not_overwrite(app):
    assert import_sigma(app, LOGIN, "?save=true").json_body()["saved"] == 1
    again = import_sigma(app, LOGIN, "?save=true").json_body()
    assert again["saved"] == 0 and again["converted"] == 1
    entry = again["rules"][0]
    assert entry["saved"] is False and LOGIN_ID in entry["error"]
    assert len(stored_rules(app)) == 1


def test_import_a_zip_archive(app):
    data = make_zip([("cloud/login.yml", LOGIN), ("cloud/list.yml", NEEDS_LIST),
                     ("README.md", "not a rule")])
    for headers in (ZIP, {"Content-Type": "application/octet-stream"}):
        body = import_sigma(app, data, headers=headers).json_body()
        assert [(entry["title"], entry["file"]) for entry in body["rules"]] == [
            ("Console login without MFA", "cloud/login.yml")]
        assert [(item["title"], item["file"]) for item in body["refused"]] == [
            ("Needs a list", "cloud/list.yml")]


def test_import_json_bodies(app):
    as_text = call(app, None, "POST", "/v1/rules/import-sigma", {"yaml": LOGIN}).json_body()
    assert as_text["rules"][0]["rule"]["id"] == LOGIN_ID
    as_object = call(app, None, "POST", "/v1/rules/import-sigma",
                     {"rule": yaml.safe_load(LOGIN)}).json_body()
    assert as_object["rules"][0]["rule"]["id"] == LOGIN_ID
    bare = call(app, None, "POST", "/v1/rules/import-sigma", yaml.safe_load(LOGIN)).json_body()
    assert bare["rules"][0]["rule"]["id"] == LOGIN_ID
    as_list = call(app, None, "POST", "/v1/rules/import-sigma",
                   {"rules": [LOGIN, yaml.safe_load(RETIRED)]}).json_body()
    assert as_list["converted"] == 2
    as_files = call(app, None, "POST", "/v1/rules/import-sigma",
                    {"files": [{"name": "a.yml", "text": LOGIN}]}).json_body()
    assert as_files["rules"][0]["file"] == "a.yml"
    archive = base64.b64encode(make_zip([("a.yml", LOGIN)])).decode("ascii")
    as_archive = call(app, None, "POST", "/v1/rules/import-sigma",
                      {"archive": archive, "save": True}).json_body()
    assert as_archive["saved"] == 1 and LOGIN_ID in stored_rules(app)


def test_import_options_in_the_query_string_and_the_body(app):
    unknown = LOGIN.replace("product: aws", "product: acme")
    assert import_sigma(app, unknown).json_body()["refused_count"] == 1
    data = import_sigma(app, unknown,
                        "?source_type=acme:trail&index=acme&case_sensitive=true").json_body()
    assert data["rules"][0]["rule"]["query"] == (
        '_index=acme _type=acme:trail eventName="ConsoleLogin" '
        'additionalEventData.MFAUsed="No"')
    same = call(app, None, "POST", "/v1/rules/import-sigma",
                {"yaml": unknown, "source_type": "acme:trail", "index": "acme",
                 "case_sensitive": True}).json_body()
    assert same["rules"][0]["rule"]["query"] == data["rules"][0]["rule"]["query"]


def test_import_a_correlation_saves_its_member_rules_first(app):
    counted = dict(yaml.safe_load(LOGIN), name="login_no_mfa")
    second = dict(yaml.safe_load(RETIRED), name="okta_start", status="test",
                  title="Okta session start")
    pair = {"title": "Login then session", "level": "high", "correlation": {
        "type": "temporal", "rules": ["login_no_mfa", "okta_start"],
        "group-by": ["sourceIPAddress"], "timespan": "15m"}}
    text = "---\n".join(yaml.safe_dump(doc) for doc in (pair, counted, second))
    data = import_sigma(app, text, "?save=true").json_body()
    assert data["refused"] == []
    assert [entry["rule"].get("type", "query") for entry in data["rules"]] == [
        "query", "query", "correlation"]
    assert data["saved"] == 3, [entry.get("error") for entry in data["rules"]]
    assert stored_rules(app)["sigma.login-then-session"]["type"] == "correlation"


@pytest.mark.parametrize("body,headers,message", [
    (b"", YAML, "Send a Sigma rule as YAML"),
    (b"title: [unclosed", YAML, "not valid YAML"),
    (b"# nothing here\n", YAML, "there is no Sigma rule in the text"),
    (b"PK\x03\x04 broken", ZIP, "not a zip archive"),
])
def test_import_bodies_that_cannot_be_read(app, body, headers, message):
    response = import_sigma(app, body, headers=headers)
    assert response.status == 400
    assert message in error(response)["message"]


def test_import_a_zip_without_rules_is_a_400(app):
    response = import_sigma(app, make_zip([("notes.txt", "x")]), headers=ZIP)
    assert response.status == 400 and error(response)["code"] == "untranslatable"


@pytest.mark.parametrize("body,field", [
    ({"files": []}, "files"), ({"files": ["x"]}, "files[0]"),
    ({"files": [{"name": "a.yml"}]}, "files[0].text"), ({"rules": []}, "rules"),
    ({"rules": [5]}, "rules[0]"), ({"archive": "not base64!"}, "archive"),
    ({"yaml": LOGIN, "save": "maybe"}, "save"),
])
def test_import_bad_json_bodies(app, body, field):
    response = call(app, None, "POST", "/v1/rules/import-sigma", body)
    assert response.status == 400 and error(response)["field"] == field


def test_import_json_without_a_rule_says_what_to_send(app):
    response = call(app, None, "POST", "/v1/rules/import-sigma", {"other": 1})
    assert response.status == 400
    assert "`yaml` (rule text)" in error(response)["message"]


def test_import_needs_the_rules_write_permission(app):
    response = import_sigma(app, LOGIN, "?save=true", principal=principal(app, "reader"))
    assert response.status == 403
    assert error(response)["needs"] == ["rules:write"]
    assert stored_rules(app) == {}


def test_a_detection_engineer_can_import_and_the_rule_stays_in_staging(app):
    active = LOGIN.replace("status: test", "status: stable")
    response = import_sigma(app, active, "?save=true",
                            principal=principal(app, "detection_engineer"))
    assert response.status == 200, response.json_body()
    assert response.json_body()["rules"][0]["status"] == "staging"
    assert stored_rules(app)[LOGIN_ID]["status"] == "staging"
