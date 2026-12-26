"""`PUT /v1/settings/{name}` checks the settings whose form is known before it stores
them: `alert_sla` with the validator of the detect package and `entity_risk` with the
one of the entities package. A value they could not use is a 400 in the usual form and
nothing is stored."""

import pytest
from server_testlib import audit_events

from trailgrep.api.routes import admin as admin_routes


def put(admin, name, value):
    return admin.send("PUT", "/v1/settings/%s" % name, {"value": value})


def error_of(response):
    assert response.status == 400, response.json_body()
    return response.json_body()["error"]


def test_the_checked_settings_are_the_ones_the_packages_read():
    from trailgrep.detect import sla
    from trailgrep.entities import risk
    assert set(admin_routes.SETTING_CHECKS) == {sla.SETTING, risk.SETTING}


def test_a_usable_alert_sla_is_stored_as_it_was_sent(app, admin):
    value = {"critical": {"acknowledge": "15m", "resolve": "4h"}, "low": None,
             "high": {"resolve": 86400}}
    saved = put(admin, "alert_sla", value)
    assert saved.status == 200, saved.json_body()
    assert saved.json_body()["name"] == "alert_sla" and saved.json_body()["value"] == value
    assert app.store.get_setting("alert_sla") == value
    # No value at all means the defaults, which is allowed.
    assert put(admin, "alert_sla", None).status == 200


@pytest.mark.parametrize("value, field, words", [
    ("fast", "value", "must be an object with one entry per severity"),
    ([1, 2], "value", "must be an object with one entry per severity"),
    ({"urgent": {"acknowledge": "15m"}}, "value.urgent", "is not a severity"),
    ({"critical": "15m"}, "value.critical", "must be an object with `acknowledge`"),
    ({"critical": {"respond": "15m"}}, "value.critical.respond", "is not a target"),
    ({"critical": {"acknowledge": "soon"}}, "value.critical.acknowledge",
     "must be a duration such as 15m"),
    ({"critical": {"acknowledge": 0}}, "value.critical.acknowledge", "must be a duration"),
    ({"critical": {"acknowledge": True}}, "value.critical.acknowledge", "must be a duration"),
    ({"high": {"resolve": "500d"}}, "value.high.resolve", "at most 366 days"),
    ({"high": {"acknowledge": "2d", "resolve": "1d"}}, "value.high.acknowledge",
     "is longer than"),
])
def test_an_alert_sla_the_alert_pages_could_not_use_is_refused(app, admin, value, field, words):
    good = {"critical": {"acknowledge": "15m", "resolve": "4h"}}
    assert put(admin, "alert_sla", good).status == 200
    written = len(audit_events(app))
    error = error_of(put(admin, "alert_sla", value))
    assert error["code"] == "invalid_request" and error["field"] == field
    assert words in error["message"]
    assert app.store.get_setting("alert_sla") == good, "the stored value is untouched"
    assert [event["action"] for event in audit_events(app)[written:]
            if event.get("outcome") == "success"] == []


def test_a_first_alert_sla_that_is_wrong_stores_nothing(app, admin):
    error_of(put(admin, "alert_sla", {"critical": {"acknowledge": "never"}}))
    assert not app.store.exists("settings", "alert_sla")
    assert admin.get("/v1/settings/alert_sla").status == 404


def test_entity_risk_is_checked_whether_or_not_the_entities_package_was_loaded(app, admin):
    saved = put(admin, "entity_risk", {"window_days": 14})
    assert saved.status == 200, saved.json_body()
    for value, field in (("high", "value"), ({"window_days": "long"}, "value.window_days"),
                         ({"no_such_weight": 1}, "value.no_such_weight")):
        error = error_of(put(admin, "entity_risk", value))
        assert error["code"] == "invalid_request" and error["field"] == field, value
    assert app.store.get_setting("entity_risk") == {"window_days": 14}


def test_other_settings_are_stored_as_before(app, admin):
    assert put(admin, "anything_else", {"critical": {"acknowledge": "never"}}).status == 200
    assert put(admin, "anything_else", "text").status == 200
    missing = admin.send("PUT", "/v1/settings/alert_sla", {"values": {}})
    assert error_of(missing)["field"] == "value"
