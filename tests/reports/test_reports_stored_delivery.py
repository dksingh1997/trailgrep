"""How a delivery of type sink is stored: under `delivery` when the store's check of a
report takes it there, beside it as `sink_delivery` when the store does not.

The service finds out by trying the store's check, so both stores are covered here: the
one as shipped, and one whose check knows only `email` and `objstore` (an added hook
that refuses any other type the way the store did before it learned `sink`).
"""

import pytest

from trailgrep.reports import model
from trailgrep.store import ValidationError, kind_spec
from test_reports_service import DAY, caller, make, report
from test_reports_sink_delivery import sink

SLACK_URL = "https://hooks.slack.com/services/T0000/B0000/s3cr3t-slack-path"
BY_SINK = {"type": "sink", "sink_id": "secops-slack"}


def only_email_and_objstore(body, context):
    """The store's earlier rule for a report's delivery."""
    delivery = body.get("delivery")
    if delivery is not None and delivery.get("type") not in ("email", "objstore"):
        raise ValidationError("type must be one of: email, objstore", field="type")


@pytest.fixture
def older_store(monkeypatch):
    """A store whose check of a report refuses a delivery of type sink."""
    spec = kind_spec("reports")
    monkeypatch.setattr(spec, "validators", list(spec.validators) + [only_email_and_objstore])


def with_sink():
    app, service, clock, wire = make()
    app.config["public_url"] = "https://trailgrep.example.com/"
    sink(app, "secops-slack", "slack", webhook_url=SLACK_URL)
    sink(app, "team", "teams", webhook_url="https://example.webhook.office.com/webhookb2/abc")
    return app, service, clock, wire


def stored(app, record):
    return app.store.get("reports", record.id).body


def test_a_store_that_takes_sink_keeps_it_under_delivery():
    app, service, _, _ = with_sink()
    record = service.create(report(delivery=BY_SINK))
    body = stored(app, record)
    assert body["delivery"] == BY_SINK
    assert "sink_delivery" not in body
    assert service.view(record)["delivery"] == BY_SINK
    changed = service.update(record.id, {"delivery": {"type": "sink", "sink_id": "team"}},
                             partial=True)
    assert stored(app, changed)["delivery"] == {"type": "sink", "sink_id": "team"}
    assert "sink_delivery" not in stored(app, changed)


def test_a_store_that_refuses_sink_keeps_it_beside_delivery(older_store):
    app, service, _, _ = with_sink()
    # the refusal is real: this store does not take the natural form at all
    with pytest.raises(ValidationError):
        app.store.create("reports", {"name": "direct", "schedule": "daily 07:00",
                                     "delivery": dict(BY_SINK)})
    record = service.create(report(delivery=BY_SINK))
    body = stored(app, record)
    assert body["delivery"] is None and body["sink_delivery"] == BY_SINK
    # a client reads and changes it exactly as on the other store
    assert service.view(record)["delivery"] == BY_SINK
    assert service.brief(record)["delivery"] == BY_SINK
    kept = service.update(record.id, {"enabled": False}, partial=True)
    assert stored(app, kept)["sink_delivery"] == BY_SINK
    whole = dict(report(delivery={"type": "sink", "sink_id": "team"}))
    replaced = service.update(record.id, whole)
    assert stored(app, replaced)["delivery"] is None
    assert stored(app, replaced)["sink_delivery"] == {"type": "sink", "sink_id": "team"}
    none = service.update(record.id, {"delivery": None}, partial=True)
    assert stored(app, none)["delivery"] is None and not stored(app, none).get("sink_delivery")
    assert service.view(none)["delivery"] is None


@pytest.mark.parametrize("older", [False, True])
def test_the_summary_is_sent_the_same_way_however_the_delivery_is_stored(older, monkeypatch):
    if older:
        spec = kind_spec("reports")
        monkeypatch.setattr(spec, "validators",
                            list(spec.validators) + [only_email_and_objstore])
    app, service, clock, wire = with_sink()
    record = service.create(report(delivery=BY_SINK))
    assert ("sink_delivery" in stored(app, record)) is older
    clock.now += DAY
    run = service.tick()[0]
    assert run["status"] == "delivered", run["error"]
    assert run["delivery"]["type"] == "sink" and run["delivery"]["sink"] == "secops-slack"
    assert [sent.url for sent in wire.requests] == [SLACK_URL]


def test_a_report_saved_on_the_older_store_reads_runs_and_moves_on_the_next_save():
    app, service, clock, wire = with_sink()
    body = dict(model.beside(dict(model.clean(report(delivery=BY_SINK)))),
                owner="system", owner_id=None, owner_key_id=None,
                scheduled_from=model.iso(clock.now))
    assert body["delivery"] is None and body["sink_delivery"] == BY_SINK
    record = app.store.create("reports", body)
    assert service.view(record)["delivery"] == BY_SINK
    clock.now += DAY
    run = service.tick()[0]
    assert run["status"] == "delivered", run["error"]
    assert [sent.url for sent in wire.requests] == [SLACK_URL]
    # the next save puts it where this store takes it, and nothing is left beside it
    saved = service.update(record.id, {"description": "moved"}, partial=True)
    assert stored(app, saved)["delivery"] == BY_SINK
    assert "sink_delivery" not in stored(app, saved)
    assert service.view(saved)["delivery"] == BY_SINK


def test_the_other_delivery_types_are_stored_the_same_on_both_stores(older_store):
    app, service, _, _ = with_sink()
    sink(app, "mail", "email", smtp_host="smtp.example.com", to=["soc@example.com"],
         **{"from": "trailgrep@example.com"})
    record = service.create(report(delivery={"type": "email", "sink": "mail"}))
    assert stored(app, record)["delivery"]["type"] == "email"
    assert "sink_delivery" not in stored(app, record)
    plain = service.create(report(name="No delivery"))
    assert stored(app, plain)["delivery"] is None and "sink_delivery" not in stored(app, plain)


def test_trying_the_check_writes_nothing_and_says_what_the_store_takes(monkeypatch):
    app, service, _, _ = with_sink()
    natural = dict(model.clean(report(delivery=BY_SINK)))
    before = (app.store.count("reports"), len(app.audit_log))
    assert model.store_takes(app.store, natural) is True
    assert natural["delivery"] == BY_SINK                    # the body is not changed
    spec = kind_spec("reports")
    monkeypatch.setattr(spec, "validators", list(spec.validators) + [only_email_and_objstore])
    assert model.store_takes(app.store, natural) is False
    assert model.store_takes(app.store, model.beside(natural)) is True
    assert (app.store.count("reports"), len(app.audit_log)) == before


def test_a_report_the_store_refuses_for_another_reason_is_still_refused(older_store):
    app, service, _, _ = with_sink()
    with pytest.raises(ValidationError) as caught:
        service.create(report(name="Sign-in\x01review", delivery=BY_SINK))
    assert caught.value.field == "name"
    assert app.store.count("reports") == 0
