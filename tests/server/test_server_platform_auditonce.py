"""One request, one audit event of a kind.

A route names the action its write is recorded under. The store writes that same action
when the handler changes a record, and whoever serves the request (`App.handle`, the
in-process transport of the SDK) used to write it a second time."""

from server_testlib import ADMIN, Client, audit_events

from trailgrep.api import ApiError

SINK = {"name": "chat", "type": "webhook", "config": {"url": "https://hooks.example.com/x"}}


def since(app, mark):
    return audit_events(app)[mark:]


def actions(events):
    return [event["action"] for event in events]


def _routes(app):
    """Handlers that record their write in each of the ways handlers do."""

    def through_the_store(app, request):
        record = app.store.create("settings", {"name": request.params["id"], "value": 1},
                                  actor=request.principal)
        return {"id": record.id}

    def with_the_principal(app, request):
        app.audit(request.principal, "widget.create", {"kind": "widgets", "id": "w1"})
        return {"id": "w1"}

    def another_fact(app, request):
        app.store.create("settings", {"name": request.params["id"], "value": 2},
                         actor=request.principal)
        return {"ok": True}

    def nothing(app, request):
        return {"ok": True}

    def store_then_fail(app, request):
        app.store.create("settings", {"name": request.params["id"], "value": 3},
                         actor=request.principal)
        raise ApiError.conflict("It was stored and then something else went wrong.", "late")

    router = app.router
    router.post("/v1/widgets/{id}/store", through_the_store, audit="setting.create")
    router.post("/v1/widgets", with_the_principal, audit="widget.create")
    router.post("/v1/widgets/{id}/enable", another_fact, audit="widget.enable")
    router.post("/v1/widgets/{id}/poke", nothing, audit="widget.poke")
    router.post("/v1/widgets/{id}/late", store_then_fail, audit="setting.create")


def test_a_record_created_through_a_named_route_leaves_one_event(app, admin):
    _routes(app)
    mark = len(audit_events(app))
    done = admin.post("/v1/widgets/alpha/store", {}, headers={"X-Request-Id": "trace-1"})
    assert done.status == 200, done.json_body()
    new = since(app, mark)
    assert actions(new) == ["setting.create"]
    # The event that stays is the store's: written with the change, with the record in it,
    # and labelled with the request it was made for.
    assert new[0]["resource"]["id"] == "alpha" and new[0]["resource"]["kind"] == "settings"
    assert new[0]["actor"]["name"] == ADMIN and new[0]["outcome"] == "success"
    assert new[0]["detail"] == {"request_id": "trace-1", "source": "app", "method": "POST",
                                "path": "/v1/widgets/alpha/store"}


def test_a_handler_that_records_for_its_principal_is_not_recorded_again(app, admin):
    _routes(app)
    mark = len(audit_events(app))
    assert admin.post("/v1/widgets", {}).status == 200
    new = since(app, mark)
    assert actions(new) == ["widget.create"]
    assert new[0]["resource"] == {"kind": "widgets", "id": "w1"}


def test_an_event_with_another_action_is_a_second_fact_and_is_kept(app, admin):
    _routes(app)
    mark = len(audit_events(app))
    assert admin.post("/v1/widgets/beta/enable", {}).status == 200
    new = since(app, mark)
    assert actions(new) == ["setting.create", "widget.enable"]
    assert new[0]["detail"]["request_id"] == new[1]["detail"]["request_id"]
    assert new[1]["detail"]["status"] == 200


def test_a_handler_that_records_nothing_still_gets_the_routes_event(app, admin):
    _routes(app)
    mark = len(audit_events(app))
    assert admin.post("/v1/widgets/gamma/poke", {}).status == 200
    new = since(app, mark)
    assert actions(new) == ["widget.poke"] and new[0]["resource"] == {"id": "gamma"}


def test_a_write_that_fails_after_the_store_changed_is_not_recorded_twice_either(app, admin):
    _routes(app)
    mark = len(audit_events(app))
    assert admin.post("/v1/widgets/delta/late", {}).status == 409
    # The change happened and is in the log once; the failed request adds nothing.
    assert actions(since(app, mark)) == ["setting.create"]


def test_the_real_sink_routes_leave_one_event_each(tmp_path):
    from server_testlib import make_app
    app = make_app(tmp_path, route_modules=None, service_modules=None)
    try:
        admin = Client(app)
        assert admin.setup().status == 201
        mark = len(audit_events(app))
        made = admin.post("/v1/sinks", SINK)
        assert made.status == 201, made.json_body()
        ident = made.json_body()["id"]
        new = since(app, mark)
        assert actions(new) == ["sink.create"]
        assert new[0]["resource"]["id"] == ident and new[0]["detail"]["path"] == "/v1/sinks"

        mark = len(audit_events(app))
        changed = admin.send("PUT", "/v1/sinks/%s" % ident, dict(SINK, name="chat-2"))
        assert changed.status == 200, changed.json_body()
        assert actions(since(app, mark)) == ["sink.update"]

        mark = len(audit_events(app))
        assert admin.delete("/v1/sinks/%s" % ident).status == 200
        new = since(app, mark)
        assert actions(new) == ["sink.delete"] and new[0]["resource"]["id"] == ident
    finally:
        app.close()


def test_the_in_process_transport_leaves_one_event_for_one_create(tmp_path):
    """The command line on a data directory sends its requests through this transport,
    which records a named write itself unless the request is marked as audited."""
    from server_testlib import make_app

    from trailgrep.sdk.transport import LocalTransport
    app = make_app(tmp_path, route_modules=None, service_modules=None)
    try:
        send = LocalTransport(app)
        mark = len(audit_events(app))
        status, _, _ = send("POST", "/v1/sinks", None, SINK, {})
        assert status == 201
        new = since(app, mark)
        assert actions(new) == ["sink.create"]
        assert new[0]["resource"]["kind"] == "sinks" and new[0]["detail"]["method"] == "POST"

        # A named write whose handler records nothing is still recorded by the transport.
        _routes(app)
        mark = len(audit_events(app))
        status, _, _ = send("POST", "/v1/widgets/eps/poke", None, {}, {})
        assert status == 200 and actions(since(app, mark)) == ["widget.poke"]
    finally:
        app.close()


def test_a_change_outside_any_request_is_recorded_as_before(app):
    mark = len(audit_events(app))
    app.store.create("settings", {"name": "by-a-job", "value": 1})
    new = since(app, mark)
    assert actions(new) == ["setting.create"]
    assert set(new[0]["detail"]) == {"request_id", "source"}
    assert new[0]["detail"]["source"] == "system"
