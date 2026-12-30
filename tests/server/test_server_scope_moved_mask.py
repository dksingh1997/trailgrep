"""A masked field stays masked when a query moves the object that holds it.

The role masks `user.email`. Naming `user.email` in a query is refused, and a plain search
returns the events without it. A stage that names only `user`, the object above the
masked field, is not refused: `rename user as u` moves the whole object, and a join takes
whole events from a subquery. The mask is a path, so it has to be applied to the events
before a stage can move anything: afterwards `u.email` is not `user.email`.

Every request goes through `App.handle` on the whole server (every route module and every
service). One test repeats the first request over a 127.0.0.1 socket.
"""

import json

import pytest
from server_testlib import PASSWORD, Client, make_app, stamp

from trailgrep.engine.fake import FakeEngine

MARK = "XMASKX"
PERMISSIONS = ["query:run", "indexes:read"]


def events():
    """Six events of two teams; each holds `user.email` with the mark in it."""
    found = []
    for number in range(6):
        found.append({
            "_time": stamp(60 * (number + 1)), "_id": "main-%d" % number,
            "_type": "aws:cloudtrail", "eventName": "ConsoleLogin",
            "msg": "hello %d" % number, "team": "a" if number % 2 == 0 else "b",
            "src_ip": "198.51.100.%d" % (10 + number),
            "user": {"name": "user%d" % number,
                     "email": "u%d-%s@example.com" % (number, MARK)},
            "people": [{"name": "p%d" % number, "email": "p%d-%s@example.com" % (number, MARK)}],
        })
    return found


def text_of(response):
    data = response.body
    if not isinstance(data, (bytes, bytearray)):
        data = b"".join(data)
    return bytes(data).decode("utf-8", "replace")


@pytest.fixture
def app(tmp_path, clock):
    engine = FakeEngine()
    engine.add("main", events())
    made = make_app(tmp_path, clock=clock, engine=engine, route_modules=None,
                    service_modules=None)
    yield made
    made.close()


@pytest.fixture
def role(admin):
    def make(name, permissions=PERMISSIONS, **scope):
        made = admin.post("/v1/roles", {"name": name, "permissions": list(permissions),
                                        "data_scope": scope})
        assert made.status == 201, made.data()
        return name
    return make


@pytest.fixture
def lim(role, member):
    """A caller who reads `main` without `user.email` and without any `email` in `people`."""
    role("no-email", indexes=["main"], masked_fields=["user.email", "people.email"])
    return member("lim@example.com", "no-email")


def run(caller, text, **more):
    body = {"query": text}
    body.update(more)
    return caller.post("/v1/query", body)


def leaks(caller, texts, allowed=(200, 403)):
    """The queries of `texts` whose answer holds the mark, or has a status that is not
    one of `allowed`: `[(query, status, start of the answer), ...]`. Empty is right."""
    found = []
    for text in texts:
        answer = run(caller, text)
        if answer.status not in allowed or MARK in text_of(answer):
            found.append((text, answer.status, text_of(answer)[:300]))
    return found


# --------------------------------------------------------------------------- the main path


def test_the_masked_field_cannot_be_named_and_is_not_returned(lim):
    """What the mask promises on the plain path. It held before and holds now."""
    plain = run(lim, "*")
    assert plain.status == 200 and len(plain.json_body()["events"]) == 6
    assert MARK not in text_of(plain)
    for text in ("user.email=*", "* | fields user.email", "* | stats count() by user.email",
                 "* | rename user.email as e", "* | eval e=user.email", "* | sort user.email",
                 "* | fields people.email"):
        refused = run(lim, text)
        assert refused.status == 403, (text, refused.status)
        assert refused.json_body()["error"]["code"] == "masked_field"


# --------------------------------------------------------------------------- rename


def test_renaming_the_object_above_a_masked_field_moves_only_what_is_visible(lim, admin):
    found = run(lim, "* | rename user as u")
    assert found.status == 200
    assert MARK not in text_of(found)
    shown = found.json_body()["events"]
    assert len(shown) == 6
    # The rest of the object is still there under its new name: the mask took one field.
    assert sorted(event["u"]["name"] for event in shown) == ["user%d" % n for n in range(6)]
    assert all("email" not in event["u"] and "user" not in event for event in shown)
    # Someone who may read the field gets it under the new name, as before.
    whole = run(admin, "* | rename user as u").json_body()["events"]
    assert MARK in whole[0]["u"]["email"]


LATER_STAGES = [
    "team=a | rename user as u | fields u.email",
    "* | rename user as u | stats count() as n by u.email",
    "* | rename user as u | stats values(u.email) as seen",
    "* | rename user as u | top u.email",
    '* | rename user as u | where u.email="u0-XMASKX@example.com"',
    "* | rename user as u | where u.email:*",
    "* | rename user as u | eval e=u.email | fields e",
    "* | rename user as u | sort u.email | head 1",
    "* | rename user as u | dedup u.email",
    '* | rename user as u | rex u.email "(?P<who>[^@]+)@" | fields who',
    "* | rename user as a | rename a as b | fields b.email",
    "* | rename user as a.b.c | fields a.b.c.email",
    "* | head 3 | rename user as u",
    "* | sort _time | rename user as u",
    "* | rename people as crowd",
    "* | rename people as crowd | fields crowd.email",
    "* | rename user as u, people as crowd | stats count() as n by u.email, crowd.email",
]


def test_no_later_stage_reads_the_field_from_the_moved_object(lim, admin):
    assert leaks(lim, LATER_STAGES) == []
    # The same queries do carry the field for someone who may read it.
    assert len(leaks(admin, LATER_STAGES)) == len(LATER_STAGES)


def test_a_filter_on_the_moved_field_tells_nothing_about_its_value(lim):
    """`where` on the moved field sees no value: the right guess and a wrong one give the
    same answer, so the value cannot be found by asking."""
    right = run(lim, '* | rename user as u | where u.email="u0-XMASKX@example.com"')
    wrong = run(lim, '* | rename user as u | where u.email="nobody@example.com"')
    assert right.status == wrong.status == 200
    assert right.json_body()["events"] == wrong.json_body()["events"] == []
    counted = run(lim, "* | rename user as u | stats count(u.email) as held, count() as n")
    assert counted.json_body()["rows"] == [[0, 6]]


NAMES_THE_OBJECT = [
    "* | fields user", "* | fields people", "* | eval e=user | fields e",
    "* | eval e=tostring(user) | fields e", '* | eval e=mvjoin(user, ",") | fields e',
    '* | eval e=mvjoin(people, ",") | fields e', "* | eval e=mvindex(people, 0) | fields e",
    "* | eval e=coalesce(user, people) | fields e", '* | eval e=concat(user, "") | fields e',
    "* | stats values(user) as seen", "* | stats max(user) as seen, min(people) as old",
    "* | stats count() as n by user", "* | top user", "* | top people", "* | dedup user",
    "* | sort user | head 2", '* | rex user "(?P<all>.+)" | fields all',
    '* | rex people "(?P<all>.+)" | fields all',
    "* | stats count() as n by src_ip | join type=left {{ * | fields user, src_ip }} on src_ip",
    "* | timechart span=1h count() by user",
]


def test_a_stage_that_names_the_object_reads_nothing_from_below_it(lim):
    """Only `rename` moves an object. Every other stage reads the values that lie at
    exactly the name it is given, and `user` holds none: the values are below it. The
    events of these queries are masked after the stages, by name, so a stage or a
    function that started to read into an object would put the value into a column
    that no mask knows. This test would then say so."""
    assert leaks(lim, NAMES_THE_OBJECT) == []


# --------------------------------------------------------------------------- subqueries


SUBQUERIES = [
    "* | stats count() as n by src_ip | join type=left {{ * | rename user as u }} on src_ip",
    "* | stats count() as n by src_ip | join type=left {{ * }} on src_ip prefix got",
    "* | stats count() as n by src_ip | join type=inner {{ * | head 6 }} on src_ip prefix got",
    "* | join type=left {{ * }} on src_ip prefix got",
    "* | join type=left {{ * | rename user as u }} on src_ip prefix got | fields got.u.email",
    "let seen = {{ * | rename user as u }}; * | stats count() as n by src_ip "
    "| join type=left $seen on src_ip",
    "let seen = {{ * }}; * | join type=left $seen on src_ip prefix got "
    "| stats count() as n by got.user.email",
    "let one = toscalar({{ * | rename user as u | fields u.email }}); * | eval e=$one | fields e",
    "* | eval e=toscalar({{ * | rename user as u | fields u.email }}) | fields e",
]


def test_a_subquery_hands_on_only_what_is_visible(lim, admin):
    assert leaks(lim, SUBQUERIES, allowed=(200,)) == []
    assert len(leaks(admin, SUBQUERIES, allowed=(200,))) == len(SUBQUERIES)


def test_a_set_made_from_the_moved_field_matches_nothing(lim, admin):
    """`in` on a set that a subquery made from the moved field would say which visible
    values equal a hidden one. The set is empty for this caller."""
    text = "msg in {{ * | rename user as u | eval msg=u.email | fields msg }}"
    assert run(lim, text).json_body()["events"] == []
    planted = "user.email in {{ * | rename user as u | fields u.email }}"
    assert len(run(admin, planted).json_body()["events"]) == 6   # the set works when allowed


def test_a_join_on_the_hidden_field_of_a_subquery_matches_nothing(role, member, admin):
    """`on guess = src_ip` names the hidden field as a column of the subquery's events,
    which a query may do: it is a column of a table, not a field the query reads. Those
    events come without the field, so the right guess joins nothing, as a wrong one does."""
    role("no-address", indexes=["main"], masked_fields=["src_ip"])
    caller = member("nat@example.com", "no-address")
    assert run(caller, "src_ip=198.51.100.10").status == 403

    def joined(who, guess):
        answer = run(who, '* | eval guess="%s" | join type=inner {{ * }} on guess = src_ip '
                          '| stats count() as n' % guess)
        assert answer.status == 200, (answer.status, text_of(answer)[:300])
        return answer.json_body()["rows"]

    right, wrong = "198.51.100.10", "198.51.100.99"
    assert joined(caller, right) == joined(caller, wrong) == [[0]]
    assert joined(admin, right) == [[6]] and joined(admin, wrong) == [[0]]


# --------------------------------------------------------------------------- other doors


def test_the_export_holds_no_masked_value(lim):
    refused = lim.post("/v1/query/export", {"query": "* | fields user.email", "format": "csv"})
    assert refused.status == 403
    for text in ("* | rename user as u | fields u.email", "* | rename user as u"):
        for kind in ("csv", "jsonl"):
            exported = lim.post("/v1/query/export", {"query": text, "format": kind})
            assert MARK not in text_of(exported), (text, kind, text_of(exported)[:300])


def test_a_background_job_holds_no_masked_value(app, lim):
    for text in ("* | rename user as u", "* | rename user as u | fields u.name, u.email"):
        made = lim.post("/v1/query/jobs", {"query": text})
        assert made.status == 202, (made.status, text_of(made))
        job_id = made.json_body()["job_id"]
        assert app.services["queryapi"].jobs.wait(job_id)
        answer = lim.get("/v1/query/jobs/%s?limit=1000" % job_id)
        assert answer.status == 200 and answer.json_body()["status"] == "done", text_of(answer)
        assert answer.json_body()["total_rows"] == 6
        assert MARK not in text_of(answer), (text, text_of(answer)[:300])


def test_the_histogram_and_the_field_list_hold_no_masked_value(lim):
    for path, body in (("/v1/query/histogram", {"query": "* | rename user as u"}),
                       ("/v1/query/validate", {"query": "* | rename user as u"}),
                       ("/v1/query/suggest", {"query": "* | rename user as u | fields u."})):
        answer = lim.post(path, body)
        assert MARK not in text_of(answer), (path, text_of(answer)[:300])


def test_a_limit_an_empty_answer_and_a_long_scan_change_nothing(app, lim):
    one = run(lim, "* | rename user as u", limit=1)
    assert one.status == 200 and len(one.json_body()["events"]) == 1
    assert MARK not in text_of(one)
    cut = run(lim, "* | rename user as u | fields u.name, u.email", max_scan=3)
    assert cut.status == 200 and MARK not in text_of(cut)
    for text in ("team=z | rename user as u", "* | head 0 | rename user as u",
                 "* | rename user as u | head 0", "* | rename nothing as u"):
        empty = run(lim, text)
        assert empty.status == 200 and MARK not in text_of(empty), text
    assert run(lim, "team=z | rename user as u").json_body()["events"] == []
    # More events than are masked between two looks at the deadline of the search.
    many = [dict(event, _id="more-%d-%s" % (number, event["_id"]), _type="test:plain")
            for number in range(180) for event in events()]
    app.engine.add("main", many)
    counted = run(lim, "* | rename user as u | stats count(u.name) as names, "
                       "count(u.email) as mails, count() as n")
    assert counted.json_body()["rows"] == [[1086, 0, 1086]]
    listed = run(lim, "* | rename user as u | fields u.name, u.email", limit=1086)
    assert len(listed.json_body()["rows"]) == 1086 and MARK not in text_of(listed)


# --------------------------------------------------------------------------- other scopes


def test_a_glob_mask_follows_the_object_too(role, member):
    role("no-email-anywhere", indexes=["main"], masked_fields=["**.email"])
    caller = member("glob@example.com", "no-email-anywhere")
    for text in ("* | rename user as u", "* | rename people as crowd",
                 "* | rename user as u | fields u.email",
                 "* | join type=left {{ * }} on src_ip prefix got"):
        answer = run(caller, text)
        assert answer.status in (200, 403), (text, answer.status)
        assert MARK not in text_of(answer), (text, text_of(answer)[:300])


def test_two_roles_mask_what_both_mask(role, member):
    """A field is masked when every role that covers the index masks it. `user.email` is
    masked by both roles here and stays hidden; `people.email` by one, so it is shown,
    also after the object is moved."""
    role("no-email", indexes=["main"], masked_fields=["user.email", "people.email"])
    role("no-user-email", indexes=["main"], masked_fields=["user.email"])
    caller = member("both@example.com", "no-email", "no-user-email")
    moved = run(caller, "* | rename user as u, people as crowd")
    assert moved.status == 200
    shown = moved.json_body()["events"]
    assert all("email" not in event["u"] for event in shown)
    assert all(MARK in event["crowd"][0]["email"] for event in shown)
    assert "u0-%s" % MARK not in text_of(moved)


def test_the_restriction_filter_and_the_mask_hold_together(role, member):
    role("team-a-no-email", indexes=["main"], restriction_filter="team=a",
         masked_fields=["user.email", "people.email"])
    caller = member("tia@example.com", "team-a-no-email")
    moved = run(caller, "* | rename user as u, team as squad")
    assert moved.status == 200
    shown = moved.json_body()["events"]
    assert sorted(event["squad"] for event in shown) == ["a", "a", "a"]
    assert MARK not in text_of(moved)
    assert run(caller, '* | rename team as squad | where squad="b"').json_body()["events"] == []


def test_roles_that_mask_two_indexes_differently(app, role, member):
    """The indexes are then read apart and put together in memory; the object is moved
    after each event lost what its own index hides."""
    app.engine.add("other", [dict(event, _id="other-%d" % number)
                             for number, event in enumerate(events())])
    role("main-no-email", indexes=["main"], masked_fields=["user.email", "people.email"])
    role("other-no-name", indexes=["other"], masked_fields=["user.name", "people.email"])
    caller = member("two@example.com", "main-no-email", "other-no-name")
    moved = run(caller, "* | rename user as u | fields _index, u.name, u.email")
    assert moved.status == 200
    rows = moved.json_body()["rows"]
    assert len(rows) == 12
    for index, name, email in rows:
        assert (name is None) == (index == "other") and (email is None) == (index == "main")


def test_a_caller_without_masks_is_answered_as_before(admin, role, member):
    role("main-only", indexes=["main"])
    caller = member("plain@example.com", "main-only")
    for who in (admin, caller):
        table = run(who, "* | rename user as u | stats count() as n by u.email")
        assert len(table.json_body()["rows"]) == 6
        joined = run(who, "* | stats count() as n by src_ip "
                          "| join type=left {{ * }} on src_ip prefix got")
        assert MARK in text_of(joined)


# --------------------------------------------------------------------------- other engines


def test_the_same_on_the_built_in_engine(tmp_path, clock):
    """The same requests with the events kept by the built-in engine (`chunk`)."""
    from trailgrep.engine import open_engine
    engine = open_engine("chunk", str(tmp_path / "chunks"), scan_workers=0)
    engine.create_index("main")
    engine.ingest("main", events(), commit="force")
    app = make_app(tmp_path, clock=clock, engine=engine, route_modules=None,
                   service_modules=None)
    try:
        admin = Client(app)
        assert admin.setup().status == 201
        assert admin.post("/v1/roles", {"name": "no-email", "permissions": PERMISSIONS,
                                        "data_scope": {"indexes": ["main"], "masked_fields": [
                                            "user.email", "people.email"]}}).status == 201
        assert admin.post("/v1/users", {"username": "lim@example.com", "password": PASSWORD,
                                        "roles": ["no-email"]}).status == 201
        caller = Client(app)
        assert caller.login("lim@example.com").status == 200
        plain = run(caller, "*")
        assert len(plain.json_body()["events"]) == 6 and MARK not in text_of(plain)
        assert run(caller, "user.email=*").status == 403
        for text in ("* | rename user as u", "* | rename user as u | fields u.email",
                     "* | rename user as u | stats count() as n by u.email",
                     "* | stats count() as n by src_ip "
                     "| join type=left {{ * }} on src_ip prefix got"):
            found = run(caller, text)
            assert found.status == 200, (text, found.status)
            assert MARK not in text_of(found), (text, text_of(found)[:300])
        assert MARK in text_of(run(admin, "* | rename user as u"))
    finally:
        app.close()


def test_the_same_over_a_socket_of_the_http_server(app, admin, lim):
    """The caller signs in and searches over a 127.0.0.1 socket of the server that
    `trailgrep.server.httpd.make_server` binds, on a port the system chooses."""
    import http.client
    import threading

    from trailgrep.server import httpd
    server = httpd.make_server(app, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()

    def post(path, body, **headers):
        link = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=20)
        try:
            sent = {"Content-Type": "application/json"}
            sent.update(headers)
            link.request("POST", path, json.dumps(body), sent)
            answer = link.getresponse()
            return answer.status, answer.getheaders(), answer.read()
        finally:
            link.close()

    try:
        status, headers, payload = post("/v1/auth/login",
                                        {"username": "lim@example.com", "password": PASSWORD})
        assert status == 200, (status, payload)
        cookie = "; ".join(value.split(";")[0] for name, value in headers
                           if name.lower() == "set-cookie")
        signed = {"Cookie": cookie, "X-CSRF-Token": json.loads(payload)["csrf_token"]}
        assert post("/v1/query", {"query": "user.email=*"}, **signed)[0] == 403
        status, _, plain = post("/v1/query", {"query": "*"}, **signed)
        assert status == 200 and MARK.encode() not in plain
        for text in ("* | rename user as u", "* | rename user as u | fields u.email"):
            status, _, payload = post("/v1/query", {"query": text}, **signed)
            assert status == 200 and MARK.encode() not in payload, (text, status, payload[:300])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
