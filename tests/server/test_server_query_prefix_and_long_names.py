"""Two queries any signed-in user can send, through the server's own door.

- `field=17978*` on a field that holds numbers left events out and said `exact: true`.
  The engine was sent one range per decade ([17978, 17979), [179780, 179790), ...) and
  the rows were not checked. No such range holds a whole number of 19 digits (a time in
  nanoseconds, an id) or a float that is written with an exponent (1.5e-05).
- A field name of 1,400 parts between dots took seconds and a gigabyte before the
  deadline of the search was looked at. Such a name is refused.
"""
import json

import pytest
from server_testlib import PASSWORD, SECRET_KEY, Client, Clock

from trailgrep.engine import open_engine
from trailgrep.engine.fake import FakeEngine
from trailgrep.query.predicate import MAX_PATH_PARTS
from trailgrep.server.app import App

NANOS = 1797854400000000000          # 2026-12-21T12:00:00Z in nanoseconds: 19 digits


def events():
    out = [{"_time": "2026-12-24T09:00:%02dZ" % number, "_id": "ns%d" % number,
            "trace_ns": NANOS + number, "took": 1.5e-05, "trace_ms": NANOS // 10 ** 6 + number}
           for number in range(5)]
    out += [{"_time": "2026-12-24T09:01:%02dZ" % number, "_id": "us%d" % number,
             "trace_ns": NANOS // 1000 + number, "took": 1.5,
             "trace_ms": NANOS // 10 ** 6 + 5 + number}
            for number in range(5)]
    return out


EVERY = sorted(event["_id"] for event in events())


@pytest.fixture(params=["fake", "chunk"])
def caller(request, tmp_path):
    if request.param == "fake":
        engine = FakeEngine()
        engine.add("main", events())
    else:
        engine = open_engine("chunk", str(tmp_path / "chunks"), chunk_rows=4, scan_workers=0)
        engine.create_index("main")
        assert engine.ingest("main", events())["ingested"] == 10
    app = App({"data_dir": str(tmp_path / "data")}, clock=Clock(), log=lambda line: None,
              engine=engine, auth_overrides={"password_iterations": 1000},
              env={"TRAILGREP_SECRET_KEY": SECRET_KEY})
    assert Client(app).setup().status in (200, 201)
    app.auth.create_user("ana@example.com", PASSWORD, roles=["analyst"])
    client = Client(app)
    assert client.login("ana@example.com").status == 200
    yield client
    app.close()


def said(response):
    body = response.body
    if not isinstance(body, (bytes, bytearray)):
        body = b"".join(body)
    return json.loads(bytes(body).decode("utf-8"))


def found(caller, query):
    response = caller.post("/v1/query", {"query": query, "start": "all"})
    assert response.status == 200, said(response)
    meta = said(response)["meta"]
    assert meta["more"] is False and meta["partial"] is False
    return sorted(event["_id"] for event in said(response)["events"]), meta["matched"]


@pytest.mark.parametrize("query,ids", [
    ("trace_ns=17978*", EVERY),                         # 16 and 19 digits
    ("took=1*", EVERY),                                 # 1.5 and 1.5e-05
    ("trace_ms=17978*", EVERY),                         # 13 digits: found before as well
    ("trace_ns=1797854400000000*", ["ns0", "ns1", "ns2", "ns3", "ns4", "us0"]),
    ("trace_ns=179785440000000*", EVERY),
    ("trace_ns=17978544000000000*", ["ns0", "ns1", "ns2", "ns3", "ns4"]),
    ("took=1.5e*", ["ns0", "ns1", "ns2", "ns3", "ns4"]),
    ("trace_ns=2*", []),
    ("not trace_ns=17978*", []),
    ("trace_ns!=17978*", []),
    ("not took=1*", []),
])
def test_a_prefix_of_a_number_finds_every_number_that_starts_with_it(caller, query, ids):
    assert found(caller, query) == (ids, len(ids))


def test_the_rows_match_alike_when_the_server_checks_them(caller):
    """The same globs with `?` behind them were checked row by row before, too."""
    assert found(caller, "trace_ns=17978?*") == (EVERY, 10)
    assert found(caller, "took=1?*") == (EVERY, 10)


def dotted(parts):
    return ".".join(["a"] * parts)


@pytest.mark.parametrize("query", ["`%s`=1", "`%s`=*", "not `%s`=1", "* | where `%s` = 1",
                                   "* | sort `%s`", "* | fields `%s`"])
def test_a_field_name_of_too_many_parts_is_refused(caller, query):
    response = caller.post("/v1/query", {"query": query % dotted(1400), "start": "all"})
    assert response.status == 400, (response.status, str(said(response))[:300])
    assert "parts between dots" in json.dumps(said(response))
    allowed = caller.post("/v1/query", {"query": query % dotted(MAX_PATH_PARTS),
                                        "start": "all"})
    assert allowed.status == 200, said(allowed)
