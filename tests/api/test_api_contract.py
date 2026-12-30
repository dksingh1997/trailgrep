"""The API contract modules: Request, Response, Router, dispatch."""

import json

import pytest

from trailgrep.api import ApiError, Request, Response, Router, dispatch
from trailgrep.api.testing import AllowAll, call


class _App(object):
    services = {}


def _router():
    router = Router()
    router.get("/v1/things", lambda app, request: {"items": [], "next": None},
               permission="rules:read")
    router.get("/v1/things/{id}", lambda app, request: {"id": request.params["id"]})
    router.get("/v1/things/special", lambda app, request: {"id": "the special one"})
    router.post("/v1/things", lambda app, request: (201, request.json_object()))
    router.delete("/v1/things/{id}", lambda app, request: None)
    router.get("/v1/files/{path:path}", lambda app, request: {"path": request.params["path"]})
    router.get("/healthz", lambda app, request: {"ok": True}, auth=False)
    return router


def test_literal_routes_win_over_parameters_and_params_are_decoded():
    router = _router()
    assert call(_App(), router, "GET", "/v1/things/special").json_body() == {"id": "the special one"}
    assert call(_App(), router, "GET", "/v1/things/a%2Fb").json_body() == {"id": "a/b"}
    assert call(_App(), router, "GET", "/v1/files/x/y/z.txt").json_body() == {"path": "x/y/z.txt"}


def test_return_values_become_responses():
    router = _router()
    created = call(_App(), router, "POST", "/v1/things", {"a": 1})
    assert (created.status, created.json_body()) == (201, {"a": 1})
    deleted = call(_App(), router, "DELETE", "/v1/things/7")
    assert (deleted.status, deleted.data()) == (204, b"")


def test_unknown_path_and_wrong_method():
    router = _router()
    assert call(_App(), router, "GET", "/v1/nope").status == 404
    wrong = call(_App(), router, "PUT", "/v1/things")
    assert wrong.status == 405 and wrong.json_body()["error"]["code"] == "method_not_allowed"


def test_auth_and_permission_are_enforced():
    router = _router()
    anonymous = dispatch(_App(), router, Request.build("GET", "/v1/things"))
    assert anonymous.status == 401
    assert dispatch(_App(), router, Request.build("GET", "/healthz")).status == 200

    class Denied(AllowAll):
        def allowed(self, permission, resource=None):
            return False

    request = Request.build("GET", "/v1/things", principal=object(), access=Denied())
    refused = dispatch(_App(), router, request)
    assert refused.status == 403 and refused.json_body()["error"]["needs"] == ["rules:read"]
    # a route without a permission needs only a signed-in caller
    request = Request.build("GET", "/v1/things/1", principal=object(), access=Denied())
    assert dispatch(_App(), router, request).status == 200


def test_errors_are_translated_and_tracebacks_stay_out_of_the_body():
    router = Router()

    def boom(app, request):
        raise RuntimeError("secret detail")

    def bad(app, request):
        raise ApiError.bad_request("Give a title.", field="title")

    router.get("/boom", boom, auth=False)
    router.get("/bad", bad, auth=False)
    logged = []
    response = dispatch(_App(), router, Request.build("GET", "/boom"), logged.append)
    assert response.status == 500 and "secret detail" not in response.data().decode()
    assert logged and "secret detail" not in logged[0]
    assert "RuntimeError" in logged[0] and "boom:" in logged[0]
    body = dispatch(_App(), router, Request.build("GET", "/bad")).json_body()
    assert body == {"error": {"code": "invalid_request", "message": "Give a title.", "field": "title"}}


def test_query_error_keeps_its_position():
    from trailgrep.query.errors import QueryError
    router = Router()

    def run(app, request):
        raise QueryError("unexpected `)`", 17)

    router.post("/q", run, auth=False)
    body = dispatch(_App(), router, Request.build("POST", "/q")).json_body()
    assert body["error"]["code"] == "invalid_query" and body["error"]["position"] == 17


def test_request_helpers():
    request = Request.build("GET", "/x?limit=5000&tags=a,b&tags=c&flag=yes&empty=",
                            headers={"Cookie": "a=1; trailgrep_session=abc", "Authorization": "Bearer tgk_1"})
    assert request.int_query("limit", 100, 1, 1000) == 1000
    assert request.int_query("missing", 7) == 7
    assert request.list_query("tags") == ["a", "b", "c"]
    assert request.bool_query("flag") is True
    assert request.str_query("empty", "d") == "d"
    assert request.cookies["trailgrep_session"] == "abc"
    assert request.bearer() == "tgk_1"
    with pytest.raises(ApiError):
        Request.build("GET", "/x?limit=abc").int_query("limit")
    with pytest.raises(ApiError):
        Request.build("POST", "/x", body=b"{not json").json()
    yaml_request = Request.build("POST", "/x", body=b"id: r1\nquery: a\n",
                                 headers={"Content-Type": "application/yaml"})
    assert yaml_request.json() == {"id": "r1", "query": "a"}
    assert Request.build("POST", "/x").json_object(required=False) == {}


def test_response_helpers():
    response = Response.json({"a": {1, 2}})
    assert json.loads(response.data()) == {"a": [1, 2]}
    response.set_cookie("s", "v", max_age=60, secure=True)
    assert response.headers[-1] == ("Set-Cookie", "s=v; Path=/; SameSite=Lax; Max-Age=60; HttpOnly; Secure")
    download = Response.stream(iter([b"a,b\n", b"1,2\n"]), "text/csv", filename="my export.csv")
    assert download.streamed and download.data() == b"a,b\n1,2\n"
    assert ("Content-Disposition", 'attachment; filename="myexport.csv"') in download.headers


def test_duplicate_routes_are_refused():
    router = Router()
    router.get("/a", lambda app, request: 1)
    with pytest.raises(ValueError):
        router.get("/a", lambda app, request: 2)


def test_decorator_form():
    router = Router()

    @router.get("/v1/ping", auth=False)
    def ping(app, request):
        return {"pong": True}

    assert dispatch(_App(), router, Request.build("GET", "/v1/ping")).json_body() == {"pong": True}


@pytest.mark.parametrize("value", [-1, 0, True, "5", 1.5, None])
def test_only_a_positive_whole_number_of_seconds_becomes_a_retry_after_header(value):
    """A client waits for as long as `Retry-After` says. A value that is not a
    positive whole number says nothing it could wait for, so no header is sent."""
    response = Response.error(ApiError(429, "busy", "Retry later.", retry_after=value))
    assert response.status == 429
    assert not [item for item in response.headers if item[0].lower() == "retry-after"]


def test_a_positive_retry_after_becomes_a_header():
    response = Response.error(ApiError(429, "busy", "Retry later.", retry_after=3))
    assert ("Retry-After", "3") in response.headers
