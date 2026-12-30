"""A body nested deeper than the parser can follow is the caller's mistake.

`json.loads` and `yaml.safe_load` give up on such a body with `RecursionError`, which is
not a `ValueError`. Left alone it reaches the dispatcher as an unknown failure: a 500,
and a trace in the server log for every such request, on every route that reads a body,
the sign-in route included. Two hundred kilobytes of `[` are enough, far below the limit
on the size of a body.
"""

import pytest

from trailgrep.api import ApiError, Request, Router
from trailgrep.api.testing import call

DEPTH = 100000
DEEP_ARRAY = b"[" * DEPTH + b"]" * DEPTH
DEEP_OBJECT = b'{"a":' * DEPTH + b"1" + b"}" * DEPTH


class _App(object):
    services = {}


@pytest.mark.parametrize("body", [DEEP_ARRAY, DEEP_OBJECT], ids=["array", "object"])
def test_a_json_body_nested_too_deep_is_a_bad_request(body):
    request = Request.build("POST", "/v1/things", body=body,
                            headers={"content-type": "application/json"})
    with pytest.raises(ApiError) as caught:
        request.json()
    assert caught.value.status == 400
    assert "nested too deep" in caught.value.message


def test_a_yaml_body_nested_too_deep_is_a_bad_request():
    request = Request.build("POST", "/v1/things", body=DEEP_ARRAY,
                            headers={"content-type": "application/yaml"})
    with pytest.raises(ApiError) as caught:
        request.json()
    assert caught.value.status == 400
    assert "nested too deep" in caught.value.message


def test_the_route_answers_400_and_logs_no_trace():
    router = Router()
    router.post("/v1/things", lambda app, request: (201, request.json_object()), auth=False)
    logs = []
    app = _App()
    app.log = logs.append
    response = call(app, router, "POST", "/v1/things", body=DEEP_ARRAY,
                    headers={"content-type": "application/json"})
    assert response.status == 400
    assert response.json_body()["error"]["code"] != "internal_error"
    assert not [line for line in logs if "unhandled" in str(line)]


def test_a_body_of_ordinary_depth_still_parses():
    body = b"[" * 40 + b"1" + b"]" * 40
    request = Request.build("POST", "/v1/things", body=body,
                            headers={"content-type": "application/json"})
    value = request.json()
    for _ in range(40):
        value = value[0]
    assert value == 1
