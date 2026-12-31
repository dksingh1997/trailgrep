"""No request makes the server read a whole number of more than 309 digits.

Python reads the digits of a whole number in one step beside which no other thread
runs, and on Python 3.9 the time grows with the square of their count: a million take
seconds, the 33 million a body has room for more than an hour. The sign-in route reads
its body for callers that have no credential.

These tests do not measure time. They look at what the decoder made of the body, and
at what the caller was told.
"""

import pytest
from server_testlib import Client

from trailgrep.api import Request
from trailgrep.core import jsonnumber

DIGITS = 100000
LONG = b"9" * DIGITS


@pytest.fixture
def decoded(monkeypatch):
    """Every value `Request.json` made of a body while the test ran."""
    made = []
    real = Request.json

    def json_of(self, required=True):
        value = real(self, required)
        made.append(value)
        return value

    monkeypatch.setattr(Request, "json", json_of)
    return made


def too_long(values):
    """The whole numbers no float holds among decoded values, by their bits."""
    found, todo = [], list(values)
    while todo:
        item = todo.pop()
        if isinstance(item, dict):
            todo.extend(item.values())
        elif isinstance(item, list):
            todo.extend(item)
        elif type(item) is int and not jsonnumber.fits(item):
            found.append(item.bit_length())
    return found


def error_of(response):
    return response.json_body()["error"]


def test_a_sign_in_body_with_a_number_of_100000_digits_is_refused_unread(app, decoded):
    answer = Client(app).send("POST", "/v1/auth/login",
                              raw=b'{"username":"mallory","password":' + LONG + b"}",
                              headers={"content-type": "application/json"})
    assert answer.status == 400
    assert decoded == []                    # refused by the decoder: nothing was made
    said = error_of(answer)["message"]
    assert "a whole number of 100000 digits" in said and "309 digits" in said


@pytest.mark.parametrize("number", [b"7" * 309, b"-" + b"7" * 309, b"9" * 310])
def test_a_number_beyond_the_largest_float_is_refused_whatever_its_length(app, decoded, number):
    answer = Client(app).send("POST", "/v1/auth/login",
                              raw=b'{"username":"mallory","password":' + number + b"}",
                              headers={"content-type": "application/json"})
    assert answer.status == 400 and decoded == []
    assert "a whole number of" in error_of(answer)["message"]


def test_a_sign_in_body_in_yaml_is_read_under_the_same_limit(app, decoded):
    answer = Client(app).send("POST", "/v1/auth/login",
                              raw=b"username: mallory\npassword: " + LONG + b"\n",
                              headers={"content-type": "application/yaml"})
    assert answer.status == 400 and decoded == []
    said = error_of(answer)["message"]
    assert "YAML body does not parse" in said and "a whole number of 100000 characters" in said


def test_control_numbers_a_float_holds_are_read_as_before(app, decoded):
    largest = b"1" + b"7" * 308
    for kind, raw in (("application/json", b'{"username":"mallory","password":12345}'),
                      ("application/json", b'{"username":"mallory","password":' + largest + b"}"),
                      ("application/yaml", b"username: mallory\npassword: " + largest + b"\n"),
                      ("application/yaml", b"username: mallory\npassword: '" + LONG + b"'\n")):
        answer = Client(app).send("POST", "/v1/auth/login", raw=raw,
                                  headers={"content-type": kind})
        # Nobody signs in with a number (400), nor with these digits as text (401).
        assert answer.status == (401 if b"'" in raw else 400)
        assert "whole number of" not in error_of(answer)["message"]
    assert [body["password"] for body in decoded] == [
        12345, int(largest), int(largest), LONG.decode("ascii")]
    assert too_long(decoded) == []


# -- SCIM: the token first -------------------------------------------------------------


USER = {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": "ann@example.com", "active": True}


@pytest.mark.parametrize("raw", [b'{"userName":"mallory","externalId":' + LONG + b"}",
                                 b"{this is not JSON", b"[" * 5000],
                         ids=["long-number", "not-json", "too-deep"])
@pytest.mark.parametrize("token", [None, "Bearer pscim_nope"], ids=["no-token", "wrong-token"])
def test_scim_decodes_nothing_for_a_caller_without_a_token(app, decoded, raw, token):
    headers = {"content-type": "application/scim+json"}
    if token:
        headers["authorization"] = token
    answer = Client(app).send("POST", "/scim/v2/Users", raw=raw, headers=headers)
    assert answer.status == 401
    assert decoded == []                    # the body was not read at all


def test_scim_with_a_token_refuses_the_long_number_and_takes_an_ordinary_body(
        app, admin, decoded):
    made = admin.post("/v1/scim-tokens", {"name": "okta"})
    assert made.status == 201
    bearer = {"authorization": "Bearer " + made.json_body()["token"],
              "content-type": "application/scim+json"}
    del decoded[:]
    refused = Client(app).send("POST", "/scim/v2/Users", headers=bearer,
                               raw=b'{"userName":"ann@example.com","externalId":' + LONG + b"}")
    assert refused.status == 400 and decoded == []
    assert "a whole number of 100000 digits" in error_of(refused)["message"]
    created = Client(app).send("POST", "/scim/v2/Users", USER, headers=bearer)
    assert created.status == 201 and decoded == [USER]
