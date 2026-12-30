"""An MCP message with a whole number of more than 309 digits is a parse error that
says so, and its digits are not read: a message has room for four million, which take
Python 3.9 about a minute in which no other thread of the server runs.

No time is measured: the tests look at what the decoder made and what the caller is
told.
"""

import pytest

from trailgrep.api import Request
from trailgrep.auth import Principal
from trailgrep.core import jsonnumber
from trailgrep.mcp import http as mcp_http
from trailgrep.mcp import jsonrpc

DIGITS = 100000
LONG = "9" * DIGITS


def message(number):
    return ('{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search", '
            '"arguments": {"query": "*", "limit": %s}}}' % (number,))


@pytest.mark.parametrize("raw", [message(LONG), message(LONG).encode("utf-8"),
                                 message("-" + "7" * 309), message("7" * 310)],
                         ids=["text", "bytes", "309-digits-too-large", "310-digits"])
def test_a_message_with_a_number_no_float_holds_is_a_parse_error_that_says_why(raw):
    with pytest.raises(jsonrpc.JsonRpcError) as caught:
        jsonrpc.parse(raw)
    assert caught.value.code == jsonrpc.PARSE_ERROR
    assert "a whole number of" in caught.value.message
    assert "309 digits" in caught.value.message


def test_the_decoder_of_a_message_is_the_one_that_refuses():
    # The digits are judged by their count: `int()` is not given them.
    with pytest.raises(jsonnumber.TooLarge):
        jsonnumber.strict("9" * 310)
    assert jsonrpc.parse(message("1" + "7" * 308))["params"]["arguments"]["limit"] \
        == int("1" + "7" * 308)
    assert jsonrpc.parse(message("25"))["params"]["arguments"]["limit"] == 25
    assert jsonrpc.parse(message('"%s"' % LONG))["params"]["arguments"]["limit"] == LONG


def test_the_endpoint_answers_400_with_the_parse_error(monkeypatch):
    seen = []
    real = jsonrpc.parse
    monkeypatch.setattr(jsonrpc, "parse", lambda raw: seen.append(real(raw)) or seen[-1])
    request = Request.build("POST", "/mcp", body=message(LONG).encode("utf-8"),
                            headers={"content-type": "application/json"})
    request.principal = Principal.system()
    answer = mcp_http.handle_http(None, None, request)
    assert answer.status == 400 and seen == []
    error = answer.json_body()["error"]
    assert error["code"] == jsonrpc.PARSE_ERROR
    assert "a whole number of 100000 digits" in error["message"]
