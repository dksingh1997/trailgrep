"""A JSON-RPC message nested deeper than the parser can follow is a parse error.

`json.loads` gives up on it with `RecursionError`, which is not a `ValueError`; left
alone, `POST /mcp` answered 500 and wrote a trace to the server log.
"""

import pytest

from trailgrep.mcp import jsonrpc

DEPTH = 100000


@pytest.mark.parametrize("message", ["[" * DEPTH + "]" * DEPTH,
                                     '{"a":' * DEPTH + "1" + "}" * DEPTH],
                         ids=["array", "object"])
def test_a_message_nested_too_deep_is_a_parse_error(message):
    with pytest.raises(jsonrpc.JsonRpcError) as caught:
        jsonrpc.parse(message)
    assert caught.value.code == jsonrpc.PARSE_ERROR
    assert "nested too deep" in caught.value.message


def test_a_message_of_ordinary_depth_still_parses():
    assert jsonrpc.parse('{"jsonrpc": "2.0", "id": 1, "params": {"a": [[[1]]]}}')["id"] == 1
