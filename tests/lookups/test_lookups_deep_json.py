"""A JSON lookup table nested deeper than the parser can follow is refused, not a 500.

`json.loads` gives up on it with `RecursionError`, which is not a `ValueError`; left
alone, `PUT /v1/lookup-tables/{name}` answered 500 and wrote a trace to the server log.
"""

import pytest

from trailgrep.lookups import formats
from trailgrep.lookups.errors import LookupsError

DEPTH = 100000


def test_a_json_table_nested_too_deep_is_refused():
    with pytest.raises(LookupsError) as caught:
        formats.array_to_lines(b"[" * DEPTH + b"]" * DEPTH)
    assert 400 <= caught.value.status < 500
    assert "nested too deep" in caught.value.message


def test_a_json_table_of_ordinary_shape_still_loads():
    lines = formats.array_to_lines(b'[{"ip": "198.51.100.7", "owner": "ana"}]')
    assert b"198.51.100.7" in lines
