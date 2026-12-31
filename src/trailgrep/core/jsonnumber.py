"""The whole numbers of JSON from outside: none larger than a float holds.

JSON puts no limit on the digits of a whole number and the decoder of the standard
library keeps every one of them, as a Python int. An event with a number of 400 digits
is valid JSON, but nothing that adds numbers up can use it: a sum or an average over
its field is worked out in floats, and `float()` of such an int raises OverflowError.
One such event would fail every aggregate over the field.

So a whole number beyond the largest float becomes null where events are decoded, the
way a number with an exponent that is too large (`1e999`) does. A number of more than
309 digits is not converted at all: its length says enough, converting very many
digits takes long (a million of them take seconds on Python 3.9, in one step beside
which no other thread runs), and Python 3.11 and later refuse to past 4,300 digits.

JSON that is a request (the body of an API call, an MCP message) is not data to keep
but something its sender can be told about: there such a number is refused, with
`TooLarge`, by `strict_loads`. Neither decoder reads the digits.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Optional, Union

__all__ = ["FLOAT_DIGITS", "FLOAT_MOST", "TooLarge", "fits", "loads", "strict",
           "strict_loads", "whole"]

#: The largest whole number a float holds, and how many digits it has.
FLOAT_MOST = int(sys.float_info.max)
FLOAT_DIGITS = len(str(FLOAT_MOST))     # 309


def fits(value: Any) -> bool:
    """Whether a number can be a float: every float can, and a whole number up to the
    largest float."""
    return type(value) is not int or -FLOAT_MOST <= value <= FLOAT_MOST


def whole(text: str, _int: Any = int, _len: Any = len) -> Optional[int]:
    """`parse_int` of a JSON decoder: the value of a number without a fraction or an
    exponent, or None when it is beyond the largest float."""
    if _len(text) < FLOAT_DIGITS:
        return _int(text)       # up to 308 digits: inside the range whatever they are
    return _long(text)


def _long(text: str) -> Optional[int]:
    digits = len(text) - (1 if text[:1] == "-" else 0)
    if digits > FLOAT_DIGITS:
        return None             # not converted: see the module's note
    value = int(text)
    return value if -FLOAT_MOST <= value <= FLOAT_MOST else None


class TooLarge(ValueError):
    """JSON from a caller holds a whole number beyond the largest float. The words say
    how many digits it has, and are fit to be shown to the caller."""


def strict(text: str, _int: Any = int, _len: Any = len) -> int:
    """`parse_int` of a JSON decoder for a request: the value of a whole number, and
    `TooLarge` for one beyond the largest float. One of more than 309 digits is refused
    by its length, its digits not read."""
    if _len(text) < FLOAT_DIGITS:
        return _int(text)
    value = _long(text)
    if value is None:
        raise TooLarge("a whole number of %d digits is larger than the largest number "
                       "there is here, which has %d digits (about 1.8e308)"
                       % (len(text) - (1 if text[:1] == "-" else 0), FLOAT_DIGITS))
    return value


_DECODER = json.JSONDecoder(parse_int=whole)
_STRICT = json.JSONDecoder(parse_int=strict)


def _text(data: Union[str, bytes, bytearray]) -> str:
    if isinstance(data, str):
        if data.startswith("\ufeff"):
            raise json.JSONDecodeError("Unexpected UTF-8 BOM (decode using utf-8-sig)",
                                       data, 0)
        return data
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("the JSON object must be str, bytes or bytearray, not %s"
                        % (data.__class__.__name__,))
    data = bytes(data)
    return data.decode(json.detect_encoding(data), "surrogatepass")


def loads(data: Union[str, bytes, bytearray]) -> Any:
    """`json.loads` in which a whole number beyond the largest float is null: for JSON
    that is data (an event, a record of a stream, the reply of a vendor)."""
    return _DECODER.decode(_text(data))


def strict_loads(data: Union[str, bytes, bytearray]) -> Any:
    """`json.loads` that refuses a whole number beyond the largest float with
    `TooLarge`: for JSON that is a request, whose sender can be told."""
    return _STRICT.decode(_text(data))
