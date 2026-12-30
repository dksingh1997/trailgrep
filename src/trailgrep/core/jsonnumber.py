"""The whole numbers of JSON from outside: none larger than a float holds.

JSON puts no limit on the digits of a whole number and the decoder of the standard
library keeps every one of them, as a Python int. An event with a number of 400 digits
is valid JSON, but nothing that adds numbers up can use it: a sum or an average over
its field is worked out in floats, and `float()` of such an int raises OverflowError.
One such event would fail every aggregate over the field.

So a whole number beyond the largest float becomes null where events are decoded, the
way a number with an exponent that is too large (`1e999`) does. A number of more than
309 digits is not converted at all: its length says enough, converting very many
digits takes long, and Python 3.11 and later refuse to past 4,300 digits.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Optional, Union

__all__ = ["FLOAT_DIGITS", "FLOAT_MOST", "fits", "loads", "whole"]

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


_DECODER = json.JSONDecoder(parse_int=whole)


def loads(data: Union[str, bytes, bytearray]) -> Any:
    """`json.loads` in which a whole number beyond the largest float is null."""
    if isinstance(data, str):
        if data.startswith("\ufeff"):
            raise json.JSONDecodeError("Unexpected UTF-8 BOM (decode using utf-8-sig)",
                                       data, 0)
    else:
        data = bytes(data)
        data = data.decode(json.detect_encoding(data), "surrogatepass")
    return _DECODER.decode(data)
