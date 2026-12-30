"""How many digits text from a caller may have and still be read as a whole number.

`int()` reads any number of digits. On a Python older than 3.9.14 (3.10.7 in its line)
the time that takes grows with the square of their count: a hundred thousand digits
are read in a thirtieth of a second, a million in three seconds, ten million in five
minutes, in one step that nothing interrupts and that keeps every other thread of the
process waiting. The newer ones refuse more than 4,300 digits with a ValueError, which
is another answer to the same text.

So text is measured before it is read. No whole number here has more digits than the
largest float, 309 (`MOST`, the limit of `jsonnumber`). Text with more digits is not a
whole number, on every Python, and its digits are not read. Zeros in front do not
count: `0005` is 5 however many there are, and reading them takes no time.
"""

from __future__ import annotations

from typing import Any, Union

from .jsonnumber import FLOAT_DIGITS

__all__ = ["MOST", "too_long", "whole"]

#: The most digits a whole number has: those of the largest float.
MOST = FLOAT_DIGITS     # 309


def too_long(text: Union[str, bytes, bytearray]) -> bool:
    """Whether text has more digits than a whole number has, the spaces around it, its
    sign and the zeros in front of it left out. Said without reading the digits."""
    if len(text) <= MOST:
        return False
    if isinstance(text, str):
        return len(text.strip().lstrip("+-").lstrip("0_")) > MOST
    return len(bytes(text).strip().lstrip(b"+-").lstrip(b"0_")) > MOST


def whole(text: Any) -> int:
    """`int(text)` for text from a caller.

    ValueError for text that is no whole number, as from `int`, and for text with more
    than `MOST` digits, which are not read. A value that is not text goes to `int` as
    it is.
    """
    if isinstance(text, (str, bytes, bytearray)) and too_long(text):
        raise ValueError("a whole number of %d characters has more than the %d digits "
                         "of the largest number" % (len(text), MOST))
    return int(text)
