"""YAML from a caller, with the limit of `jsonnumber` on its whole numbers.

PyYAML reads a plain scalar that looks like a whole number with `int()`, whatever its
length: on Python 3.9 a million digits take seconds in which no other thread runs, and
on 3.11 and later more than 4,300 raise a ValueError that is not a `yaml.YAMLError`,
which the places that answer "the YAML does not parse" do not catch.

`safe_load` and `safe_load_all` are PyYAML's, with one change: a whole number beyond
the largest float is a `yaml.YAMLError` (`TooLarge`) that says so, and one of more
than 309 digits is refused by its length, its digits not read. To keep such digits as
they are, put them in quotes: then they are text.
"""

from __future__ import annotations

from typing import Any, Iterator

import yaml

from .jsonnumber import FLOAT_DIGITS, FLOAT_MOST

__all__ = ["FastLoader", "Loader", "TooLarge", "safe_load", "safe_load_all"]

#: The most binary digits of a whole number no larger than the largest float.
_BINARY_DIGITS = FLOAT_MOST.bit_length()     # 1024


class TooLarge(yaml.constructor.ConstructorError):
    """A whole number in the YAML is beyond the largest float."""


class _Bounded(object):
    def construct_yaml_int(self, node: Any) -> int:
        text = str(self.construct_scalar(node)).replace("_", "").lstrip("+-")  # type: ignore[attr-defined]
        binary = text[:2] == "0b"
        if len(text.lstrip("0b" if binary else "0")) > (_BINARY_DIGITS if binary
                                                         else FLOAT_DIGITS):
            raise _refusal(node, len(text))
        value = super().construct_yaml_int(node)  # type: ignore[misc]
        if not -FLOAT_MOST <= value <= FLOAT_MOST:
            raise _refusal(node, len(text))
        return value


def _refusal(node: Any, length: int) -> TooLarge:
    return TooLarge(None, None,
                    "a whole number of %d characters is larger than the largest number "
                    "there is here, which has %d digits (about 1.8e308); put it in "
                    "quotes to keep it as text" % (length, FLOAT_DIGITS), node.start_mark)


class Loader(_Bounded, yaml.SafeLoader):
    """`yaml.SafeLoader` with the limit."""


Loader.add_constructor("tag:yaml.org,2002:int", Loader.construct_yaml_int)

#: The same on PyYAML's C parser where it was built with one, for files read in bulk.
FastLoader: Any = Loader
if getattr(yaml, "CSafeLoader", None) is not None:
    class FastLoader(_Bounded, yaml.CSafeLoader):  # type: ignore[no-redef]
        """`yaml.CSafeLoader` with the limit."""

    FastLoader.add_constructor("tag:yaml.org,2002:int", FastLoader.construct_yaml_int)


def safe_load(stream: Any) -> Any:
    """`yaml.safe_load` with the limit."""
    return yaml.load(stream, Loader=Loader)


def safe_load_all(stream: Any) -> Iterator[Any]:
    """`yaml.safe_load_all` with the limit."""
    return yaml.load_all(stream, Loader=Loader)
