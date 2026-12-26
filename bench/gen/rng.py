"""Seeding and id helpers for the generator.

Everything random in the generator comes from `random.Random` objects seeded with
`stable_seed`, or from `stable_*` helpers that hash their arguments. Python's own `hash()`
is never used, because it changes between processes.
"""

from __future__ import annotations

import hashlib
import random
from bisect import bisect
from typing import Any, List, Sequence, Tuple

B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
B62 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _digest(parts: Tuple[Any, ...], size: int) -> bytes:
    text = "\x1f".join(str(part) for part in parts)
    return hashlib.blake2b(text.encode("utf-8"), digest_size=size).digest()


def stable_seed(*parts: Any) -> int:
    """A 64-bit integer that depends only on the string forms of `parts`."""
    return int.from_bytes(_digest(parts, 8), "big")


def make_rng(*parts: Any) -> random.Random:
    """A `random.Random` seeded from `parts`."""
    return random.Random(stable_seed(*parts))


def stable_int(*parts: Any) -> int:
    """A 128-bit integer that depends only on `parts`."""
    return int.from_bytes(_digest(parts, 16), "big")


def _encode(value: int, alphabet: str, length: int) -> str:
    base = len(alphabet)
    out = []
    for _ in range(length):
        value, digit = divmod(value, base)
        out.append(alphabet[digit])
    return "".join(out)


def stable_hex(length: int, *parts: Any) -> str:
    """`length` hex characters derived from `parts`."""
    return _digest(parts, (length + 1) // 2).hex()[:length]


def stable_b32(length: int, *parts: Any) -> str:
    """`length` characters of the AWS id alphabet (A-Z, 2-7) derived from `parts`."""
    return _encode(int.from_bytes(_digest(parts, 16), "big"), B32, length)


def stable_b62(length: int, *parts: Any) -> str:
    """`length` alphanumeric characters derived from `parts`."""
    return _encode(int.from_bytes(_digest(parts, 20), "big"), B62, length)


def stable_uuid(*parts: Any) -> str:
    """A UUID-shaped string derived from `parts`."""
    return format_uuid(_digest(parts, 16).hex())


def format_uuid(hex32: str) -> str:
    return "%s-%s-%s-%s-%s" % (hex32[:8], hex32[8:12], hex32[12:16], hex32[16:20], hex32[20:32])


def rand_hex(rng: random.Random, length: int) -> str:
    """`length` random hex characters."""
    return "%0*x" % (length, rng.getrandbits(length * 4))


def rand_uuid(rng: random.Random) -> str:
    """A random UUID-shaped string (not a valid version 4 UUID; nothing checks the version)."""
    text = "%032x" % rng.getrandbits(128)
    return "%s-%s-%s-%s-%s" % (text[:8], text[8:12], text[12:16], text[16:20], text[20:])


def rand_b32(rng: random.Random, length: int) -> str:
    return _encode(rng.getrandbits(length * 5), B32, length)


def rand_b62(rng: random.Random, length: int) -> str:
    return _encode(rng.getrandbits(length * 6), B62, length)


def rand_b64(rng: random.Random, length: int) -> str:
    return _encode(rng.getrandbits(length * 6), B64, length)


def pick(rng: random.Random, items: Sequence[Any]) -> Any:
    """One item, uniformly. Uses only `rng.random()`, which is stable across Python versions."""
    return items[int(rng.random() * len(items))]


def between(rng: random.Random, low: int, high: int) -> int:
    """An integer in `[low, high]`."""
    return low + int(rng.random() * (high - low + 1))


class Weighted(object):
    """Pick items with fixed weights in O(log n)."""

    def __init__(self, pairs: Sequence[Tuple[Any, float]]):
        self.items: List[Any] = []
        self.cumulative: List[float] = []
        total = 0.0
        for item, weight in pairs:
            if weight <= 0:
                continue
            total += float(weight)
            self.items.append(item)
            self.cumulative.append(total)
        self.total = total

    def __len__(self) -> int:
        return len(self.items)

    def pick(self, rng: random.Random) -> Any:
        index = bisect(self.cumulative, rng.random() * self.total)
        if index >= len(self.items):
            index = len(self.items) - 1
        return self.items[index]


def zipf_weights(count: int, exponent: float = 1.0) -> List[float]:
    """Weights `1 / rank**exponent`, the long-tailed shape most activity follows."""
    return [1.0 / ((rank + 1) ** exponent) for rank in range(count)]
