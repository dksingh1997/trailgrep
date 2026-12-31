"""Strict integer bounds shared by node settings."""

import os


def number(name: str, default: int, low: int, high: int) -> int:
    text = os.environ.get(name, "").strip()
    try:
        value = int(text) if text else default
    except ValueError:
        value = -1
    if not low <= value <= high:
        raise ValueError("%s must be between %d and %d" % (name, low, high))
    return value
