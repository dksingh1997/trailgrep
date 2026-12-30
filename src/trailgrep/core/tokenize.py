"""Tokenisation that agrees with Quickwit's `default` tokenizer.

See docs/spec/event-model.md, section 3. A token is a maximal run of alphanumeric
characters, lowercased. A token of 255 UTF-8 bytes or more is dropped, because the engine
drops it too and search and detection must agree.
"""

from __future__ import annotations

import re
from typing import List

#: A token of this many UTF-8 bytes or more is no token. The engines keep one of 254
#: bytes and drop one of 255 (Quickwit's `default` tokenizer, measured on 0.9.3, and the
#: chunk engine, which repeats it), so the row check has to drop it as well: a token it
#: kept would be one that no index holds.
MAX_TOKEN_BYTES = 255
WILDCARDS = "*?"

# `\w` is "alphanumeric or underscore" for Unicode text, so `[^\W_]` is alphanumeric only.
_TOKEN = re.compile(r"[^\W_]+")
_PATTERN = re.compile(r"(?:[^\W_]|[*?])+")
_LONG_RUN = re.compile(r"[^\W_]{51,}")


def tokenize(text: str) -> List[str]:
    """Split text into lowercase tokens, dropping tokens the engine cannot index."""
    out = []
    for raw in _TOKEN.findall(text):
        token = raw.lower()
        # 63 characters are at most 252 bytes: only a longer token is measured.
        if len(token) > 63 and len(token.encode("utf-8")) >= MAX_TOKEN_BYTES:
            continue
        out.append(token)
    return out


def token_patterns(text: str) -> List[str]:
    """Like `tokenize`, but `*` and `?` stay inside tokens as glob characters."""
    return [raw.lower() for raw in _PATTERN.findall(text)]


def has_wildcard(text: str) -> bool:
    return "*" in text or "?" in text


def chunk_long_tokens(text: str, chunk_bytes: int = 200) -> List[str]:
    """Return extra strings that make over-long tokens findable by their pieces.

    For each token longer than `chunk_bytes` bytes, return its consecutive chunks. The
    ingest layer appends these to `_all`.
    """
    extra: List[str] = []
    for raw in _LONG_RUN.findall(text):
        if len(raw.encode("utf-8")) <= chunk_bytes:
            continue
        piece: List[str] = []
        size = 0
        for ch in raw:
            width = len(ch.encode("utf-8"))
            if size + width > chunk_bytes and piece:
                extra.append("".join(piece))
                piece, size = [], 0
            piece.append(ch)
            size += width
        if piece:
            extra.append("".join(piece))
    return extra
