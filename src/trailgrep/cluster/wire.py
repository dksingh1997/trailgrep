"""What a search node is sent and what it answers, as bytes.

The values are the ones the worker processes of one machine exchange (`fanout`):
search bodies, the per-chunk answers of `search.scan_chunk` and the rows of
`search.page_rows`. Between processes of one program they are pickled. Between
machines they are JSON, so that reading an answer cannot run code: a node that was
taken over can give wrong answers, and nothing more.

JSON has no tuples, no bytes and no keys other than strings, and the values have all
three. `pack` writes them as one-key objects whose key starts with U+0001, and
`unpack` reads them back; a dict that has such a key of its own, or a key that is
not a string, is written as a list of pairs. The answers of a scan, which can hold
one entry for every distinct value of a field, have a shape of their own that is
written without visiting every value twice (`pack_scanned`).
"""

from __future__ import annotations

import base64
import json
import zlib
from typing import Any, Dict, List, Optional, Tuple

__all__ = ["pack", "unpack", "pack_scanned", "unpack_scanned", "dumps", "loads", "WireError"]

_MARK = "\u0001"
_TUPLE, _BYTES, _PAIRS, _SET, _TYPE, _KEY = (_MARK + "t", _MARK + "b", _MARK + "d",
                                             _MARK + "s", _MARK + "y", _MARK + "k")
_TYPES = {"int": int, "float": float, "str": str, "bool": bool, "NoneType": type(None),
          "list": list, "dict": dict, "tuple": tuple, "bytes": bytes}
_NAMES = dict((kind, name) for name, kind in _TYPES.items())
_SCALARS = frozenset([str, int, float, bool, type(None)])
#: A body is compressed from this many bytes on.
_COMPRESS_FROM = 2048
_PLAIN, _PACKED = b"J", b"Z"
#: The most bytes a body may be when it is unpacked.
MAX_BYTES = 1 << 30


class WireError(ValueError):
    """A value that cannot be sent, or bytes that are not a value."""


def pack(value: Any) -> Any:
    """`value` as something `json.dumps` takes."""
    kind = type(value)
    if kind in _SCALARS:
        return value
    if kind is list:
        return [pack(item) for item in value]
    if kind is tuple:
        return {_TUPLE: [pack(item) for item in value]}
    if kind is dict:
        if all(type(key) is str and not key.startswith(_MARK) for key in value):
            return dict((key, pack(item)) for key, item in value.items())
        return {_PAIRS: [[pack(key), pack(item)] for key, item in value.items()]}
    if kind in (bytes, bytearray, memoryview):
        return {_BYTES: base64.b64encode(bytes(value)).decode("ascii")}
    if kind in (set, frozenset):
        return {_SET: [pack(item) for item in value]}
    if isinstance(value, type) and value in _NAMES:
        return {_TYPE: _NAMES[value]}
    raise WireError("a value of type %s cannot be sent to a search node" % (kind.__name__,))


def unpack(value: Any) -> Any:
    """What `pack` was given."""
    kind = type(value)
    if kind is list:
        return [unpack(item) for item in value]
    if kind is not dict:
        return value
    if len(value) == 1:
        (key, inner), = value.items()
        if key.startswith(_MARK):
            try:
                if key == _TUPLE:
                    return tuple([unpack(item) for item in inner])
                if key == _BYTES:
                    return base64.b64decode(inner)
                if key == _PAIRS:
                    return dict([(_hashable(unpack(name)), unpack(item))
                                 for name, item in inner])
                if key == _SET:
                    return set([_hashable(unpack(item)) for item in inner])
                if key == _TYPE:
                    return _TYPES[inner]
            except (KeyError, TypeError, ValueError) as err:
                raise WireError("an answer of a search node cannot be read: %s" % (err,))
            raise WireError("an answer of a search node cannot be read")
    return dict((key, unpack(item)) for key, item in value.items())


def _hashable(value: Any) -> Any:
    return tuple(_hashable(item) for item in value) if type(value) is list else value


# -- the answers of a scan --------------------------------------------------------------


def _pack_key(key: Any) -> Any:
    """One key of `search._Thin`: `(time, ingest time, leaves per field)`, with two
    more parts when the leaves are not all plain."""
    if type(key) is tuple and len(key) in (3, 5):
        parts = key[2]
        if type(parts) is tuple and all(
                type(values) is tuple and all(type(value) in _SCALARS for value in values)
                for values in parts):
            out = [key[0], key[1], [list(values) for values in parts]]
            if len(key) == 3:
                return out
            names = [_NAMES.get(kind) for kind in key[3]]
            if None not in names and all(type(text) is str for text in key[4]):
                return out + [names, list(key[4])]
    return {_KEY: pack(key)}


def _unpack_key(item: Any) -> Any:
    if type(item) is dict:
        return unpack(item[_KEY])
    key = (item[0], item[1], tuple([tuple(values) for values in item[2]]))
    if len(item) == 5:
        key += (tuple([_TYPES[name] for name in item[3]]), tuple(item[4]))
    return key


def pack_scanned(results: List[Any]) -> List[Any]:
    """The answers of `search.scan_chunk` for some chunks, for `json.dumps`."""
    out = []
    for count, collected, keys in results:
        if collected is not None:
            weights = collected[3:]
            collected = [[_pack_key(key) for key in collected[0]],
                         base64.b64encode(collected[1]).decode("ascii"),
                         [list(mark) for mark in collected[2]]]
            if weights:
                # The documents were weighed (`search._Thin`): how many events each
                # of the codes stands for.
                collected.append(base64.b64encode(weights[0]).decode("ascii"))
        if keys is not None:
            keys = [list(keys[0]), [list(pair) for pair in keys[1]]]
        out.append([count, collected, keys])
    return out


def unpack_scanned(items: Any) -> List[Tuple[int, Optional[Tuple[Any, ...]],
                                             Optional[Tuple[List[int], List[Any]]]]]:
    """What `pack_scanned` was given."""
    out = []
    try:
        for count, collected, keys in items:
            if collected is not None:
                weights = collected[3:]
                collected = ([_unpack_key(key) for key in collected[0]],
                             base64.b64decode(collected[1]),
                             [(mark[0], mark[1]) for mark in collected[2]])
                if weights:
                    collected += (base64.b64decode(weights[0]),)
            if keys is not None:
                keys = ([int(row) for row in keys[0]],
                        [(pair[0], pair[1]) for pair in keys[1]])
            out.append((int(count), collected, keys))
    except (KeyError, IndexError, TypeError, ValueError) as err:
        raise WireError("an answer of a search node cannot be read: %s" % (err,))
    return out


# -- bytes ------------------------------------------------------------------------------


def dumps(value: Any) -> bytes:
    """A packed value as the body of a request or an answer: one byte that says
    whether the rest is compressed, then JSON."""
    try:
        text = json.dumps(value, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as err:
        raise WireError("a value cannot be sent to a search node: %s" % (err,))
    if len(text) >= _COMPRESS_FROM:
        return _PACKED + zlib.compress(text, 1)
    return _PLAIN + text


def loads(data: bytes) -> Any:
    """What `dumps` was given."""
    try:
        if data[:1] == _PACKED:
            unpacker = zlib.decompressobj()
            text = unpacker.decompress(data[1:], MAX_BYTES)
            if unpacker.unconsumed_tail:
                raise WireError("an answer of a search node is too large")
        elif data[:1] == _PLAIN:
            text = data[1:]
        else:
            raise WireError("not a body of the search node protocol")
        return json.loads(text.decode("utf-8"))
    except (zlib.error, UnicodeDecodeError, ValueError) as err:
        if isinstance(err, WireError):
            raise
        raise WireError("a body of the search node protocol cannot be read: %s" % (err,))
