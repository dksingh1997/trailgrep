"""Look into a bucket: its top prefixes, the source types recognised under each, and
the newest objects under a prefix.

A bucket can hold millions of objects, so nothing here lists it from the start. The
code walks the key space one level at a time (`list_level`), with a fixed budget of
list calls, and looks at a sample of the objects it meets. Recognition is by key
pattern first: each source type's `key_regex` is tried against the sampled keys. Keys
that no pattern knows (an export, a copy under other names) are recognised by content:
the start of one object per prefix is read and compared with the reference events of
every source type (`trailgrep.sources.recognise`).
"""

from __future__ import annotations

import itertools
import os
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from trailgrep.objstore import LocalStore, ObjectInfo, ObjectStore, S3Store
from trailgrep.objstore import TMP_DIR
from trailgrep.sources import list_sources
from trailgrep.sources.recognise import Candidate, recognise

LIST_BUDGET = 40          # list calls one discovery may make
MAX_DEPTH = 8             # levels below the starting prefix
LEVEL_SAMPLE = 60         # objects looked at per level
WIDE_LEVEL = 8            # a level with more children than this is sampled, not walked
GENERIC_SCAN = 2000       # keys read when a store cannot list one level at a time
SNIFF_BUDGET = 4          # objects one discovery may open to recognise by content
SNIFF_RECORDS = 25        # records read from the start of such an object

_VARIABLE = re.compile(r"^(\d+|[a-z]{2}(-[a-z]+)+-\d|[A-Za-z_]+=[^/]*)$")
_GENERIC = (
    (re.compile(r"\.(json|ndjson|jsonl)(\.(gz|gzip|zst))?$", re.I), "custom:json"),
    (re.compile(r"\.csv(\.(gz|gzip|zst))?$", re.I), "custom:csv"),
    (re.compile(r"\.(log|txt)(\.(gz|gzip|zst))?$", re.I), "custom:text"),
)


def list_level(store: ObjectStore, prefix: str) -> Tuple[List[str], List[ObjectInfo]]:
    """One level of the key space: `(child prefixes, objects)` directly under `prefix`.

    A child prefix ends with `/`. At most a page of objects is returned (1000 for S3).
    `read_level` also says whether the level holds more than was read.
    """
    children, objects, _ = read_level(store, prefix)
    return children, objects


def read_level(store: ObjectStore, prefix: str
               ) -> Tuple[List[str], List[ObjectInfo], bool]:
    """`list_level` with a third value: True when the store has more under `prefix`
    than was read, so that child prefixes and objects may be missing from the answer.

    S3 answers one page of 1000 entries and says when there are more. A folder is
    read whole. Any other store is read from the start of its listing for
    `GENERIC_SCAN` keys: a child prefix that sorts after those keys is not seen.
    """
    if isinstance(store, S3Store):
        page = store.client.list_objects_v2(Bucket=store.bucket, Prefix=store.prefix + prefix,
                                            Delimiter="/", MaxKeys=1000)
        skip = len(store.prefix)
        children = [item["Prefix"][skip:] for item in page.get("CommonPrefixes") or ()]
        objects = [ObjectInfo(key=item["Key"][skip:], size=int(item["Size"]),
                              etag=str(item.get("ETag", "")).strip('"'),
                              last_modified=item["LastModified"])
                   for item in page.get("Contents") or () if item["Key"][skip:]]
        return sorted(children), objects, bool(page.get("IsTruncated"))
    if isinstance(store, LocalStore):
        folder_key, _, partial = prefix.rpartition("/")
        folder_key = folder_key + "/" if folder_key else ""
        folder = os.path.join(store.root, *[part for part in folder_key.split("/") if part])
        children, objects = [], []
        try:
            with os.scandir(folder) as scan:
                entries = sorted(scan, key=lambda entry: entry.name)
        except (FileNotFoundError, NotADirectoryError):
            return [], [], False
        for entry in entries:
            if not entry.name.startswith(partial):
                continue
            if entry.is_dir(follow_symlinks=False):
                if not (not folder_key and entry.name == TMP_DIR):
                    children.append(folder_key + entry.name + "/")
            elif entry.is_file(follow_symlinks=False):
                stat = entry.stat(follow_symlinks=False)
                objects.append(ObjectInfo(
                    key=folder_key + entry.name, size=stat.st_size,
                    etag="%x-%x" % (stat.st_size, stat.st_mtime_ns),
                    last_modified=datetime.fromtimestamp(stat.st_mtime, timezone.utc)))
        return children, objects, False
    # Any other store: read the start of the listing and cut the keys at the next `/`.
    # One key more than is used is asked for: it says whether the listing goes on.
    children_set, objects = set(), []
    cut = False
    for number, info in enumerate(itertools.islice(store.list(prefix), GENERIC_SCAN + 1)):
        if number >= GENERIC_SCAN:
            cut = True
            break
        rest = info.key[len(prefix):]
        if "/" in rest:
            children_set.add(prefix + rest.split("/", 1)[0] + "/")
        else:
            objects.append(info)
    return sorted(children_set), objects, cut


def suggest_prefix(keys: List[str]) -> str:
    """The prefix to propose for keys of one kind: what they share, up to the last `/`,
    without trailing date, region or `name=value` folders (those change with time)."""
    if not keys:
        return ""
    common = os.path.commonprefix(keys)
    parts = common.split("/")[:-1]
    while parts and _VARIABLE.match(parts[-1]):
        parts.pop()
    return "/".join(parts) + "/" if parts else ""


def _recognise(key: str, patterns: List[Tuple[Any, Any]]) -> List[Any]:
    return [source for pattern, source in patterns if pattern.search(key)]


def sniff(store: ObjectStore, key: str, records: int = SNIFF_RECORDS) -> List[Candidate]:
    """Source types the start of one object looks like, best first. Reads only as much of
    the object as its first records need; an unreadable object gives an empty list."""
    from trailgrep.ingest.formats import ParseStats, read_records
    raw = None
    try:
        raw = store.open(key)
        head = list(itertools.islice(
            read_records(raw, "auto", "auto", key, ParseStats()), records))
    except Exception:  # noqa: BLE001 - recognition is advice
        return []
    finally:
        close = getattr(raw, "close", None)
        if close is not None:
            try:
                close()
            except Exception:  # noqa: BLE001
                pass
    return recognise(head)


def keys_pattern(keys: List[str]) -> str:
    """A key pattern for files a source type's own pattern does not know: the ending
    they share (`\\.json\\.gz$`), or `.*` when they share none."""
    if not keys:
        return ".*"
    names = [key.rsplit("/", 1)[-1] for key in keys]
    ending = names[0]
    for name in names[1:]:
        while ending and not name.endswith(ending):
            ending = ending[1:]
    dot = ending.find(".")
    if dot < 0:
        return ".*"
    return re.escape(ending[dot:]) + "$"


def discover(store: ObjectStore, prefix: str = "") -> Dict[str, Any]:
    """The top prefixes under `prefix` and the source types recognised under each.

    Returns `prefixes` (one entry per first-level prefix, each with the `source_types`
    seen under it), `suggestions` (every recognised or guessed source type with the
    prefix to use, best first) and `scanned` (how much was looked at).
    `scanned.truncated` is true when not everything was looked at: the budget of list
    calls ran out, the walk stopped at `MAX_DEPTH`, or a level held more than one
    read of it returns (`read_level`), so a prefix may be missing from the answer.
    """
    patterns = [(re.compile(source.key_regex), source) for source in list_sources()
                if source.key_regex]
    calls = 0
    looked = 0
    truncated = False
    # top prefix -> source id -> matching keys;  top prefix -> unmatched keys
    hits: Dict[str, Dict[str, List[str]]] = {}
    other: Dict[str, List[str]] = {}
    sampled: Dict[str, int] = {}
    queue: List[Tuple[str, str, int]] = [(prefix, "", 0)]  # (prefix, its top prefix, depth)
    while queue:
        current, top, depth = queue.pop(0)
        if calls >= LIST_BUDGET:
            truncated = True
            break
        calls += 1
        children, objects, cut = read_level(store, current)
        truncated = truncated or cut
        if depth == 0:
            for child in children:
                hits.setdefault(child, {})
                other.setdefault(child, [])
                sampled.setdefault(child, 0)
        # Newest names sort last in dated layouts, so sample from the end.
        for info in objects[-LEVEL_SAMPLE:]:
            looked += 1
            bucket = top if depth else current
            hits.setdefault(bucket, {})
            other.setdefault(bucket, [])
            sampled[bucket] = sampled.get(bucket, 0) + 1
            found = _recognise(info.key, patterns)
            for source in found:
                hits[bucket].setdefault(source.id, []).append(info.key)
            if not found:
                other[bucket].append(info.key)
        if depth >= MAX_DEPTH:
            truncated = truncated or bool(children)
            continue
        if len(children) > WIDE_LEVEL:
            # Many siblings (accounts, regions, days): the first and the last two say
            # enough about the layout, and the last ones are the newest.
            children = children[:1] + children[-2:]
        for child in children:
            queue.append((child, child if depth == 0 else top, depth + 1))

    titles = {source.id: source.title for source in list_sources()}
    prefixes: List[Dict[str, Any]] = []
    suggestions: List[Dict[str, Any]] = []
    sniffed = 0
    for top in sorted(hits):
        types: List[Dict[str, Any]] = []
        for source_id, keys in sorted(hits[top].items(), key=lambda item: -len(item[1])):
            types.append({"source_type": source_id, "name": titles.get(source_id, source_id),
                          "prefix": suggest_prefix(keys), "sample_key": keys[-1],
                          "matched": len(keys), "confidence": "pattern"})
        unmatched = other.get(top, [])
        if unmatched and sniffed < SNIFF_BUDGET:
            sniffed += 1
            for candidate in sniff(store, unmatched[-1]):
                types.append({"source_type": candidate.source_type, "name": candidate.title,
                              "prefix": suggest_prefix(unmatched),
                              "sample_key": unmatched[-1], "matched": len(unmatched),
                              "confidence": "content", "score": round(candidate.score, 2),
                              "evidence": candidate.evidence,
                              # The source type's own key pattern does not match these
                              # names, so the connection needs this one.
                              "key_regex": keys_pattern(unmatched)})
        guessed: Dict[str, List[str]] = {}
        for key in other.get(top, []):
            for pattern, source_id in _GENERIC:
                if pattern.search(key):
                    guessed.setdefault(source_id, []).append(key)
                    break
        for source_id, keys in sorted(guessed.items(), key=lambda item: -len(item[1])):
            types.append({"source_type": source_id, "name": titles.get(source_id, source_id),
                          "prefix": suggest_prefix(keys), "sample_key": keys[-1],
                          "matched": len(keys), "confidence": "guess"})
        if top == prefix and not types and not sampled.get(top):
            continue  # nothing lies directly at the starting prefix
        prefixes.append({"prefix": top, "objects_sampled": sampled.get(top, 0),
                         "source_types": types})
        suggestions.extend(types)
    order = {"pattern": 0, "content": 1, "guess": 2}
    suggestions.sort(key=lambda item: (order.get(item["confidence"], 3),
                                       -item.get("score", 0), -item["matched"],
                                       item["prefix"]))
    note = None
    if not prefixes:
        note = ("Nothing is stored under this prefix yet. Check the bucket and the prefix, "
                "or continue and Trailgrep will read the first object that arrives.")
    elif not suggestions:
        note = ("No known log layout was recognised. Pick the prefix yourself and choose "
                "custom:json, custom:csv or custom:text as the source type.")
    return {"prefix": prefix, "prefixes": prefixes, "suggestions": suggestions,
            "scanned": {"list_calls": calls, "objects": looked, "truncated": truncated,
                        "objects_opened": sniffed},
            "note": note}


def newest_objects(store: ObjectStore, prefix: str, accept: Callable[[str], bool],
                   want: int = 3, budget: int = 30) -> List[ObjectInfo]:
    """Up to `want` recent objects under `prefix` whose key `accept` allows.

    Walks down the key space taking the last child first, because dated layouts
    (`.../2026/12/24/...`) sort oldest to newest. This finds the newest folder without
    listing the bucket; within the folders it visits it returns the newest objects.
    `read_newest` also says whether it looked at everything on its way.
    """
    return read_newest(store, prefix, accept, want, budget)[0]


def read_newest(store: ObjectStore, prefix: str, accept: Callable[[str], bool],
                want: int = 3, budget: int = 30
                ) -> Tuple[List[ObjectInfo], Dict[str, Any]]:
    """`newest_objects` with a second value, `{"list_calls": ..., "truncated": ...}`.

    `truncated` is True when the walk did not look at everything on its way: a level
    it read holds more than one read of it returns (`read_level`), or it stopped
    after `budget` list calls or 16 levels down with fewer than `want` objects. The
    objects are then the newest of what was looked at, which need not be the newest
    there are, and an empty answer does not say that the prefix holds no such object.
    """
    found: List[ObjectInfo] = []
    calls = [0]
    cut = [False]

    def visit(current: str, depth: int) -> None:
        if len(found) >= want:
            return
        if calls[0] >= budget or depth > 16:
            cut[0] = True       # a level that is there and was not looked at
            return
        calls[0] += 1
        children, objects, more = read_level(store, current)
        cut[0] = cut[0] or more
        good = sorted((info for info in objects if accept(info.key)),
                      key=lambda info: info.last_modified, reverse=True)
        found.extend(good[:want - len(found)])
        for child in sorted(children, reverse=True):
            if len(found) >= want:
                break
            visit(child, depth + 1)

    visit(prefix, 0)
    found.sort(key=lambda info: info.last_modified, reverse=True)
    return found[:want], {"list_calls": calls[0], "truncated": cut[0]}


def newest_note(scanned: Optional[Dict[str, Any]], shown: int,
                collected: bool = False) -> Optional[str]:
    """What a preview tells the person when `read_newest` did not look at everything
    (`scanned`, its second value) and found `shown` objects. None when it did.
    `collected`: the objects are what a connection collected, not files under a prefix
    the person chose."""
    if not scanned or not scanned.get("truncated"):
        return None
    if collected:
        return ("Not everything this connection has collected was looked at, so newer "
                "events than the ones shown here may exist.")
    if shown:
        return ("Not everything under this prefix was listed, so newer files than the "
                "ones shown here may exist. To preview one part of it, use a longer "
                "prefix: one year or one month, say.")
    return ("Not everything under this prefix was listed, so files that match may exist "
            "where Trailgrep did not look. Use a longer prefix (one year or one month, "
            "say), or paste events into `samples`.")


__all__ = ["discover", "list_level", "newest_note", "newest_objects", "read_level",
           "read_newest", "suggest_prefix"]
