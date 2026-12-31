"""The roll-up tree: the buckets of one stream rule, merged over six fixed spans.

    tree = RuleTree(stats_plan)                       # one per stream rule
    buckets = tree.minutes.get(minute) or tree.open_minute(minute)
    ...                                               # count an event in buckets[key]
    tree.touch(minute)                                # say that the minute changed
    merged, pool, nodes = tree.window(first, last)    # minutes [first, last), per group
    finish(merged, pool)                              # pick the samples

`trailgrep.detect.stream.StreamMatcher` keeps one tree per rule and answers
`matcher.window(rule_id, start, end)` from it. See docs/spec/detections.md, section 2.

**Nodes.** A node holds, for one rule and one group key, what a minute bucket holds: the
number of matches, the mergeable partial aggregates and the five newest matching events,
merged over the node's span. There are six node sizes, `LEVELS`: 1, 5, 15, 60, 360 and
1,440 minutes. A node of size `s` starts at a minute that is a multiple of `s`, counted
from the Unix epoch in UTC, so every node lies inside exactly one node of the next size.
The 1-minute nodes are the buckets events are counted in. They are the only state: every
larger node is derived from them.

**Reading.** `window(first, last)` covers the minutes `[first, last)` with the fewest
nodes (`cover`): the largest nodes that fit inside, smaller ones at both edges. It works
for any two whole minutes, aligned or not. An edge needs at most 4 nodes of 1 minute, 2
of 5, 3 of 15, 5 of 60 and 3 of 360, so a window reads at most `EDGE_NODES` (34) nodes
plus one for each whole UTC day inside it (`cover_bound`). A window that is a whole
number of days long reads fewer, because the part of a node that one edge lacks is the
part the other edge has: 1 node for a day that starts at midnight, at most 18 for any
other 24 hours, 30 for 30 days from midnight and at most 47 for any other 30 days. The
flat merge (`flat`, what the matcher did before the tree) reads one bucket per minute
that had a match: up to 1,440 and 43,200.

**The same answer.** A node is merged from its parts in time order, and a window from its
nodes in time order, which is the order the flat merge uses. Counts, `min`, `max`, `dc`,
`values`, integer sums, the display values and the samples are therefore identical to the
flat merge, ties included. One thing is not: a `sum` over floats is added in another
grouping (five minutes first, then the nodes), so it can differ in its last digits. That
is the difference `trailgrep.detect.aggregate` already documents for merged sums; as
there, "last digits" is relative to the largest value added, so a sum in which huge
values cancel can differ by more than its own last digits. Sums of integers are exact.

**Late events.** When a minute bucket changes, the larger nodes that contain it are
dropped (`touch`) and merged again from their parts by the next read that needs them.
They are not updated in place, for three reasons. Counting an event runs inside ingest
and must stay one bucket update under a short lock; updating in place would make it six.
Nearly every event belongs to a minute that no larger node covers yet, and then `touch`
is one comparison. And a late event costs at most 22 merges per group at the next read
(5 + 3 + 4 + 6 + 4 parts on the way up), paid once however many late events hit the node.

**Retention and memory.** `drop_before(minute)` removes the minute buckets before
`minute` and every larger node that starts before it, so a node never holds a minute
that is gone. The matcher calls it with the minute no window of the rule can reach any
more: the rule's `window` (or the late-event allowance, when that is longer) plus the
allowance once more before the clock, the rule it applied to minute buckets before the
tree. Memory is bounded by the minute buckets inside that
horizon: one per rule, group and minute that had a match. The tree adds at most five
larger nodes per minute that had a match (one of each size), and about 0.29 per minute
when every minute has matches. A larger node copies no event (its samples are the
minute buckets' own dictionaries) and holds, per group, partial aggregates no larger
than those of its parts together, so the larger nodes never hold more than five times
what the minute buckets hold; a group that only one part holds is shared with that
part, not copied, and a span without matches has no node at all. Larger nodes exist
only where a window was read: a rule with a ten-minute window never builds an hour.

**Threads.** A tree has no lock of its own. Every method must be called with the lock of
the matcher that owns the tree held, as `StreamMatcher` does; `finish` and the encoding
functions work on copies and need no lock.

**On disk.** Only the minute buckets are written (`snapshot`, `encode_minute`), with the
ids of the events counted in each minute (`encode_ids`), as compressed JSON in the tables
`rollup_*` of the detect state file (`trailgrep.detect.state`). `StreamMatcher.flush`
writes the minutes that changed and `StreamMatcher.restore` reads them back; the larger
nodes are merged again by the first read after a start. What a stop or a crash can lose
is said there. A value in a sample event that JSON cannot hold (there is none in an
event that ingest parsed) is written as its string form.
"""

from __future__ import annotations

import json
import zlib
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .aggregate import StatsPlan
from .alerting import MAX_SAMPLES, sample_order

__all__ = ["LEVELS", "FANOUT", "EDGE_NODES", "FORMAT", "Bucket", "WindowGroup", "RuleTree",
           "cover", "cover_bound", "finish", "merge_buckets", "encode_minute",
           "decode_minute", "encode_ids", "decode_ids"]

#: Node sizes in minutes. Each divides the next.
LEVELS = (1, 5, 15, 60, 360, 1440)
#: How many nodes of one size make a node of the next: 5, 3, 4, 6, 4.
FANOUT = tuple(LEVELS[level + 1] // LEVELS[level] for level in range(len(LEVELS) - 1))
#: The most nodes smaller than a day that one window reads, both edges together.
EDGE_NODES = 2 * sum(fan - 1 for fan in FANOUT)
#: Version of what `encode_minute` writes. Stored state of another version is not read.
FORMAT = 1
_NEVER = -(1 << 62)
_NOTHING: Dict[Any, Any] = {}       # the node of a span without matches; never written to
_SECOND = 1000000                   # microseconds


def sample_copy(event: Dict[str, Any], index: Optional[str] = None) -> Dict[str, Any]:
    """The event as a sample of a detection. `_time` is written the way a search hands it
    back (no trailing zeros in the fraction), so that a detection carries the same samples
    whether the stream matcher or a scheduled query found them."""
    kept = {key: value for key, value in event.items() if key != "_all"}
    if index is not None:
        kept["_index"] = index
    when = kept.get("_time")
    if isinstance(when, str) and when.endswith("0Z") and "." in when:
        kept["_time"] = when[:-1].rstrip("0").rstrip(".") + "Z"
    return kept


def join_indexes(left: Optional[Tuple[str, ...]], right: Optional[Tuple[str, ...]]
                 ) -> Optional[Tuple[str, ...]]:
    """The indexes of two parts of a group together: every name of either. None, not
    known, when one of the parts does not know all of its own."""
    if left is None or right is None:
        return None
    if not right or left == right:
        return left
    if not left:
        return right
    return left + tuple(name for name in right if name not in left)


class Bucket(object):
    """What one rule holds for one group over one node: the matches, the partial
    aggregates, the newest samples as `(microseconds, event)` and, for a rule with
    `stats`, the display values of the group as its newest event spelled them.

    `indexes` names the index of every event that was counted, not of the samples
    alone: an alert made from the bucket is shown only to a reader of all of them.
    None when that is not known for one of the events (it was counted without an
    index, or the bucket was stored before the indexes were kept)."""

    __slots__ = ("n", "samples", "partials", "shown", "shown_micros", "indexes")

    def __init__(self, partials: Optional[List[Any]] = None) -> None:
        self.n = 0
        self.samples: List[Tuple[int, Dict[str, Any]]] = []
        self.partials = partials
        self.shown: Tuple[Any, ...] = ()
        self.shown_micros = -1
        self.indexes: Optional[Tuple[str, ...]] = ()

    def add_sample(self, micros: int, event: Dict[str, Any],
                   index: Optional[str] = None) -> None:
        """Keep the five newest events. Among events of the same instant the choice is by
        `sample_order`, not by arrival, so it is the same however the events came in."""
        samples = self.samples
        if len(samples) < MAX_SAMPLES:
            samples.append((micros, sample_copy(event, index)))
            return
        oldest = min(sample[0] for sample in samples)
        if micros < oldest:
            return
        ties = [number for number, sample in enumerate(samples) if sample[0] == oldest]
        worst = max(ties, key=lambda number: sample_order(samples[number][1]))
        if micros > oldest or sample_order(event) < sample_order(samples[worst][1]):
            samples[worst] = (micros, sample_copy(event, index))


class WindowGroup(object):
    """What the buckets of one group hold inside a window, merged. `indexes`: the
    index of every event of the group in the window, None when that is not known for
    one of them (see `Bucket`)."""

    __slots__ = ("key", "n", "samples", "partials", "shown", "indexes")

    def __init__(self, key: Any) -> None:
        self.key = key
        self.n = 0
        self.samples: List[Dict[str, Any]] = []
        self.partials: Optional[List[Any]] = None
        self.shown: Tuple[Any, ...] = ()
        self.indexes: Optional[Tuple[str, ...]] = ()


def cover(first: int, last: int) -> List[Tuple[int, int]]:
    """The fewest nodes that hold exactly the minutes `[first, last)`, in time order, as
    `(level, number)`: the node of `LEVELS[level]` minutes that starts at minute
    `number * LEVELS[level]`. At each minute it takes the largest node that starts there
    and ends inside the range; because every node lies inside one node of the next size,
    those are the nodes that fit and have no fitting node around them."""
    out: List[Tuple[int, int]] = []
    position = int(first)
    last = int(last)
    top = len(LEVELS) - 1
    while position < last:
        level = top
        while level and (position % LEVELS[level] or position + LEVELS[level] > last):
            level -= 1
        out.append((level, position // LEVELS[level]))
        position += LEVELS[level]
    return out


def cover_bound(first: int, last: int) -> int:
    """A number `cover(first, last)` never exceeds: `EDGE_NODES` for the two edges and
    one node for every whole UTC day inside the range."""
    day = LEVELS[-1]
    return EDGE_NODES + max(0, int(last) // day - -(-int(first) // day))


def _pair_order(pair: Tuple[int, Dict[str, Any]]) -> Tuple[float, str]:
    return sample_order(pair[1])


def _recent(pool: List[Tuple[int, Dict[str, Any]]]) -> List[Tuple[int, Dict[str, Any]]]:
    """The samples of `pool` that can be among the five `sample_order` puts first, in
    the order they have in `pool`: those no more than a second older than the fifth
    newest. `sample_order` sorts by the time of the event before anything else, and the
    microseconds beside a sample are that same time (both come from `parse_rfc3339`),
    so an older sample has five before it. This saves parsing the time of every sample
    of a long window; the second is there so that nothing hangs on how a float rounds."""
    if len(pool) <= MAX_SAMPLES:
        return pool
    cut = sorted(pair[0] for pair in pool)[-MAX_SAMPLES] - _SECOND
    return [pair for pair in pool if pair[0] >= cut]


def merge_buckets(stats: Optional[StatsPlan], buckets: Sequence[Bucket]) -> Bucket:
    """One bucket that holds what `buckets` hold together. They must be given in time
    order: where two values tie (`min` of 1 and 1.0, two samples of one instant with
    the same id) the earlier one is kept, as in the flat merge."""
    node = Bucket(stats.new() if stats is not None else None)
    pool: List[Tuple[int, Dict[str, Any]]] = []
    for bucket in buckets:
        node.n += bucket.n
        node.indexes = join_indexes(node.indexes, bucket.indexes)
        if stats is not None:
            stats.merge(node.partials, bucket.partials)
            if bucket.shown_micros >= node.shown_micros:
                node.shown_micros = bucket.shown_micros
                node.shown = bucket.shown
        pool.extend(bucket.samples)
    pool = _recent(pool)
    if len(pool) > MAX_SAMPLES:
        # A stable sort: of two samples that sort alike the one from the earlier part
        # stays first, which is where the flat merge finds it.
        pool = sorted(pool, key=_pair_order)[:MAX_SAMPLES]
    node.samples = pool         # five or fewer need no order: a window sorts them again
    return node


def _fold(stats: Optional[StatsPlan], node: Dict[Any, Bucket],
          merged: Dict[Any, WindowGroup], newest: Dict[Any, int],
          pool: Dict[Any, List[Tuple[int, Dict[str, Any]]]]) -> None:
    """Add the buckets of one node to the groups of a window."""
    for key, bucket in node.items():
        group = merged.get(key)
        if group is None:
            group = merged[key] = WindowGroup(key)
            pool[key] = []
            if stats is not None:
                group.partials = stats.new()
        group.n += bucket.n
        group.indexes = join_indexes(group.indexes, bucket.indexes)
        if stats is not None:
            stats.merge(group.partials, bucket.partials)
            if bucket.shown_micros >= newest.get(key, -1):
                newest[key] = bucket.shown_micros
                group.shown = bucket.shown
        pool[key].extend(bucket.samples)


def finish(merged: Dict[Any, WindowGroup],
           pool: Dict[Any, List[Tuple[int, Dict[str, Any]]]], shortcut: bool = True
           ) -> Dict[Any, WindowGroup]:
    """Give every group of a window its samples: the five newest, newest first. Needs no
    lock: `merged` and `pool` belong to the caller. Without `shortcut` every sample of
    the pool is sorted, as the matcher did before the tree; with it only those that can
    be among the five (`_recent`). The result is the same."""
    for key, group in merged.items():
        pairs = _recent(pool[key]) if shortcut else pool[key]
        group.samples = sorted((sample for _, sample in pairs),
                               key=sample_order)[:MAX_SAMPLES]
    return merged


class RuleTree(object):
    """The buckets of one stream rule. Not locked: see the module text.

    stats: the rule's `StatsPlan`, or None for a rule without `stats`.

    minutes: minute -> group key -> `Bucket`. The state; everything else follows from it.
    seen: minute -> the `_id`s of the events counted there, which is how the matcher
        recognises an event that is passed twice. `seen_count` is how many there are.
    dirty: the minutes that changed since `StreamMatcher.flush` last wrote them.
    floor: the minute `drop_before` was last called with.
    stored: whether the rows of this rule in the state file are this tree's (apart from
        the `dirty` minutes). When not, the next flush replaces them all.
    stored_floor: the `floor` the state file was last brought up to.
    """

    __slots__ = ("stats", "minutes", "nodes", "occupied", "built", "seen", "seen_count",
                 "dirty", "floor", "stored", "stored_floor")

    def __init__(self, stats: Optional[StatsPlan] = None) -> None:
        self.stats = stats
        self.minutes: Dict[int, Dict[Any, Bucket]] = {}
        # For every size above one minute: node number -> group key -> Bucket, for the
        # nodes that were merged and are still right, and the numbers of the nodes that
        # have a minute bucket inside them at all.
        self.nodes: List[Dict[int, Dict[Any, Bucket]]] = [{} for _ in FANOUT]
        self.occupied: List[Set[int]] = [set() for _ in FANOUT]
        self.built = _NEVER             # no merged node holds this minute or a later one
        self.seen: Dict[int, Set[str]] = {}
        self.seen_count = 0
        self.dirty: Set[int] = set()
        self.floor = _NEVER
        self.stored = False
        self.stored_floor = _NEVER

    # -- writing -----------------------------------------------------------------

    def open_minute(self, minute: int) -> Dict[Any, Bucket]:
        """The (new, empty) buckets of a minute that had none."""
        buckets = self.minutes[minute] = {}
        for level, occupied in enumerate(self.occupied):
            occupied.add(minute // LEVELS[level + 1])
        return buckets

    def touch(self, minute: int) -> None:
        """A bucket of `minute` changed: write the minute at the next flush, and drop the
        larger nodes that hold it, so that no read is answered from a stale one."""
        self.dirty.add(minute)
        if minute < self.built:
            self.invalidate(minute)

    def invalidate(self, minute: int) -> None:
        for level, nodes in enumerate(self.nodes):
            nodes.pop(minute // LEVELS[level + 1], None)

    def absorb(self, minute: int, buckets: Dict[Any, Bucket]) -> None:
        """Take the buckets of a minute as they were read from the state file. Where the
        tree already counted events in that minute (they arrived before the file was
        read), both are kept: the stored bucket is the earlier one."""
        have = self.minutes.get(minute)
        if have is None:
            have = self.open_minute(minute)
        for key, bucket in buckets.items():
            mine = have.get(key)
            have[key] = bucket if mine is None \
                else merge_buckets(self.stats, (bucket, mine))
        if minute < self.built:
            self.invalidate(minute)

    def remember(self, minute: int, ids: Iterable[str]) -> None:
        """Take the ids of the events that were counted in a minute before a restart."""
        seen = self.seen.get(minute)
        if seen is None:
            seen = self.seen[minute] = set()
        before = len(seen)
        seen.update(ids)
        self.seen_count += len(seen) - before

    def drop_nodes(self) -> None:
        """Drop every node larger than a minute. The next read merges the ones it needs
        again, as the first read after a start does."""
        self.nodes = [{} for _ in FANOUT]
        self.built = _NEVER

    def clear(self) -> None:
        """Forget everything: the tree of a rule that starts again."""
        self.minutes = {}
        self.nodes = [{} for _ in FANOUT]
        self.occupied = [set() for _ in FANOUT]
        self.built = _NEVER
        self.seen = {}
        self.seen_count = 0
        self.dirty = set()
        self.stored = False

    # -- reading -----------------------------------------------------------------

    def _node(self, level: int, number: int) -> Dict[Any, Bucket]:
        """The node `number` of size `LEVELS[level]` (level 1 and up), merged from the
        nodes one size below when it is not there or was dropped by `touch`."""
        nodes = self.nodes[level - 1]
        node = nodes.get(number)
        if node is not None:
            return node
        if number not in self.occupied[level - 1]:
            return _NOTHING
        fan = FANOUT[level - 1]
        first = number * fan
        parts = []
        if level == 1:
            minutes = self.minutes
            for part in range(first, first + fan):
                found = minutes.get(part)
                if found:
                    parts.append(found)
        else:
            for part in range(first, first + fan):
                found = self._node(level - 1, part)
                if found:
                    parts.append(found)
        if not parts:
            node = _NOTHING
        elif len(parts) == 1:
            node = parts[0]             # one part holds all of it: share, do not copy
        else:
            node = self._merge(parts)
        nodes[number] = node
        end = (number + 1) * LEVELS[level]
        if end > self.built:
            self.built = end
        return node

    def _merge(self, parts: List[Dict[Any, Bucket]]) -> Dict[Any, Bucket]:
        out: Dict[Any, Bucket] = {}
        several: Dict[Any, List[Bucket]] = {}
        for part in parts:
            for key, bucket in part.items():
                have = out.get(key)
                if have is None:
                    out[key] = bucket   # shared with the part until another part has it
                    continue
                found = several.get(key)
                if found is None:
                    several[key] = [have, bucket]
                else:
                    found.append(bucket)
        for key, buckets in several.items():
            out[key] = merge_buckets(self.stats, buckets)
        return out

    def window(self, first: int, last: int
               ) -> Tuple[Dict[Any, WindowGroup],
                          Dict[Any, List[Tuple[int, Dict[str, Any]]]], int]:
        """What the minutes `[first, last)` hold, merged per group key, read from the
        fewest nodes: `(groups, sample pool per group, nodes read)`. Nodes without a
        match are not counted as read. Pass the first two to `finish`."""
        stats = self.stats
        merged: Dict[Any, WindowGroup] = {}
        newest: Dict[Any, int] = {}
        pool: Dict[Any, List[Tuple[int, Dict[str, Any]]]] = {}
        read = 0
        minutes = self.minutes
        for level, number in cover(first, last):
            node = minutes.get(number) if level == 0 else self._node(level, number)
            if node:
                read += 1
                _fold(stats, node, merged, newest, pool)
        return merged, pool, read

    def flat(self, first: int, last: int
             ) -> Tuple[Dict[Any, WindowGroup],
                        Dict[Any, List[Tuple[int, Dict[str, Any]]]], int]:
        """The same as `window`, read from the minute buckets alone, one by one: what
        the matcher did before there was a tree. Kept as the reference the tree is
        tested and measured against; pass the result to `finish` without `shortcut`."""
        stats = self.stats
        merged: Dict[Any, WindowGroup] = {}
        newest: Dict[Any, int] = {}
        pool: Dict[Any, List[Tuple[int, Dict[str, Any]]]] = {}
        if len(self.minutes) <= last - first:
            found = sorted(minute for minute in self.minutes if first <= minute < last)
        else:
            found = [minute for minute in range(first, last) if minute in self.minutes]
        for minute in found:
            _fold(stats, self.minutes[minute], merged, newest, pool)
        return merged, pool, len(found)

    # -- retention ---------------------------------------------------------------

    def drop_before(self, minute: int) -> List[int]:
        """Drop the minute buckets and the seen ids before `minute`, and every larger
        node that starts before it. Returns the minutes whose buckets went."""
        stale = [found for found in self.minutes if found < minute]
        for found in stale:
            del self.minutes[found]
        for found in [found for found in self.seen if found < minute]:
            self.seen_count -= len(self.seen.pop(found))
        for level in range(1, len(LEVELS)):
            size = LEVELS[level]
            nodes = self.nodes[level - 1]
            for number in [number for number in nodes if number * size < minute]:
                del nodes[number]
            occupied = self.occupied[level - 1]
            occupied.difference_update(
                [number for number in occupied if (number + 1) * size <= minute])
        if stale:
            self.dirty.difference_update(stale)
        self.floor = minute
        return stale

    def sizes(self) -> Dict[str, int]:
        """How much the tree holds: minutes with a bucket, minute buckets, larger nodes
        that are merged, and the group buckets in those."""
        return {"minutes": len(self.minutes),
                "buckets": sum(len(keys) for keys in self.minutes.values()),
                "nodes": sum(len(nodes) for nodes in self.nodes),
                "node_buckets": sum(len(keys) for nodes in self.nodes
                                    for keys in nodes.values())}

    # -- what is written -----------------------------------------------------------

    def snapshot(self, minute: int) -> Optional[List[Tuple[Any, ...]]]:
        """The buckets of one minute as values that no later event changes, for
        `encode_minute`. None when the minute has none."""
        buckets = self.minutes.get(minute)
        if not buckets:
            return None
        return [(key, bucket.n, bucket.shown, bucket.shown_micros,
                 None if bucket.partials is None
                 else [partial.dump() for partial in bucket.partials],
                 list(bucket.samples), bucket.indexes)
                for key, bucket in buckets.items()]


def _pack(value: Any) -> bytes:
    text = json.dumps(value, separators=(",", ":"), default=str)
    return zlib.compress(text.encode("utf-8"), 1)


def _unpack(body: Any) -> Any:
    return json.loads(zlib.decompress(bytes(body)).decode("utf-8"))


def encode_minute(rows: List[Tuple[Any, ...]]) -> bytes:
    """What `RuleTree.snapshot` returned, as the bytes that are stored. The last
    value of a bucket is the names of its indexes, or null when they are not known."""
    return _pack([[list(key), n, list(shown), shown_micros, partials,
                   [[micros, event] for micros, event in samples],
                   None if indexes is None else list(indexes)]
                  for key, n, shown, shown_micros, partials, samples, indexes in rows])


def _stored_indexes(row: List[Any]) -> Optional[Tuple[str, ...]]:
    """The indexes of a stored bucket. One that was written before the indexes were
    kept has six values and none of them says it: not known, so that an alert made
    from it names every index of its rule, never the indexes of its samples alone."""
    said = row[6] if len(row) > 6 else None
    if not isinstance(said, list) or not all(isinstance(name, str) and name for name in said):
        return None
    return tuple(said)


def decode_minute(stats: Optional[StatsPlan], body: Any) -> Dict[Any, Bucket]:
    """The buckets of one minute from stored bytes. Raises when the bytes are not what
    `encode_minute` wrote for a rule with this `stats`."""
    out: Dict[Any, Bucket] = {}
    for row in _unpack(body):
        key, n, shown, shown_micros, partials, samples = row[:6]
        bucket = Bucket(stats.new() if stats is not None else None)
        bucket.indexes = _stored_indexes(row)
        if (bucket.partials is None) != (partials is None):
            raise ValueError("stored partial aggregates do not fit the rule")
        if bucket.partials is not None:
            if len(partials) != len(bucket.partials):
                raise ValueError("stored partial aggregates do not fit the rule")
            for partial, state in zip(bucket.partials, partials):
                partial.load(state)
        bucket.n = int(n)
        bucket.shown = tuple(shown)
        bucket.shown_micros = int(shown_micros)
        bucket.samples = [(int(micros), dict(event)) for micros, event in samples]
        out[tuple(key)] = bucket
    return out


def encode_ids(ids: Iterable[str]) -> bytes:
    return _pack(sorted(ids))


def decode_ids(body: Any) -> List[str]:
    found = _unpack(body)
    if not isinstance(found, list) or not all(isinstance(item, str) for item in found):
        raise ValueError("stored event ids are not a list of text")
    return found
