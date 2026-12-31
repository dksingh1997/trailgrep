"""What was sent to a built-in index and is not settled in the store yet, written down
in the store.

    journal = Journal(store)
    seq = journal.claim("audit", ids, pending)      # before the engine publishes them
    journal.rows("audit")                           # what the next sending asks about
    journal.close([seq])                            # with the acknowledgement of the events

Events that wait in the store (the audit outbox) leave it only after the engine has
them. What the writer knows of a request in between it knows in memory: the ids it
wrote lately, the request the engine could not tell of. A process that starts after a
restart or a kill, or one that takes the work over, knows none of that and finds the
same events waiting. Sent again, they are in the index twice.

So a request for such events is written down here before the engine makes them part of
the index, with what the engine's `resolve` takes to say later what became of it. The
next sending, in whichever process, asks about every record before it sends anything.
A record goes in the transaction that takes its events out of the outbox, so the two
cannot come apart.

A record claims its events: while it is open no other request for one of them is
written down, so two processes that hold the same events cannot both publish them.

A record can say where its events wait in the store (`where`: for the audit outbox
the ids of their rows, which are given once and never again). A record whose events
have all left the store says nothing any more and goes. Whoever sends a part of the
events that wait at a time, and reads on past the ones it must leave, knows that from
the record's own events only: that a later part names none of them means nothing.

The rows are in the store's small outbox (`trailgrep.store.outbox`): they are not store
records, so they have no version and make no audit event, and no schema changes.
"""

from typing import Any, Callable, Dict, Iterable, List, Optional

from trailgrep.store.outbox import Outbox

__all__ = ["Journal", "Claim", "Claimed", "TOPIC", "MAX_CLAIMS"]

#: The outbox topic of an index is this and its name.
TOPIC = "sysindex.sent."
#: How many open records of one index are read. A sending leaves a handful.
MAX_CLAIMS = 1000


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _places(value: Any) -> Optional[List[int]]:
    """The places of a record as they may be written down: whole numbers, at least
    one. None for anything else, which reads as "it named none"."""
    if not isinstance(value, (list, tuple)) or not value:
        return None
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int):
            return None
    return list(value)


class Claimed(Exception):
    """The events are not this request's to publish: another request for them is not
    settled, or they are no longer waiting in the store."""


class Claim(object):
    """One record: the ids of the events of a request that are not settled, what
    `resolve` takes, how many events of the request were settled before them and how
    many of those the engine refused (the counts of `pending` start at the first event
    of the request), and when it was written (epoch seconds). where: the places of
    those events in the store, as their sender named them; None when it named none."""

    __slots__ = ("seq", "ids", "pending", "at", "known", "refused", "where")

    def __init__(self, seq: int, ids: List[str], pending: Dict[str, Any], at: float,
                 known: int = 0, refused: int = 0,
                 where: Optional[List[int]] = None) -> None:
        self.seq = seq
        self.ids = ids
        self.pending = pending
        self.at = at
        self.known = known
        self.refused = refused
        self.where = where


class Journal(object):
    """See the module docstring. Safe to share between threads and processes: every
    call is one transaction of the store."""

    def __init__(self, store: Any) -> None:
        self.store = store
        self.outbox = Outbox(store)

    def rows(self, index: str) -> List[Claim]:
        """The open records of an index, oldest first."""
        found = []
        for row in self.outbox.take(TOPIC + index, MAX_CLAIMS):
            body = row["body"]
            ids, pending = body.get("ids"), body.get("pending")
            if isinstance(ids, list) and isinstance(pending, dict):
                found.append(Claim(row["seq"], [str(item) for item in ids], pending,
                                   row["at"], _count(body.get("known")),
                                   _count(body.get("refused")), _places(body.get("where"))))
        return found

    def claim(self, index: str, ids: Iterable[str], pending: Dict[str, Any],
              mine: Iterable[int] = (), waiting: Optional[Callable[[], bool]] = None,
              known: int = 0, refused: int = 0,
              where: Optional[Iterable[int]] = None) -> int:
        """Write a request down and return the number of its record.

        Raises `Claimed`, and writes nothing, when an open record of the index that is
        not one of `mine` names one of the ids, or when `waiting` says that the events
        do not wait in the store any more (another process wrote and acknowledged
        them). Both are looked at in the transaction that writes the record.

        where: the places of the events in the store (whole numbers), when the sender
        can tell later from them whether the events still wait there."""
        wanted = [str(item) for item in ids]
        places = _places(None if where is None else list(where))
        own, asked = set(mine), set(wanted)
        with self.store.transaction():
            for row in self.rows(index):
                if row.seq not in own and asked.intersection(row.ids):
                    raise Claimed("another request for these events of the %s index is not "
                                  "settled yet" % index)
            if waiting is not None and not waiting():
                raise Claimed("the events do not wait in the store any more: another "
                              "process has written them to the %s index" % index)
            body = {"ids": wanted, "pending": dict(pending), "known": _count(known),
                    "refused": _count(refused)}  # type: Dict[str, Any]
            if places is not None:
                body["where"] = places
            return self.outbox.add(TOPIC + index, body)

    def close(self, seqs: Iterable[int]) -> int:
        """Remove records. Returns how many were there."""
        return self.outbox.ack(list(seqs))

    def open(self, index: str) -> int:
        """How many records of an index are open."""
        return self.outbox.backlog(TOPIC + index)
