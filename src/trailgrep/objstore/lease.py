"""Leases in an object store: who works on a thing that several machines share.

A lease on `parts/p0007` is an object next to it:

    parts/p0007.lease.0000000003      {"owner": "...", "expires": 1766650000.0}

The number is its generation. The rules:

- **Take.** Look at the newest generation. When it is in force (not released, not
  past its time) the thing is someone else's. Otherwise write the next generation
  with a write that only succeeds when no such object exists
  (`objstore.put_if_absent`): of any number of takers exactly one gets it.
- **Renew.** The holder writes its own generation again with a later time, and has
  lost the lease when a newer generation exists.
- **Release.** The holder writes its generation as released. The object stays until
  the next taker has made the generation after it, and only then is removed.
- **Look again.** A taker that looked a long time ago can find the number it wants
  free again, because the generations before the newest are removed. A newer one
  exists whenever that happens, so a taker lists once more after it has written, and
  gives way when it sees a generation after its own.

A store that cannot make the conditional write (`atomic_create` says so) is used with
a pause instead: write the generation, wait `settle` seconds, read it back, and hold
it when it still names you. That is right unless a taker is held up for longer than
`settle` between looking and writing.

Two things use it: the ingest nodes, for the parts of a job (`cluster/ingestnode.py`),
and the chunk engine, for the right to merge and delete in an index that is kept in a
bucket (`engine/chunk/remote.py`).

Times are compared between machines, so their clocks have to agree to within
`margin` seconds: a lease counts as in force until that long after its time.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
import weakref
from typing import Any, Callable, Dict, List, Optional

from . import put_if_absent, read_current

__all__ = ["Lease", "Renewer", "atomic_create", "new_owner", "LEASE_SECONDS",
           "SETTLE_SECONDS", "MARGIN_SECONDS"]

#: A lease is in force for this long after it was written; the holder writes it again
#: three times in that time.
LEASE_SECONDS = 60.0
#: Seconds between writing and reading back, on a store without conditional writes.
SETTLE_SECONDS = 0.3
#: How far the clocks of two machines may be apart.
MARGIN_SECONDS = 5.0
_PART = ".lease."
_DIGITS = 10

#: What `atomic_create` found, by the identity of the store object while it lives.
_ATOMIC: Dict[int, Any] = {}
_ATOMIC_LOCK = threading.Lock()


def new_owner() -> str:
    """A name for one process that takes leases: the host, the process and a random
    part, so that a process started again is another owner."""
    try:
        host = socket.gethostname()
    except Exception:  # noqa: BLE001 - a host without a name still gets one
        host = "host"
    return "%s-%d-%s" % (host[:40], os.getpid(), os.urandom(4).hex())


def atomic_create(store: Any, prefix: str) -> bool:
    """Whether `put_if_absent` of this store keeps its promise. Tried once for each
    store object, with an object under `prefix` that is removed again: the first write
    has to succeed and the second has to be refused. A service that takes the header
    and ignores it is found out here."""
    with _ATOMIC_LOCK:
        known = _ATOMIC.get(id(store))
    if known is not None and known[0]() is store:
        return known[1]
    key = "%sprobe.%s" % (prefix, os.urandom(6).hex())
    try:
        first = put_if_absent(store, key, b"1")
        second = put_if_absent(store, key, b"2") if first else None
    finally:
        try:
            store.delete(key)
        except Exception:  # noqa: BLE001 - the probe is a few bytes; it may stay
            pass
    found = first is True and second is False
    try:
        kept = weakref.ref(store)
    except TypeError:
        return found        # an object that cannot be watched: tried again next time
    with _ATOMIC_LOCK:
        for number in [number for number, item in _ATOMIC.items() if item[0]() is None]:
            del _ATOMIC[number]
        _ATOMIC[id(store)] = (kept, found)
    return found


class Lease(object):
    """One process's hold on `key` in `store`.

    seconds: how long a written lease is in force. settle: see the top of this file.
    atomic: whether the store makes conditional writes; None asks `atomic_create`.
    clock: the time in seconds, for tests.
    """

    def __init__(self, store: Any, key: str, owner: str, seconds: float = LEASE_SECONDS,
                 settle: float = SETTLE_SECONDS, margin: float = MARGIN_SECONDS,
                 atomic: Optional[bool] = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.store = store
        self.key = key
        self.owner = owner
        self.seconds = float(seconds)
        self.settle = float(settle)
        self.margin = float(margin)
        self.clock = clock
        self._atomic = atomic
        #: The generation this object holds; 0: none.
        self.generation = 0
        # Validity starts at the timestamp in the request, even if its reply
        # arrives much later. A lost generation must never regain permission.
        self.valid_until: Optional[float] = None

    # -- the objects ---------------------------------------------------------------

    def _name(self, generation: int) -> str:
        return "%s%s%0*d" % (self.key, _PART, _DIGITS, generation)

    def generations(self) -> List[int]:
        """The generations that exist, the oldest first."""
        prefix = self.key + _PART
        found = []
        for info in self.store.list(prefix):
            text = info.key[len(prefix):]
            if text.isdigit():
                found.append(int(text))
        return sorted(found)

    def _read(self, generation: int) -> Optional[Dict[str, Any]]:
        """What a generation says. None: it is not there. An object that cannot be read
        as a lease holds nothing: it counts as one that has run out."""
        try:
            data = read_current(self.store, self._name(generation))
        except FileNotFoundError:
            return None
        try:
            found = json.loads(data.decode("utf-8"))
        except ValueError:
            return {}
        return found if isinstance(found, dict) else {}

    def _body(self, released: bool = False) -> bytes:
        now = self.clock()
        return json.dumps({"owner": self.owner, "released": released, "written": now,
                           "expires": 0.0 if released else now + self.seconds},
                          sort_keys=True).encode("utf-8")

    def _in_force(self, held: Optional[Dict[str, Any]]) -> bool:
        if held is None or held.get("released"):
            return False
        try:
            expires = float(held.get("expires") or 0)
        except (TypeError, ValueError):
            return False
        return expires + self.margin > self.clock()

    @property
    def atomic(self) -> bool:
        if self._atomic is None:
            folder = self.key.rpartition("/")[0]
            self._atomic = atomic_create(self.store, folder + "/" if folder else "")
        return self._atomic

    # -- what a holder does ----------------------------------------------------------

    def holder(self) -> Optional[Dict[str, Any]]:
        """What the newest generation says when it is in force, else None."""
        found = self.generations()
        if not found:
            return None
        held = self._read(found[-1])
        return held if self._in_force(held) else None

    def take(self) -> bool:
        """Try to become the holder. False when the lease is someone else's, or when
        another taker was faster."""
        found = self.generations()
        newest = found[-1] if found else 0
        if newest:
            held = self._read(newest)
            if held is None:
                return False     # it went away while we looked: a taker is at work
            if self._in_force(held):
                if held.get("owner") != self.owner:
                    return False
                self.generation = newest
                self.valid_until = float(held["expires"])
                return self.renew()
        target = newest + 1
        atomic = self.atomic
        body = self._body()
        expires = float(json.loads(body)["expires"])
        if atomic:
            if not put_if_absent(self.store, self._name(target), body):
                # Someone else's, unless it is our own write that a client sent twice
                # (the first try arrived, its answer did not).
                again = self._read(target)
                if again is None or again.get("owner") != self.owner:
                    return False
                expires = float(again.get("expires") or 0)
        else:
            self.store.put(self._name(target), body)
            if self.settle > 0:
                time.sleep(self.settle)
            again = self._read(target)
            if again is None or again.get("owner") != self.owner:
                return False
        after = self.generations()
        if not after or after[-1] != target:
            # What was looked at was old: the number was free because a later holder
            # had removed it. That holder's generation stands.
            if target in after:
                try:
                    self.store.delete(self._name(target))
                except Exception:  # noqa: BLE001 - it is not the newest: it does no harm
                    pass
            return False
        self.valid_until = expires
        for old in after[:-1]:
            try:
                self.store.delete(self._name(old))
            except Exception:  # noqa: BLE001 - an old generation that stays does no harm
                pass
        if self.clock() >= expires:
            self.generation = 0
            return False
        self.generation = target
        return True

    def renew(self) -> bool:
        """Write the lease again. False when it is no longer ours: stop the work."""
        if not self.generation:
            return False
        generation = self.generation
        until = self.valid_until
        found = self.generations()
        if not found or found[-1] != generation or self.generation != generation \
                or (until is not None and self.clock() >= until):
            self.generation = 0
            return False
        body = self._body()
        self.store.put(self._name(generation), body)
        # The old generation may have expired and been replaced while the
        # network blocked. Its late PUT cannot override the later generation.
        if self.generation != generation or (until is not None and self.clock() >= until):
            self.generation = 0
            return False
        self.valid_until = float(json.loads(body)["expires"])
        return True

    def release(self) -> None:
        """Give the lease up. Nothing happens when it was lost before."""
        generation, self.generation = self.generation, 0
        if not generation:
            return
        found = self.generations()
        if found and found[-1] == generation:
            self.store.put(self._name(generation), self._body(released=True))


class Renewer(object):
    """Keeps a lease in force from a thread of its own while its holder works, and
    says when it was lost.

        with Renewer(lease) as kept:
            ...
            if kept.lost: stop

    A store that cannot be reached counts as "not renewed": the lease is lost when
    its time has run out without a renewal.
    """

    def __init__(self, lease: Lease, observe: Optional[Callable[[str], None]] = None) -> None:
        self.lease = lease
        self._observe = observe
        self.lost = False
        self._done = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._good_until = lease.valid_until or lease.clock() + lease.seconds

    def __enter__(self) -> "Renewer":
        self._thread = threading.Thread(target=self._run, name="trailgrep-lease",
                                        daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *error: Any) -> None:
        self._done.set()
        if self._thread is not None:
            self._thread.join(self.lease.seconds)

    @property
    def held(self) -> bool:
        """Whether the lease is ours right now, by this machine's clock: not lost, and
        written again less than its time ago. A process that was held up for longer
        (a machine that slept) sees False here before its thread has looked."""
        return not self.lost and self.lease.clock() < self._good_until

    def _run(self) -> None:
        lease = self.lease
        while not self._done.wait(max(0.05, lease.seconds / 3.0)):
            try:
                from ..aws.capacity import control_requests
                with control_requests():
                    renewed = lease.renew()
                if not renewed:
                    if self._observe:
                        self._observe("lease_failures_total")
                    self.lost = True
                    return
                self._good_until = lease.valid_until or lease.clock() + lease.seconds
                if self._observe:
                    self._observe("lease_renewals_total")
            except Exception:  # noqa: BLE001 - the store did not answer: try again
                if self._observe:
                    self._observe("lease_failures_total")
                if lease.clock() >= self._good_until:
                    self.lost = True
                    return
