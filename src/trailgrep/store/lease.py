"""The worker lease: which process runs the background work of a data directory.

Nothing in SQLite stops two server processes from opening one `trailgrep.db`. Both would
run the scheduler, the collectors and the detections, and every scheduled job would run
twice. The lease is one row that says which process does that work:

    lease = Lease(store, holder="h_3f9a...", host="siem-1", pid=4711)
    lease.acquire(now, timeout=30)     # True when this process holds it now
    lease.renew(now)                   # every few seconds; False when it was lost
    lease.release()                    # on a clean stop
    lease.read()                       # {"holder", "host", "pid", "acquired", "renewed"}
    lease.beat(now, "standby")         # every process says it is alive, holder or not
    lease.processes(now, within=30)    # so each can tell how many share the directory

A process takes the lease when there is none, when it already holds it, or when the
holder has not renewed it for `timeout` seconds. Every decision is one `BEGIN IMMEDIATE`
transaction, so two processes that try at the same moment cannot both win.

One more case needs no waiting: the holder was killed and a new process starts on the
same machine. `acquire(now, timeout, gone=pid_gone)` takes the lease at once when the
row was written from the same place as the caller's and the process it names no longer
exists. "The same place" is `place_of()`: the host name, the machine and, where the
system has them, the boot and the process-id namespace, so a process id is only looked
up where it means the same process. Containers that share a volume have their own
process ids even under one host name; their places differ and the timeout decides, as
it does for a holder on another host, for a row without a place (written by an older
build) and for a row that names the caller's own process id.

`claim_run(name, slot, now)` is the second line: a scheduled job carries a run key, its
name and the number of the interval it runs for. The first process to record a key runs
the job; another that comes to the same key, for example right after a hand-over, finds
it taken and does not run it again. One row per job holds the last interval that ran.

What makes this sound is SQLite's own file locking, and the store opens its files in
WAL mode. It holds for several processes on one host, containers on one host that share
a volume on a local file system included: the file system must implement POSIX advisory
locks, and the processes must share memory, because the WAL index is a memory-mapped
file. It does not hold for processes on different hosts, whatever the file system, and
not on a network file system without working locks (many NFS and SMB mounts): there two
processes can both believe they hold the lease, and the database itself can be damaged.
The times compared are the callers' clocks; on one host that is one clock.

The rows are not store records: a renewal every few seconds must not write an audit
event or a version.
"""

import os
import uuid
from typing import Any, Callable, Dict, Optional

__all__ = ["Lease", "DEFAULT_TIMEOUT", "WORKER", "PROCESSES_KEPT_SECONDS", "CLOCK_SLACK",
           "place_of", "pid_gone"]

#: The name of the one lease there is.
WORKER = "worker"
DEFAULT_TIMEOUT = 30.0
#: A process that has not been seen for this long is dropped from the list.
PROCESSES_KEPT_SECONDS = 86400.0
#: A run key recorded this far in the future was written by a clock that has since been
#: set back. It does not hold the job up.
CLOCK_SLACK = 60.0

_TABLES = (
    "CREATE TABLE IF NOT EXISTS server_lease ("
    "name TEXT PRIMARY KEY, holder TEXT NOT NULL, host TEXT, pid INTEGER, "
    "acquired REAL NOT NULL, renewed REAL NOT NULL)",
    "CREATE TABLE IF NOT EXISTS server_job_runs ("
    "name TEXT PRIMARY KEY, slot INTEGER NOT NULL, holder TEXT, at REAL NOT NULL)",
    "CREATE TABLE IF NOT EXISTS server_processes ("
    "holder TEXT PRIMARY KEY, role TEXT, host TEXT, pid INTEGER, started REAL NOT NULL, "
    "seen REAL NOT NULL)",
)


def _first_line(path: str) -> str:
    try:
        with open(path, "r") as handle:
            return handle.readline().strip()
    except (OSError, ValueError):
        return ""


def place_of(host: Optional[str]) -> Optional[str]:
    """Where a process's ids can be looked up: two processes with the same place see
    each other's process ids. None when that cannot be said, and then no process is
    ever taken for gone.

    Linux supplies a boot ID and PID namespace, even on a host with no network
    interface. A random fallback MAC address from uuid.getnode() would differ
    for every process on such a host. Elsewhere retain the machine identifier.
    """
    if not host:
        return None
    boot = _first_line("/proc/sys/kernel/random/boot_id")
    try:
        space = os.readlink("/proc/self/ns/pid")
    except (OSError, AttributeError, NotImplementedError):
        space = ""
    if boot and space:
        return "|".join((str(host), "linux", boot, space))
    try:
        node = "%012x" % uuid.getnode()
    except Exception:  # noqa: BLE001 - then nothing is said about the place
        return None
    return "|".join((str(host), node, boot, space))


def pid_gone(pid: int) -> bool:
    """True when no process has this id here. A process that exists and belongs to
    someone else, and anything that cannot be told, is "not gone"."""
    if os.name == "nt":      # signal 0 is not a question there: it would end the process
        return False
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False         # zero and below name process groups, not a process
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except Exception:  # noqa: BLE001 - PermissionError: it exists; anything else: unknown
        return False
    return False


class Lease(object):
    """One process's view of the worker lease of a store. Safe to share between threads.

    place: `place_of(host)` of this process, for the take-over from a holder that no
    longer exists (see the module text). None, the default, keeps to the timeout.
    """

    def __init__(self, store: Any, holder: str, host: Optional[str] = None,
                 pid: Optional[int] = None, name: str = WORKER,
                 place: Optional[str] = None):
        if not isinstance(holder, str) or not holder:
            raise ValueError("a lease needs the id of the process that asks for it")
        self.store = store
        self.holder = holder
        self.host = host
        self.pid = pid
        self.name = name
        self.place = place or None
        #: Why the last `acquire` that changed the holder did: "free", "expired" or
        #: "gone" (the holder's process no longer exists), with the row it replaced.
        self.taken = None  # type: Optional[Dict[str, Any]]
        self._ready = False

    def _tables(self, conn: Any) -> None:
        if not self._ready:
            for statement in _TABLES:
                conn.execute(statement)
            # Added after the first release of the lease: a table made before has no
            # such column. Rows without a value keep to the timeout.
            columns = [row[1] for row in conn.execute("PRAGMA table_info(server_lease)")]
            if "place" not in columns:
                conn.execute("ALTER TABLE server_lease ADD COLUMN place TEXT")

    def _made(self) -> None:
        """The tables exist for good once a transaction that made them was committed,
        which is the case when the call was not inside a caller's transaction."""
        if not self._ready and getattr(getattr(self.store, "_local", None), "depth", 0) == 0:
            self._ready = True

    def _row(self, conn: Any) -> Optional[Dict[str, Any]]:
        row = conn.execute(
            "SELECT holder, host, pid, acquired, renewed, place FROM server_lease "
            "WHERE name = ?", (self.name,)).fetchone()
        if row is None:
            return None
        return {"holder": row[0], "host": row[1], "pid": row[2],
                "acquired": float(row[3]), "renewed": float(row[4]), "place": row[5]}

    def _gone(self, found: Dict[str, Any], gone: Optional[Callable[[int], bool]]) -> bool:
        """Whether the holder's process no longer exists, as far as this process can
        tell: only for a row written from this very place, and never for a row that
        names this process's own id (another process that has the same id is somewhere
        this one cannot look)."""
        if gone is None or not self.place or found.get("place") != self.place:
            return False
        pid = found.get("pid")
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0 or pid == self.pid:
            return False
        try:
            return gone(pid) is True
        except Exception:  # noqa: BLE001 - not known: the timeout decides
            return False

    # -- the lease -------------------------------------------------------------------

    def read(self) -> Optional[Dict[str, Any]]:
        """The row as it stands, or None when nobody ever took the lease."""
        with self.store.transaction() as conn:
            self._tables(conn)
            found = self._row(conn)
        self._made()
        if found is not None:
            found.pop("place", None)    # this module's own business
        return found

    def acquire(self, now: float, timeout: float = DEFAULT_TIMEOUT,
                gone: Optional[Callable[[int], bool]] = None) -> bool:
        """Take the lease if it is free, ours, or not renewed for `timeout` seconds.
        Returns whether this process holds it after the call.

        gone: says whether a process id no longer exists here (`pid_gone`). With it, a
        lease whose holder was written from this process's own place and names a process
        that is gone is taken without waiting for the timeout. Without it, and for every
        other holder, only the timeout decides.
        """
        now = float(now)
        taken = None  # type: Optional[Dict[str, Any]]
        with self.store.transaction() as conn:
            self._tables(conn)
            found = self._row(conn)
            if found is None:
                conn.execute(
                    "INSERT INTO server_lease (name, holder, host, pid, acquired, renewed, "
                    "place) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (self.name, self.holder, self.host, self.pid, now, now, self.place))
                held, taken = True, {"reason": "free", "from": None}
            elif found["holder"] == self.holder:
                conn.execute("UPDATE server_lease SET renewed = ?, host = ?, pid = ?, "
                             "place = ? WHERE name = ?",
                             (now, self.host, self.pid, self.place, self.name))
                held = True
            else:
                expired = now - found["renewed"] > float(timeout)
                dead = not expired and self._gone(found, gone)
                if expired or dead:
                    conn.execute(
                        "UPDATE server_lease SET holder = ?, host = ?, pid = ?, "
                        "acquired = ?, renewed = ?, place = ? WHERE name = ?",
                        (self.holder, self.host, self.pid, now, now, self.place, self.name))
                    if dead:
                        # It cannot say goodbye itself, and would be counted as a second
                        # process on the data directory until its row aged out.
                        conn.execute("DELETE FROM server_processes WHERE holder = ?",
                                     (found["holder"],))
                    held = True
                    taken = {"reason": "gone" if dead else "expired",
                             "from": {key: found[key] for key in ("holder", "host", "pid")}}
                else:
                    held = False
        self._made()
        if taken is not None:
            self.taken = taken
        return held

    def renew(self, now: float) -> bool:
        """Say "still here". False when the lease is no longer ours: another process
        took it while this one was not renewing, and this one must stop its work."""
        with self.store.transaction() as conn:
            self._tables(conn)
            changed = conn.execute(
                "UPDATE server_lease SET renewed = ? WHERE name = ? AND holder = ?",
                (float(now), self.name, self.holder)).rowcount
        self._made()
        return changed == 1

    def release(self) -> bool:
        """Give the lease up so that another process need not wait for the timeout.
        True when it was ours."""
        with self.store.transaction() as conn:
            self._tables(conn)
            changed = conn.execute("DELETE FROM server_lease WHERE name = ? AND holder = ?",
                                   (self.name, self.holder)).rowcount
        self._made()
        return changed == 1

    # -- who else is there -------------------------------------------------------------

    def beat(self, now: float, role: str) -> None:
        """Note that this process is alive and what it does, for `processes`."""
        now = float(now)
        with self.store.transaction() as conn:
            self._tables(conn)
            changed = conn.execute(
                "UPDATE server_processes SET role = ?, seen = ? WHERE holder = ?",
                (str(role), now, self.holder)).rowcount
            if not changed:
                conn.execute(
                    "INSERT INTO server_processes (holder, role, host, pid, started, seen) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (self.holder, str(role), self.host, self.pid, now, now))
            conn.execute("DELETE FROM server_processes WHERE seen < ?",
                         (now - PROCESSES_KEPT_SECONDS,))
        self._made()

    def forget(self) -> None:
        """Remove this process from the list, on a clean stop."""
        with self.store.transaction() as conn:
            self._tables(conn)
            conn.execute("DELETE FROM server_processes WHERE holder = ?", (self.holder,))
        self._made()

    def processes(self, now: float, within: float = DEFAULT_TIMEOUT) -> list:
        """The processes seen in the last `within` seconds, oldest first."""
        with self.store.transaction() as conn:
            self._tables(conn)
            rows = conn.execute(
                "SELECT holder, role, host, pid, started, seen FROM server_processes "
                "WHERE seen >= ? ORDER BY started, holder", (float(now) - float(within),)
            ).fetchall()
        self._made()
        return [{"holder": row[0], "role": row[1], "host": row[2], "pid": row[3],
                 "started": float(row[4]), "seen": float(row[5])} for row in rows]

    # -- run keys --------------------------------------------------------------------

    def claim_run(self, job: str, slot: int, now: float) -> bool:
        """Record that this process runs `job` for interval number `slot`. False when
        that interval, or a later one, was already recorded by this process or another:
        the job has run."""
        now, slot = float(now), int(slot)
        with self.store.transaction() as conn:
            self._tables(conn)
            row = conn.execute("SELECT slot, at FROM server_job_runs WHERE name = ?",
                               (str(job),)).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO server_job_runs (name, slot, holder, at) VALUES (?, ?, ?, ?)",
                    (str(job), slot, self.holder, now))
                first = True
            elif int(row[0]) < slot or float(row[1]) > now + CLOCK_SLACK:
                conn.execute(
                    "UPDATE server_job_runs SET slot = ?, holder = ?, at = ? WHERE name = ?",
                    (slot, self.holder, now, str(job)))
                first = True
            else:
                first = False
        self._made()
        return first

    def last_run(self, job: str) -> Optional[Dict[str, Any]]:
        """The last interval `job` ran for, who ran it and when, or None."""
        with self.store.transaction() as conn:
            self._tables(conn)
            row = conn.execute(
                "SELECT slot, holder, at FROM server_job_runs WHERE name = ?",
                (str(job),)).fetchone()
        self._made()
        return None if row is None else {"slot": int(row[0]), "holder": row[1],
                                         "at": float(row[2])}
