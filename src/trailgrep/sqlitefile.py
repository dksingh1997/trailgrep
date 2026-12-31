"""A SQLite file that more than one process opens: asking for WAL mode.

    db = sqlite3.connect(path, timeout=30.0, isolation_level=None)
    wal_mode(db)

The databases of the data directory (the metadata store `trailgrep.db` and the state
files `connections.db`, `detect.db`, `ingest.db`) are opened by every process that
works on it, and each asks for WAL mode with its first statement. On a new file that
request changes the file, and so it does on a file that a restore brought back,
because a backup holds its databases in rollback mode. SQLite answers whoever does not
come first with "database is locked" at once: for this one statement it does not wait
as it does for every other. `wal_mode` asks again until the mode is there or the
waiting time of the connection is over.

This is the one place in the package that asks for WAL mode, and a test keeps it so:
a file that asked on its own would fail to open beside another process. The module
needs the standard library only, so every package may import it.
"""

import sqlite3
import time

__all__ = ["wal_mode"]

#: The pause after the first refusal, and the longest pause, in seconds. It doubles
#: from the one to the other.
_FIRST_PAUSE = 0.001
_LONGEST_PAUSE = 0.05


def wal_mode(conn: sqlite3.Connection) -> None:
    """Put the database of `conn` in WAL mode.

    A request that is answered "locked" is made again after a short pause, for as long
    as the connection waits for any other statement: its busy timeout, which is the
    `timeout` it was opened with. Once the process that came first has made the
    change, the others find the mode already there.

    Any other error is raised at the first answer, and "locked" when the time is over.
    The connection is closed before that, so a start that failed keeps no handle on
    the file.
    """
    seconds = conn.execute("PRAGMA busy_timeout").fetchone()[0] / 1000.0
    deadline = time.monotonic() + seconds
    pause = _FIRST_PAUSE
    while True:
        try:
            conn.execute("PRAGMA journal_mode = WAL").fetchall()
            return
        except sqlite3.OperationalError as err:
            text = str(err).lower()
            if ("locked" not in text and "busy" not in text) \
                    or time.monotonic() >= deadline:
                conn.close()
                raise
        time.sleep(pause)
        pause = min(pause * 2, _LONGEST_PAUSE)
