"""What a server says when it starts while another process keeps the metadata database.

The start waits for the other writer as long as every writer of the store waits. When
that time was over the server ended with `Trailgrep cannot start: database is locked`,
which is what SQLite says and nothing an operator can act on. `tests/store/
test_store_start_busy.py` has the store's side; this is the line the server prints.
"""

import functools
import io
import subprocess
import sys

from server_testlib import SECRET_KEY

from trailgrep.server import app as server_app
from trailgrep.server import main
from trailgrep.store import Store

#: A process that takes the write lock of the database it is given, says so, and keeps
#: it until a line arrives on its standard input.
WRITER = """
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1], timeout=30.0, isolation_level=None)
conn.execute("BEGIN IMMEDIATE")
sys.stdout.write("held\\n")
sys.stdout.flush()
sys.stdin.readline()
conn.execute("ROLLBACK")
"""
#: A server waits ten seconds for another writer. The server of this test waits this long.
SHORT = 0.4


def test_a_server_that_starts_beside_a_long_change_says_what_is_wrong(tmp_path, monkeypatch):
    data = tmp_path / "data"
    path = str(data / "trailgrep.db")
    Store(path, env={}).close()
    monkeypatch.setattr(server_app, "Store", functools.partial(Store, busy_timeout=SHORT))
    env = {"TRAILGREP_DATA_DIR": str(data), "TRAILGREP_SECRET_KEY": SECRET_KEY}
    served = []
    out = io.StringIO()
    writer = subprocess.Popen([sys.executable, "-B", "-c", WRITER, path],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert writer.stdout.readline().strip() == b"held"
        code = main(["serve"], env, out, lambda app, ready: served.append(app))
    finally:
        writer.communicate(b"\n", timeout=30)
    assert writer.returncode == 0
    assert code == 1 and served == []
    assert out.getvalue() == (
        "Trailgrep cannot start: The metadata database is locked: another process was "
        "writing to it for the 0.4 seconds this one waits (the busy timeout of the store) "
        "and was not done. The schema was not checked and nothing was changed. Start again "
        "once that process has finished its change.\n")
    # The other process is done, and the same start goes through.
    out = io.StringIO()
    assert main(["serve"], env, out, lambda app, ready: served.append(app)) == 0
    assert len(served) == 1 and out.getvalue().endswith("Trailgrep stopped.\n")
