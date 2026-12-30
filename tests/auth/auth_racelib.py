"""Helpers for the tests of two requests that arrive at the same moment.

Nothing here sleeps and nothing depends on how fast the machine is. The second request
is sent from inside the first: a method the first request calls is wrapped (`inside`),
and the wrapper runs the second request to its end before the first one goes on. Two
places are used:

- the door of the first waiting store transaction of the first request (`at_the_door`).
  The second request is answered in full right before the first takes the write lock,
  so the first one must decide on what the second left;
- a method that runs while the first request holds the write lock. The second request
  then goes through a second server on the same data directory (`second_server`), as
  another server process would: its own store connection and its own auth objects. Its
  store does not wait for a writer, so it is answered 503 `busy` at once, has changed
  nothing, and is sent again when the first request is done.

`at_the_write_lock` is for a second request that does wait: it runs on a thread of its
own, and the event says that it has asked for the write lock.
"""

import threading

import auth_flowlib as flow
from server_testlib import SECRET_KEY

from trailgrep.store import Store

WAIT = 30


def inside(monkeypatch, owner, name, gap, after=False, when=None):
    """Wrap `owner.name` so that `gap()` runs once: before the first call that `when`
    accepts (every call, without `when`), or after it with `after=True`. Every other
    call goes straight through. Returns a dict whose `ran` says that the gap ran; a
    test asserts it, so that it cannot pass because the place was never reached."""
    real = getattr(owner, name)
    state = {"ran": False}

    def wrapped(*args, **kwargs):
        first = not state["ran"] and (when is None or when(*args, **kwargs))
        if first:
            state["ran"] = True
            if not after:
                gap()
        result = real(*args, **kwargs)
        if first and after:
            gap()
        return result

    monkeypatch.setattr(owner, name, wrapped)
    return state


def at_the_door(monkeypatch, app, gap):
    """Run `gap()` once, right before the next store transaction that waits for the
    write lock begins. (Notes that are not worth waiting for, such as when a session
    was last seen, ask without waiting and are passed over.)"""
    return inside(monkeypatch, app.store, "transaction", gap,
                  when=lambda wait=True: bool(wait))


def second_server(app, tmp_path):
    """Another server on the data directory of `app`, as a second server process has
    it. Its store gives up at once where the first one holds the write lock. Close it
    with `close_server`."""
    store = Store(app.store.path, env={"TRAILGREP_SECRET_KEY": SECRET_KEY},
                  clock=app.store.clock, busy_timeout=0.0)
    return flow.make_app(tmp_path, clock=app.store.clock, store=store)


def close_server(server):
    server.close()
    server.store.close()


def on(server, client):
    """The same caller (the same session or key), talking to another server."""
    again = flow.Client(server, key=client.key, ip=client.ip)
    again.cookies = dict(client.cookies)
    again.csrf = client.csrf
    again.user_id = getattr(client, "user_id", None)
    return again


def at_the_write_lock(monkeypatch, store, thread_name):
    """An event that is set when the thread named `thread_name` asks `store` for the
    write lock and is willing to wait for it."""
    reached = threading.Event()
    real = store._begin

    def begin(conn, wait):
        if wait and threading.current_thread().name == thread_name:
            reached.set()
        return real(conn, wait)

    monkeypatch.setattr(store, "_begin", begin)
    return reached


def on_a_thread(name, call):
    """Start `call()` on a thread named `name`. Returns (thread, answers); the answer
    is `answers["got"]` once the thread has ended."""
    answers = {}
    thread = threading.Thread(name=name, target=lambda: answers.update(got=call()))
    thread.start()
    return thread, answers


def ended(thread):
    thread.join(WAIT)
    assert not thread.is_alive()


def administrators(app):
    return sorted(record.body["username"] for record in app.store.list_all("users")
                  if record.body.get("active") is not False
                  and "admin" in app.access.user_role_names(record.body, record.id))


def permissions(client):
    return set(client.get("/v1/me").json_body()["permissions"])
