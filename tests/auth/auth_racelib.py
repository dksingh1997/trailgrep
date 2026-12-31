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

Two requests that are sent at the same moment and take turns as the machine gives it
(`together`, `both`): each runs on a thread of its own and is held at the door of the
store transaction its handler opens, until both stand there. Each was let in on what
was stored before, neither has the write lock, and then both go on. Which one is first
is not forced; the test asserts what must hold whichever it is.

The same with two real server processes on one data directory (`in_a_process`): each
process builds its own server, is held at the same door until the test has heard from
both, and is then let on. What takes turns there is the write lock of the database
file, between processes.
"""

import json
import os
import pathlib
import subprocess
import sys
import threading

import auth_flowlib as flow
from server_testlib import SECRET_KEY, Clock

import trailgrep
from trailgrep.store import Store

WAIT = 30
AT_THE_DOOR = "at the door"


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


def _below(names):
    """True when the function that asked runs somewhere below one with these names."""
    frame = sys._getframe(2)
    while frame is not None:
        if frame.f_code.co_name in names:
            return True
        frame = frame.f_back
    return False


def together(monkeypatch, store, handler, parties=2):
    """Hold the first `parties` threads at the door of the first waiting store
    transaction each opens below a function named `handler` (the handler of a route,
    or several names), until all of them stand there. What comes later goes straight
    through. Returns the list of the names of the threads that met; a test asserts it,
    so that it cannot pass because the place was never reached."""
    names = (handler,) if isinstance(handler, str) else tuple(handler)
    door = threading.Barrier(parties)
    came, met = [], []
    held = threading.local()
    real = store.transaction

    def transaction(wait=True):
        if wait and len(came) < parties and not getattr(held, "once", False) \
                and _below(names):
            held.once = True
            came.append(threading.current_thread().name)
            door.wait(WAIT)
            met.append(threading.current_thread().name)
        return real(wait)

    monkeypatch.setattr(store, "transaction", transaction)
    return met


def both(calls):
    """Run every `calls[name]()` on a thread named `name`, all started together.
    Returns the answers by name, once every thread has ended."""
    answers = {}

    def run(name, call):
        answers[name] = call()

    threads = [threading.Thread(name=name, target=run, args=(name, call))
               for name, call in sorted(calls.items())]
    for thread in threads:
        thread.start()
    for thread in threads:
        ended(thread)
    assert sorted(answers) == sorted(calls), "a request did not come back: %r" % (answers,)
    return answers


class Answer(object):
    """What a request sent from another process was answered. `cookies` are the ones
    its caller holds afterwards, `location` where a redirect points."""

    def __init__(self, status, code, body, location=None, cookies=None):
        self.status = status
        self.code = code
        self.body = body
        self.location = location
        self.cookies = cookies or {}

    def __repr__(self):
        return "Answer(%r, %r, %r)" % (self.status, self.code, self.body)


class Process(object):
    """A real server process that sends one request and waits at the door of its
    handler's store transaction."""

    def __init__(self, started):
        self.started = started
        self._guard = threading.Timer(4 * WAIT, started.kill)   # never hang the suite
        self._guard.daemon = True
        self._guard.start()

    def at_the_door(self):
        """Returns when the request stands at the door, let in and without the lock."""
        line = self.started.stdout.readline().strip()
        if line != AT_THE_DOOR:
            rest, errors = self.started.communicate()
            self._guard.cancel()
            raise AssertionError("the request never reached the door: %r %r %r"
                                 % (line, rest, errors[-2000:]))
        return self

    def go(self):
        self.started.stdin.write("go\n")
        self.started.stdin.flush()
        return self

    def answer(self):
        told, errors = self.started.communicate()
        self._guard.cancel()
        lines = [line for line in told.splitlines() if line.strip()]
        assert self.started.returncode == 0 and lines, (told, errors[-2000:])
        found = json.loads(lines[-1])
        return Answer(found["status"], found["code"], found["body"], found["location"],
                      found["cookies"])


def in_a_process(app, tmp_path, client, method, url, body=None, handler=None,
                 headers=None, idp=None):
    """Start a real second server process on the data directory of `app` and let it
    send one request as `client` (the same session or key). The process holds the
    request at the door of the first waiting store transaction below a function named
    `handler`. Returns a `Process`: `at_the_door()`, `go()`, `answer()`.

    `idp`: what the identity provider holds for a sign-in that was begun here
    (`auth_flowlib.Directory.begin`), when the request is its callback."""
    names = (handler,) if isinstance(handler, str) else tuple(handler or ())
    spec = {"tmp": str(tmp_path), "now": app.store.clock(), "env": dict(app.store.env),
            "handler": names, "idp": idp,
            "request": {"method": method, "url": url, "body": body,
                        "headers": headers or {}, "key": client.key, "ip": client.ip,
                        "cookies": dict(client.cookies), "csrf": client.csrf}}
    here = os.path.dirname(os.path.abspath(__file__))
    source = os.path.dirname(os.path.dirname(os.path.abspath(trailgrep.__file__)))
    paths = [source, here, os.path.join(os.path.dirname(here), "server")]
    started = subprocess.Popen(
        [sys.executable, "-B", "-c", "import auth_racelib; auth_racelib.process_main()",
         json.dumps(spec)],
        env=dict(os.environ, PYTHONPATH=os.pathsep.join(paths),
                 PYTHONDONTWRITEBYTECODE="1"),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True)
    return Process(started)


def process_main():
    """What the process started by `in_a_process` runs."""
    spec = json.loads(sys.argv[1])
    app = flow.make_app(pathlib.Path(spec["tmp"]), clock=Clock(spec["now"]),
                        env=spec["env"])
    names = tuple(spec["handler"])
    real = app.store.transaction
    state = {"held": False}

    def transaction(wait=True):
        if wait and not state["held"] and _below(names):
            state["held"] = True
            sys.stdout.write(AT_THE_DOOR + "\n")
            sys.stdout.flush()
            sys.stdin.readline()            # until the test says go
        return real(wait)

    app.store.transaction = transaction
    if spec["idp"]:
        from auth_testlib import FakeIdp
        idp = FakeIdp(app.store.clock)
        idp.expected_code, idp.claims = spec["idp"]["code"], spec["idp"]["claims"]
        idp.nonce, idp.challenge = spec["idp"]["nonce"], spec["idp"]["challenge"]
        app.sso_transport = idp
    sent = spec["request"]
    client = flow.Client(app, key=sent["key"], ip=sent["ip"])
    client.cookies = dict(sent["cookies"])
    client.csrf = sent["csrf"]
    answer = client.send(sent["method"], sent["url"], sent["body"],
                         headers=sent["headers"])
    try:
        body = answer.json_body()
    except ValueError:                       # a redirect, an empty answer
        body = None
    told = {"status": answer.status, "body": body,
            "code": ((body or {}).get("error") or {}).get("code")
            if isinstance(body, dict) and isinstance(body.get("error"), dict) else None,
            "location": flow.header(answer, "location"),
            "cookies": client.cookies}
    sys.stdout.write(json.dumps(told) + "\n")
    sys.stdout.flush()
    app.close()


def both_processes(first, second):
    """Wait until both processes stand at the door, let both on, return both answers."""
    first.at_the_door()
    second.at_the_door()
    first.go()
    second.go()
    return first.answer(), second.answer()


def code(answer):
    """(status, error code) of an answer, from this process or from another."""
    if isinstance(answer, Answer):
        return (answer.status, answer.code)
    return (answer.status, flow.error_code(answer))


def outcome(answers):
    """The answers of two requests as sorted (status, error code) pairs."""
    return sorted(code(answer) for answer in answers.values())


def at_once(app, monkeypatch, routes, first, second):
    """Send two requests, each `(client, (method, path, body))`, on two threads that
    meet at the door of the store transaction opened below a function named in
    `routes`. Returns the answers as {"first": ..., "second": ...}."""
    met = together(monkeypatch, app.store, routes)
    answers = both({"first": lambda: first[0].send(*first[1]),
                    "second": lambda: second[0].send(*second[1])})
    assert sorted(met) == ["first", "second"]
    return answers


def in_two_processes(app, tmp_path, routes, first, second):
    """The same through two real server processes on the data directory of `app`.
    A request may carry a third item: what the identity provider holds for the
    sign-in it finishes (`in_a_process(idp=...)`)."""
    started = [in_a_process(app, tmp_path, sent[0], *sent[1], handler=routes,
                            idp=sent[2] if len(sent) > 2 else None)
               for sent in (first, second)]
    answers = both_processes(*started)
    return {"first": answers[0], "second": answers[1]}


def administrators(app):
    return sorted(record.body["username"] for record in app.store.list_all("users")
                  if record.body.get("active") is not False
                  and "admin" in app.access.user_role_names(record.body, record.id))


def usable(app):
    """Who administers the workspace by the product's own rule: the accounts with the
    `admin` role that somebody can act as."""
    return sorted(record.body["username"] for record in app.auth.firstrun.administrators())


def permissions(client):
    return set(client.get("/v1/me").json_body()["permissions"])
