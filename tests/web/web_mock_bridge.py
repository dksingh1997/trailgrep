"""The dev server over standard input and output, for the JavaScript tests.

The house rules forbid opening a port in tests, so the browser-side tests cannot fetch
from a running server. This script is the same server without the socket: it reads one
JSON request per line and writes one JSON response per line, each answered by
`dev_server.handle_request` (static files, the API and the security headers).

    request   {"id": 1, "method": "GET", "target": "/v1/me", "headers": {...}, "body": "..."}
    response  {"id": 1, "status": 200, "headers": [["Content-Type", "..."], ...], "body": "..."}

Arguments:
  --demo       answer /v1 with the real server in process (`dev_server.py --demo`: the
               real router, sign-in, cookies and CSRF over seeded demo data). Without it
               the mock API answers from the fixtures (`dev_server.py --mock`).
  --first-run  start with no administrator, as `dev_server.py --first-run` does.
  --demo-events N
               the size of a demo load that names none. "Load demo data" on the setup
               page sends `POST /v1/demo/seed` with an empty object, and the server's
               own default size takes a minute or two to load; with this option such a
               request asks for N events, so a test waits seconds. Nothing else about
               the request or its answer is touched.

With --demo one more kind of line is understood, so a test can start signed in without
typing a password into the page: {"id": 2, "control": "sign_in", "role": "analyst"}. The
answer is what `POST /v1/auth/login` answered for that role's user, cookies included.

Python 3.9, standard library only. Not a pytest file (the name does not start with test_).
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WEB = os.path.join(ROOT, "web")
if WEB not in sys.path:
    sys.path.insert(0, WEB)

import dev_server  # noqa: E402
from mock_api import MockApi  # noqa: E402


def make_app(argv):
    # type: (list) -> dev_server.App
    first_run = "--first-run" in argv
    if "--demo" in argv:
        # A fixed moment in the past, so that every run of a test sees the same data.
        # The tests are written against the demo package's data: when it cannot be
        # loaded, or the server comes up without a route module, this process ends at
        # once with the reason, and the test that started it fails with that reason.
        from mockgen import realapp
        return dev_server.App(demo=dev_server.make_demo(first_run=first_run, now=realapp.TEST_NOW, fallback=False))
    return dev_server.App(mock=MockApi(os.path.join(WEB, "mock"), first_run=first_run))


def demo_events(argv):
    # type: (list) -> int
    """The N of `--demo-events N`, or 0."""
    if "--demo-events" not in argv:
        return 0
    at = argv.index("--demo-events")
    return int(argv[at + 1]) if at + 1 < len(argv) else 0


def sized(request, events):
    # type: (dict, int) -> str
    """The request's body; for a demo load that names no size, with `events` in it."""
    body = request.get("body") or ""
    if not events or request.get("method") != "POST" or request.get("target") != "/v1/demo/seed":
        return body
    try:
        asked = json.loads(body) if body.strip() else {}
    except ValueError:
        return body
    if not isinstance(asked, dict) or "events" in asked:
        return body
    asked["events"] = events
    return json.dumps(asked)


def control(app, request):
    # type: (dev_server.App, dict) -> dev_server.Response
    """A request about the test itself, not one the browser would send."""
    if request.get("control") == "sign_in" and app.demo is not None:
        from mockgen import realapp
        role = request.get("role") or "admin"
        if role not in realapp.PEOPLE:
            return dev_server.text_response(400, "No demo user has the role %s.\n" % role)
        body = json.dumps({"username": realapp.PEOPLE[role][0], "password": realapp.PASSWORD}).encode("utf-8")
        return dev_server.handle_request(app, "POST", "/v1/auth/login", {"Content-Type": "application/json"}, body)
    return dev_server.text_response(400, "Unknown control request.\n")


def main(argv):
    # type: (list) -> int
    app = make_app(argv)
    events = demo_events(argv)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        request = json.loads(line)
        if request.get("control"):
            response = control(app, request)
        else:
            response = dev_server.handle_request(app, request["method"], request["target"], request.get("headers") or {},
                                                 sized(request, events).encode("utf-8"))
        reply = {"id": request.get("id"), "status": response.status, "headers": [[k, v] for k, v in response.headers],
                 "body": response.body.decode("utf-8", "replace")}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()
    if app.demo is not None:
        app.demo.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
