"""What a loaded demo looks like, without anything that is random by design (the ids).

    /usr/bin/python3 tests/demo/demo_repeat_lib.py --data-dir <an empty folder> \
        --seed 1 --now 1797775200

loads the demo into the real server app on the fake engine and prints `fingerprint` as
one line of JSON. `tests/demo/test_demo_repeat.py` runs it in a process of its own, with
another hash seed than the test process has, and compares the answer with a load of its
own: two loads with the same seed and clock must give the same thing.
"""

import argparse
import json
import os
import sys

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                   "src")


def _get(app, path, principal=None):
    from trailgrep.api.testing import call
    response = call(app, app.router, "GET", path, None, principal=principal)
    assert response.status == 200, response.json_body()
    return response.json_body()


def fingerprint(app, summary):
    """The parts of a loaded demo that two loads must agree on: every alert with its
    state, assignee, verdict, times and case; the dashboards and saved queries in the
    order their lists give them; the cases; the watchlist; the skipped records; and the
    sentence of the summary. Alerts are named by what they are about, not by their id."""
    from trailgrep.auth import Principal
    admin = Principal("user", user_id=app.store.get_by_unique("users", "demo-admin").id,
                      username="demo-admin")
    cases = {record.id: record.body["title"] for record in app.store.list_all("cases")}
    alerts = []
    for record in app.store.list_all("alerts"):
        body = record.body
        alerts.append([body["created_at"], body["rule_id"],
                       json.dumps(body.get("group"), sort_keys=True), body["severity"],
                       body["title"], body["status"], body.get("assignee"),
                       body.get("resolution"), body.get("acknowledged_at"),
                       body.get("closed_at"), cases.get(body.get("case_id"))])
    alerts.sort(key=json.dumps)
    skipped = []
    for connection in _get(app, "/v1/connections?limit=50")["items"]:
        rejects = _get(app, "/v1/connections/%s/rejects?limit=200" % connection["id"])
        skipped.extend([connection["name"], item["reason"], item["object"], item["line"]]
                       for item in rejects["items"])
    return {
        "line": summary["line"],
        "alerts": alerts,
        "by_status": summary["alerts"]["by_status"],
        "stories": [[story["id"], story["rules"],
                     [[alert["rule_id"], alert["time"], alert["severity"]]
                      for alert in story["alerts"]]] for story in summary["stories"]],
        "dashboards": [board["name"]
                       for board in _get(app, "/v1/dashboards?limit=50", admin)["items"]],
        "saved_queries": [query["name"]
                          for query in _get(app, "/v1/saved-queries", admin)["items"]],
        "cases": [[entry["title"], entry["status"], entry["opened_at"], entry["resolved_at"],
                   entry["alerts"]] for entry in summary["cases"]],
        "watchlist": summary["watchlist"],
        "skipped": sorted(skipped),
        "requests": summary["requests"],
    }


def load(data_dir, seed, now, events=3000):
    """The real server app on the fake engine with the demo in it: `(app, summary)`. Its
    clock stands at `now` during the load and ninety seconds later afterwards."""
    from trailgrep import demo
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.server import App
    clock = [now]
    app = App({"data_dir": data_dir, "scheduler": False}, engine=FakeEngine(),
              clock=lambda: clock[0], env={"TRAILGREP_SECRET_KEY": "k" * 40},
              log=lambda line: None, auth_overrides={"password_iterations": 1000})
    summary = demo.seed(app, events=events, now=now, seed=seed)
    clock[0] = now + 90.0
    return app, summary


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--now", type=float, required=True)
    args = parser.parse_args(argv)
    sys.path.insert(0, SRC)
    app, summary = load(args.data_dir, args.seed, args.now)
    print(json.dumps(fingerprint(app, summary)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
