"""Load the demo in this process, look at it, remove it, and print what was found as JSON.

    TRAILGREP_ENGINE_INDEX_PREFIX=demo-test-1a2b3c4d- /usr/bin/python3 \
        tests/demo/demo_live_run.py --engine quickwit --prefix demo-test-1a2b3c4d- \
        --data-dir <an empty folder>

`tests/demo/test_demo_live.py` starts this with a random prefix in the environment. The
prefix is read when `trailgrep.engine` is imported, which is why the load has a process of
its own: every index it makes, the built-in ones included, is `<prefix><name>` in the
engine, so nothing of another deployment on the same node is read, written or deleted.

The run stops before it touches the engine when the prefix in force is not the one it
was told to expect, or is the default one. At the end it deletes the indexes under its
prefix, which are its own.

The last line of the output is one JSON object. With `"skipped"` in it nothing was done
(no node answered); with `"error"` the run refused to start.
"""

import argparse
import json
import os
import sys
import time

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                   "src")
DAY = 86400.0


def _stored(engine, name):
    """Events the engine holds in an index: committed ones on a real node."""
    if hasattr(engine, "events"):
        return len(engine.events(name))
    body = {"query": {"match_all": {}}, "size": 0, "track_total_hits": True}
    total = engine.search([name], body)["hits"]["total"]
    return total["value"] if isinstance(total, dict) else total


def _look(app, engine, summary, out):
    from trailgrep.auth import Principal
    admin = Principal("user", user_id=app.store.get_by_unique("users", "demo-admin").id,
                      username="demo-admin")
    deadline = time.time() + 90
    while time.time() < deadline and any(
            _stored(engine, index["name"]) < index["events"] for index in summary["indexes"]):
        time.sleep(1)
    out["indexes"] = [{"name": index["name"], "events": index["events"],
                       "stored": _stored(engine, index["name"]),
                       "profile": index["profile"],
                       "engine_profile": engine.index_caps(index["name"]).profile}
                      for index in summary["indexes"]]
    start, end = app.now() - 14 * DAY, app.now()

    def rows(query):
        return app.query(admin, query, start, end).records()

    out["osquery_events"] = rows(
        "_type=osquery:results | stats count() as events by _type")[0]["events"]
    out["days_with_events"] = len([row for row in rows(
        "_index=demo-* | timechart span=1d count()") if row.get("count")])
    late = rows("_index=demo-* | eval wait = to_epoch(_ingest_time) - to_epoch(_time) "
                "| where wait < 0 or wait > 180 | stats count() as late")
    out["late"] = late[0]["late"] if late else 0


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--engine", choices=("quickwit", "fake"), required=True)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--events", type=int, default=3000)
    args = parser.parse_args(argv)
    sys.path.insert(0, SRC)
    assert "trailgrep.engine" not in sys.modules
    import trailgrep.engine as engines          # the prefix is read here, and only here

    out = {"prefix": engines.INDEX_PREFIX, "variable": engines.PREFIX_VARIABLE}
    if engines.INDEX_PREFIX != args.prefix or args.prefix == engines.DEFAULT_INDEX_PREFIX:
        out["error"] = "the prefix in force is %r, not %r" % (engines.INDEX_PREFIX, args.prefix)
        print(json.dumps(out))
        return 2
    if args.engine == "fake":
        from trailgrep.engine.fake import FakeEngine
        engine = FakeEngine()
    else:
        engine = engines.open_engine()      # the provider TRAILGREP_ENGINE names
        try:
            alive = bool(engine.health())
        except Exception as err:  # noqa: BLE001 - any failure to connect means no node
            alive, out["why"] = False, "%s: %s" % (type(err).__name__, err)
        if not alive:
            out["skipped"] = "no Quickwit node answers on 127.0.0.1:7280"
            print(json.dumps(out))
            return 0

    from trailgrep import demo
    from trailgrep.server import App
    out["before"] = sorted(engine.list_indexes())
    app = App({"data_dir": args.data_dir, "scheduler": False}, engine=engine,
              env={"TRAILGREP_SECRET_KEY": "k" * 40}, log=lambda line: None,
              auth_overrides={"password_iterations": 1000})
    try:
        summary = demo.seed(app, events=args.events)
        out["summary"] = {name: summary[name] for name in (
            "days", "events", "sources", "rule_errors", "alerts", "line", "requests",
            "skipped_records", "watchlist")}
        out["cases"] = [entry["status"] for entry in summary["cases"]]
        out["loaded"] = sorted(engine.list_indexes())
        _look(app, engine, summary, out)
    finally:
        try:
            out["removed"] = demo.unseed(app)
        finally:
            # What is left under this run's prefix is this run's: the built-in indexes.
            out["left_in_engine"] = sorted(engine.list_indexes())
            for name in out["left_in_engine"]:
                engine.delete_index(name, missing_ok=True)
            out["after"] = sorted(engine.list_indexes())
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
