"""A stand-in for `trailgrep.demo`, so the `demo` command can be tested in a moment."""

from typing import Any, Dict, List

calls: List[Dict[str, Any]] = []


def seed(app: Any, days: float = 7, events: int = 200000, progress: Any = None) -> Dict[str, Any]:
    calls.append({"action": "seed", "events": events, "data_dir": app.config["data_dir"]})
    if progress is not None:
        progress({"stage": "writing logs"})
    if events > 5000000:
        raise RuntimeError("the engine refused the events:\nthe disk is full")
    app.engine.create_index("demo-cloud")
    app.engine.add("demo-cloud", [{"_time": "2026-12-24T09:00:00Z", "_type": "aws:cloudtrail",
                                   "eventName": "ConsoleLogin"}])
    return {"events": events, "days": days, "indexes": ["demo-cloud"],
            "rules": 12, "alerts": {"total": 3, "by_severity": {"high": 3}}, "cases": 1}


def unseed(app: Any) -> Dict[str, Any]:
    calls.append({"action": "unseed"})
    return {"removed": {"indexes": 1, "rules": 12, "alerts": 0}}
