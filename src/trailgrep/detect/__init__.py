"""Detections: rules, the stream matcher, the evaluator, alerts and delivery.

    from trailgrep.detect import load_rules, validate_rule, run_rule_tests, plan_rule
    from trailgrep.detect import StreamMatcher, Evaluator, DetectionStore, deliver

    rules = load_rules(path)                        # list of Rule; RuleError names file and field
    report = run_rule_tests(rules)                  # per-test pass or fail, no server needed
    matcher = StreamMatcher(rules)                  # matcher.observe(event) updates buckets
    evaluator = Evaluator(rules, store, engine)     # evaluator.tick(now) -> list of Detection

See docs/spec/detections.md. Names are loaded on first use, so `import trailgrep.detect`
stays cheap and one broken module does not hide the others.
"""

from importlib import import_module

_LAZY = {
    "Rule": "rules", "RuleError": "rules", "load_rules": "rules", "load_rule_file": "rules",
    "collect_rules": "rules", "validate_rule": "rules", "parse_rule_text": "rules",
    "rule_files": "rules", "format_span": "rules", "parse_span": "rules",
    "run_rule_tests": "testing", "run_rule_test": "testing", "TestReport": "testing",
    "TestResult": "testing",
    "plan_rule": "plan", "RulePlan": "plan",
    "StreamMatcher": "stream",
    "Evaluator": "evaluator",
    "Detection": "alerting",
    "DetectionStore": "store", "StoreDetectionStore": "store",
    "deliver": "delivery", "Deliverer": "delivery",
    "ExceptionSet": "exceptions",
    "correlate": "correlation",
    "backtest": "backtesting",
    "coverage": "reports", "noise_report": "reports",
    "sync_rules": "sync", "read_archive": "sync", "SyncError": "sync",
}

__all__ = sorted(_LAZY)


def __getattr__(name):
    module = _LAZY.get(name)
    if module is None:
        raise AttributeError("module %r has no attribute %r" % (__name__, name))
    value = getattr(import_module("." + module, __name__), name)
    globals()[name] = value
    return value
