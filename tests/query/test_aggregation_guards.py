"""Each execution path must charge new groups and retained aggregate state."""

import pytest

from trailgrep import searchlimits
from trailgrep.engine import fake
from trailgrep.engine.chunk import weighted
from trailgrep.engine.chunk.rows import ThinDoc
from trailgrep.query import parse, run_stages, stages


@pytest.mark.parametrize("events", [
    [{"tag": "a"}, {"tag": "b"}, {"tag": "c"}],
    [{"tag": ["a", "a", "b", "c"]}],
])
def test_stats_group_cap_on_scalar_and_multivalued_fields(events):
    plan = parse("* | stats count() by tag")
    with searchlimits.budget(100000, 3):
        assert len(run_stages(events, plan.stages).rows) == 3
    with searchlimits.budget(100000, 2):
        with pytest.raises(searchlimits.LimitExceeded, match="group limit"):
            run_stages(events, plan.stages)


@pytest.mark.parametrize("implementation", ["weighted", "reference"])
@pytest.mark.parametrize("bucket", [
    {"terms": {"field": "tag"}},
    {"date_histogram": {"field": "_time", "fixed_interval": "1h"}},
])
def test_bucket_budget_applies_to_both_engine_paths(implementation, bucket):
    spec = {"groups": bucket}
    hour = 3600 * 10 ** 9
    docs = [ThinDoc({"tag": [tag]}, (i + 1) * hour, None) for i, tag in enumerate("abc")]

    def execute():
        if implementation == "weighted":
            return weighted.aggregate(weighted.compile_aggs(spec), [(doc, 5) for doc in docs])
        return {name: run(docs, [0]) for name, run in fake._compile_aggs(spec)}

    with searchlimits.budget(100000, 3):
        assert len(execute()["groups"]["buckets"]) == 3
    with searchlimits.budget(100000, 2):
        with pytest.raises(searchlimits.LimitExceeded, match="group limit"):
            execute()


def test_each_group_consumes_memory_as_well_as_one_bucket():
    with searchlimits.budget(500, 20):
        searchlimits.group("one")
        with pytest.raises(searchlimits.LimitExceeded, match="memory"):
            searchlimits.group("two")


def test_numeric_accumulator_charges_only_retained_numbers():
    with searchlimits.budget(96, 100):
        values = stages._Numbers()
        values.add(["text", "text", 1, 2], None)
        with pytest.raises(searchlimits.LimitExceeded, match="memory"):
            values.add([3], None)
