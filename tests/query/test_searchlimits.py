import pytest

from trailgrep import searchlimits
from trailgrep.query import stages


def test_nested_aggregate_cannot_reset_budget():
    with searchlimits.budget(1024, 1):
        searchlimits.group("ok")
        with searchlimits.budget(100000, 100):
            with pytest.raises(searchlimits.LimitExceeded, match="group limit"):
                searchlimits.group("too many")
    searchlimits.group("independent")


@pytest.mark.parametrize("builder", [stages._Distinct, stages._Values, stages._Mode])
def test_accumulator_charges_only_on_growth(builder):
    with searchlimits.budget(200, 10):
        acc = builder()
        acc.add(["abc"] * 100, None)
        with pytest.raises(searchlimits.LimitExceeded, match="memory"):
            acc.add(["a" * 80], None)


def test_failed_query_releases_budget():
    with pytest.raises(searchlimits.LimitExceeded):
        with searchlimits.budget(3, 1):
            searchlimits.charge(4)
    with searchlimits.budget(10, 1):
        searchlimits.charge(10)
