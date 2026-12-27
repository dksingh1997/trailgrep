"""Calendar formatting on the ingestion path must agree down to the nanosecond."""
from datetime import datetime, timedelta, timezone

import pytest

from trailgrep.core.timeutil import to_rfc3339
from trailgrep.engine.fake import _date_key, _exact_nanos
from trailgrep.sources._common import utc_text


@pytest.mark.parametrize("ns, text", [
    (-(1 << 63), "1677-09-21T00:12:43.145224192Z"),
    (-1000000000, "1969-12-31T23:59:59Z"),
    (-1, "1969-12-31T23:59:59.999999999Z"),
    (0, "1970-01-01T00:00:00Z"),
    (100, "1970-01-01T00:00:00.0000001Z"),
    (120000000, "1970-01-01T00:00:00.12Z"),
    ((1 << 63) - 1, "2262-04-11T23:47:16.854775807Z"),
])
def test_stored_time_preserves_nanoseconds(ns, text):
    assert _date_key(ns) == text
    assert _exact_nanos(text) == ns


def test_source_and_ingest_time_keep_distinct_precision_after_utc_conversion():
    local = datetime(2024, 3, 1, 0, 0, 0, 120999, timezone(timedelta(hours=5, minutes=30)))
    assert utc_text(local) == "2024-02-29T18:30:00.120999Z"
    assert to_rfc3339(local) == "2024-02-29T18:30:00.120Z"
    assert to_rfc3339(local, "s") == "2024-02-29T18:30:00Z"
    early = datetime(7, 2, 3, tzinfo=timezone.utc)
    assert utc_text(early) == to_rfc3339(early, "s") == "0007-02-03T00:00:00Z"
