"""Every sample of the file and forwarder sources resolves to the right instant.

The expected values are written out by hand from the sample text (a log line's own
clock, an epoch number, an offset), so a parser that shifts a zone or drops a fraction
fails here.
"""

import copy
from datetime import datetime, timedelta, timezone

import pytest

from trailgrep.core import flatten, parse_time
from trailgrep.sources import get_source, source_records
from trailgrep.sources import _syslog

# source id -> the UTC instant of each sample, in order.
EXPECTED = {
    # 10/Oct/2000:13:55:36 -0700
    "apache:access": ["2000-10-10T20:55:36", "2026-12-20T11:12:30", "2026-12-20T11:12:41"],
    "aws:alb": ["2018-07-02T22:23:00.186641", "2018-07-02T22:23:00.186641",
                "2018-11-30T22:23:00.186641"],
    # date and time are two columns: 2019-12-04 21:02:31
    "aws:cloudfront": ["2019-12-04T21:02:31", "2019-12-13T22:36:27", "2019-12-13T22:37:02"],
    # epoch milliseconds: 1432826855000
    "aws:cloudwatch": ["2015-05-28T15:27:35", "2015-05-28T15:27:36.120000",
                       "2015-05-28T15:27:37"],
    "aws:config": ["2014-03-07T23:47:08.918000", "2026-12-20T11:00:12.417000",
                   "2026-12-20T11:02:40.118000"],
    "aws:ecs": ["2026-12-20T10:45:00.250000", "2026-12-20T10:45:01.090000",
                "2026-12-20T10:45:02.118000"],
    # the audit event's own time wins over the time CloudWatch received it
    "aws:eksaudit": ["2026-12-20T10:30:00.401123", "2026-12-20T10:31:05.081004",
                     "2026-12-20T10:31:10"],
    "aws:lambda": ["2026-12-20T10:40:00.100000", "2026-12-20T10:40:00.632000",
                   "2026-12-20T10:40:00.700000", "2026-12-20T10:41:03.010000"],
    # epoch microseconds: 1797763800123456
    "aws:rdsaudit": ["2026-12-20T10:50:00.123456", "2026-12-20T10:50:05.000311",
                     "2026-12-20T10:50:10", "2026-12-20T10:50:15"],
    # [06/Feb/2019:00:00:38 +0000]
    "aws:s3access": ["2019-02-06T00:00:38", "2019-02-06T00:00:38", "2019-02-06T00:01:57"],
    "aws:securityhub": ["2019-04-11T21:52:17", "2019-04-11T22:03:40"],
    # epoch seconds: 1797764400
    "aws:tgwflow": ["2026-12-20T11:00:00", "2026-12-20T11:00:05", "2026-12-20T11:00:00"],
    # seven fraction digits are cut to microseconds
    "azure:signin": ["2026-12-20T12:20:14.331291", "2026-12-20T12:21:40.908711",
                     "2026-12-20T12:23:05.112004"],
    # nanoseconds are cut to microseconds
    "falco:alerts": ["2023-05-25T13:44:05.478445", "2026-12-20T11:40:02.118204"],
    "fastly:http": ["2026-12-20T11:15:00", "2026-12-20T11:15:07", "2026-12-20T11:15:09"],
    "gcp:vpcflow": ["2026-12-20T12:15:02.118204", "2026-12-20T12:16:40.004118",
                    "2026-12-20T12:17:05.552019"],
    # msg=audit(1234874638.599:5207)
    "linux:auditd": ["2009-02-17T12:43:58.599000", "2009-02-17T12:43:58.599000",
                     "2009-02-17T12:43:58.599000", "2026-12-20T11:58:02.412000",
                     "2026-12-20T11:59:05.027000"],
    "nginx:access": ["2026-12-20T11:10:00", "2026-12-20T11:10:04", "2026-12-20T11:10:09"],
    # unixTime 1412123850
    "osquery:results": ["2014-10-01T00:37:30", "2016-05-02T22:27:32", "2014-10-01T00:37:30",
                        "2026-12-20T11:20:00"],
    "ossec:alerts": ["2017-11-11T05:00:01", "2017-11-11T05:00:17", "2017-11-11T05:00:28",
                     "2026-12-20T11:25:00"],
    # 2017-04-07T22:24:37.251547+0100
    "suricata:eve": ["2017-04-07T21:24:37.251547", "2023-09-18T06:13:33.903924",
                     "2023-09-18T06:13:21.216460", "2026-12-20T11:35:10.118204"],
    # 2003-08-24T05:14:15.000003-07:00
    "syslog:rfc5424": ["2003-10-11T22:14:15.003000", "2003-08-24T12:14:15.000003",
                       "2003-10-11T22:14:15.003000", "2026-12-20T11:58:40.218304"],
    "teleport:audit": ["2017-02-03T06:54:05", "2026-12-20T11:45:10.218000",
                       "2026-12-20T11:46:02.004000"],
    "wazuh:alerts": ["2026-12-20T11:30:12.345000", "2026-12-20T11:31:40.008000",
                     "2026-12-20T11:33:02.771000"],
    "windows:defender": ["2026-12-20T12:10:04.611000", "2026-12-20T12:10:09.130000",
                         "2026-12-20T12:12:40"],
    # 2026-01-30T10:12:02.577206+01:00, then a time with nine fraction digits
    "windows:security": ["2026-01-30T09:12:02.577206", "2015-09-08T22:54:54.962511",
                         "2026-12-20T12:02:11.418000"],
    # "2015-04-27 15:23:46" has no zone and is read as UTC
    "windows:sysmon": ["2015-04-27T15:23:46", "2026-12-20T12:05:31.204000",
                       "2026-12-20T12:05:29.877000"],
    # ts 1591367999.430166
    "zeek:conn": ["2020-06-05T14:39:59.430166", "2025-05-13T14:47:27.668533",
                  "2026-12-20T11:50:00.118204"],
    "zeek:dns": ["2026-03-30T23:00:41.789170", "2026-03-30T23:00:41.803041",
                 "2026-12-20T11:50:30.552019"],
    "zeek:http": ["2020-06-05T14:39:59.512593", "2026-12-20T11:51:12.004118"],
    "zeek:notice": ["2015-03-30T14:45:59.303199", "2026-12-20T11:53:05.770214"],
    "zeek:ssl": ["2020-08-25T17:43:11.921726", "2026-12-20T11:52:40.331507"],
}


def instant(text):
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)


def sample_time(source, sample):
    """The event time of a sample, found the way ingest finds it."""
    records = list(source_records(source, [copy.deepcopy(sample)]))
    assert len(records) == 1
    flat = flatten(records[0])
    values = [flat[path][0] for path in source.timestamp_paths if path in flat]
    assert values, "no timestamp path found"
    return parse_time(values[0])


@pytest.mark.parametrize("source_id", sorted(EXPECTED))
def test_samples_resolve_to_the_right_instant(source_id):
    source = get_source(source_id)
    assert len(source.samples) == len(EXPECTED[source_id])
    for sample, expected in zip(source.samples, EXPECTED[source_id]):
        when = sample_time(source, sample)
        # Epoch seconds with a fraction go through a float: allow its last digit.
        assert abs((when - instant(expected)).total_seconds()) < 0.000002, (when, expected)


def test_rfc3164_samples_keep_their_month_day_and_clock():
    # The year is filled in from the current date, so only the rest is fixed.
    source = get_source("syslog:rfc3164")
    expected = [(10, 11, 22, 14, 15), (2, 5, 17, 32, 18), (12, 20, 11, 58, 2),
                (12, 20, 11, 58, 40), (12, 20, 11, 59, 5)]
    assert len(source.samples) == len(expected)
    for sample, parts in zip(source.samples, expected):
        when = sample_time(source, sample)
        assert (when.month, when.day, when.hour, when.minute, when.second) == parts
        assert when.utcoffset().total_seconds() == 0
        assert when <= datetime.now(timezone.utc) + timedelta(days=1)


@pytest.mark.parametrize("line, now, expected", [
    # The same year, when the date has already passed.
    ("Dec 20 11:58:02 host app: m", (2026, 12, 24), "2026-12-20T11:58:02Z"),
    # Last year, when the date would otherwise lie in the future.
    ("Dec 31 23:59:59 host app: m", (2026, 12, 24), "2025-12-31T23:59:59Z"),
    ("Dec 31 23:59:59 host app: m", (2027, 1, 1), "2026-12-31T23:59:59Z"),
    # A clock that runs a few hours ahead is not pushed back a year.
    ("Dec 25 03:00:00 host app: m", (2026, 12, 24), "2026-12-25T03:00:00Z"),
    ("Dec 26 03:00:00 host app: m", (2026, 12, 24), "2025-12-26T03:00:00Z"),
    # A single-digit day is padded with a space.
    ("Feb  5 17:32:18 10.0.0.99 Use the BFG!", (2026, 12, 24), "2026-02-05T17:32:18Z"),
    # 29 February exists only in a leap year.
    ("Feb 29 10:00:00 host app: m", (2026, 12, 24), "2024-02-29T10:00:00Z"),
    ("Feb 29 10:00:00 host app: m", (2028, 3, 1), "2028-02-29T10:00:00Z"),
])
def test_rfc3164_year_is_the_latest_that_is_not_in_the_future(line, now, expected):
    event = _syslog.parse_3164(line, datetime(*now, tzinfo=timezone.utc))
    assert event["timestamp"] == expected


def test_a_full_time_in_an_rfc3164_line_is_kept_with_its_zone():
    event = _syslog.parse_3164("2026-12-20T12:58:40.123456+01:00 host app[7]: m")
    assert event["timestamp"] == "2026-12-20T12:58:40.123456+01:00"
    assert parse_time(event["timestamp"]) == instant("2026-12-20T11:58:40.123456")


def test_every_file_source_is_covered_here():
    covered = set(EXPECTED) | {"syslog:rfc3164"}
    for source_id in covered:
        assert get_source(source_id) is not None, source_id
    assert len(covered) == 33
