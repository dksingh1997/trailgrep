"""The figures on Home: a volume is sent in bytes as well as in GB, so a small day is not
shown as nothing, and the alert total covers the same days as the rows beside it."""

from server_testlib import NOW

DAY = 86400
SEVERITIES = ("critical", "high", "medium", "low", "info")


def ingest(admin):
    return admin.get("/v1/home").json_body()["ingest"]


def test_a_day_of_less_than_a_megabyte_still_says_what_arrived(app, admin):
    app.store.add_usage(index="main", source="okta", bytes_ingested=52000, events_ingested=12)
    found = ingest(admin)
    assert found["today"] == {"gb": 0.0, "bytes": 52000, "events": 12}
    today = found["days"][-1]
    assert today["by_source"] == {"okta": {"gb": 0.0, "bytes": 52000, "events": 12}}
    assert today["total"] == {"gb": 0.0, "bytes": 52000, "events": 12}
    assert found["days"][0]["total"] == {"gb": 0.0, "bytes": 0, "events": 0}


def test_totals_are_added_up_in_bytes_not_from_rounded_gigabytes(app, admin):
    for source in ("okta", "github", "aws_cloudtrail"):
        app.store.add_usage(index="main", source=source, bytes_ingested=400000,
                            events_ingested=100)
    found = ingest(admin)
    each = found["days"][-1]["by_source"]
    assert [each[name]["gb"] for name in sorted(each)] == [0.0, 0.0, 0.0]
    # Three times 0.0 is 0.0; 1.2 MB is 0.001 GB.
    assert found["today"] == {"gb": 0.001, "bytes": 1200000, "events": 300}


def test_the_average_of_the_six_days_before_has_its_bytes_too(app, admin, clock):
    app.store.add_usage(index="main", source="okta", when=clock() - DAY,
                        bytes_ingested=600000, events_ingested=60)
    app.store.add_usage(index="main", source="okta", when=clock() - 3 * DAY,
                        bytes_ingested=6000000000, events_ingested=540)
    found = ingest(admin)
    assert found["average_7d"] == {"gb": 1.0, "bytes": 6000600000 // 6, "events": 100}
    assert found["today"] == {"gb": 0.0, "bytes": 0, "events": 0}
    assert [day["total"]["bytes"] for day in found["days"]] == [
        0, 0, 0, 6000000000, 0, 600000, 0]


class Estimate(object):
    """The part of the sysindex service the month panel reads."""

    def __init__(self, **figures):
        self.figures = figures

    def estimate(self, start=None, end=None):
        found = {"currency": "USD", "priced": False, "complete": True, "note": None,
                 "lines": []}
        found.update(self.figures)
        return found


def test_the_month_is_sent_in_bytes_when_the_estimate_has_them(app, admin):
    app.services["sysindex"] = Estimate(gb_ingested=0.0, bytes_ingested=310000)
    month = admin.get("/v1/home").json_body()["month"]
    assert month["gb_ingested"] == 0.0 and month["bytes_ingested"] == 310000
    # 23 days and ten hours of 31 have passed: the month ends at about a third more.
    assert 400000 < month["projected_bytes"] < 420000 and month["projected_gb"] == 0.0

    app.services["sysindex"] = Estimate(gb_ingested=2.5)       # an estimate in GB only
    month = admin.get("/v1/home").json_body()["month"]
    assert month["gb_ingested"] == 2.5
    assert month["bytes_ingested"] is None and month["projected_bytes"] is None


def test_the_alert_total_is_the_sum_of_the_rows_beside_it(app, admin, clock):
    """Rows are 14 UTC days. An alert of the evening before the first of them is within
    14 times 24 hours and in no row; it must not be in the total either."""
    app.services["detect"] = object()
    assert NOW % DAY == 10 * 3600                              # ten in the morning, UTC
    first_day = NOW - 13 * DAY - 10 * 3600                     # midnight, 13 days ago
    made = (("today", NOW - 60, "high"),
            ("first row, early", first_day + 1800, "low"),
            ("the evening before", first_day - 4 * 3600, "critical"),
            ("long ago", first_day - 2 * DAY, "medium"))
    for title, moment, severity in made:
        clock.now = float(moment)
        app.store.create("alerts", {"rule_id": "r1", "title": title, "status": "closed",
                                    "severity": severity})
    clock.now = float(NOW)
    alerts = admin.get("/v1/home").json_body()["alerts"]
    rows = alerts["days"]
    assert len(rows) == 14 and rows[0]["day"] == "2026-12-11T00:00:00Z"
    in_rows = sum(row[severity] for row in rows for severity in SEVERITIES)
    assert in_rows == 2 and alerts["total_14d"] == in_rows
    assert rows[0]["low"] == 1 and rows[-1]["high"] == 1
    assert all(row["critical"] == 0 for row in rows)
