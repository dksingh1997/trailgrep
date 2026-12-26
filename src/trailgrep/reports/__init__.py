"""Scheduled reports: queries and dashboards rendered to a file on a schedule.

    reports = app.services["reports"]
    record = reports.create({"name": "Weekly sign-ins", "schedule": "weekly monday 08:00",
                             "sections": [{"query": "...", "kind": "bar"}]}, actor=principal)
    reports.tick(now)                       # runs what is due, as each report's owner
    reports.run_now(request, record.id)     # runs it as the caller

See `model` for the stored document, `schedule` for when a report is due, `render` for
the output formats and `service` for the service the server loads.
"""

from .schedule import Schedule, ScheduleError, next_slot, parse, previous_slot, time_zone

__all__ = ["Schedule", "ScheduleError", "parse", "time_zone", "previous_slot", "next_slot"]
