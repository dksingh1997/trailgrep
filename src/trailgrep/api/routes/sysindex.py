"""Usage roll-ups and the cost estimate. See docs/spec/server.md section 5.

    GET /v1/usage/summary?start=&end=&by=day|index|source_type|connection
    GET /v1/usage/estimate?start=&end=
    GET /v1/usage/quote?gb_per_day=&profile=&retention_days=&hosted_index=

`/v1/usage` and `/v1/audit` belong to the server core; nothing here repeats them.
"""

from typing import Any

from trailgrep.api import ApiError, Request


def register(router: Any) -> None:
    router.get("/v1/usage/summary", usage_summary, permission="usage:read")
    router.get("/v1/usage/estimate", usage_estimate, permission="usage:read")
    router.get("/v1/usage/quote", usage_quote, permission="usage:read")


def _service(app: Any) -> Any:
    """The running `sysindex` service, or one made for this request: the roll-ups read
    only the store, so they answer even when the service was not started."""
    service = app.services.get("sysindex")
    if service is None:
        from trailgrep.sysindex.service import create
        service = create(app)
    return service


_SUMMARY_FIELDS = ("start", "end", "by")
_ESTIMATE_FIELDS = ("start", "end")
_QUOTE_FIELDS = ("gb_per_day", "profile", "retention_days", "hosted_index")


def _only(request: Request, accepted: Any, what: str) -> None:
    """Refuse a query parameter the endpoint does not take. A misspelled `strat=` that
    is ignored would answer for another range than the caller asked for."""
    unknown = sorted(set(request.query) - set(accepted))
    if unknown:
        raise ApiError.bad_request(
            "%s is not a parameter of %s. It takes: %s."
            % (unknown[0], what, ", ".join(accepted)), field=unknown[0])


def usage_summary(app: Any, request: Request) -> Any:
    """Usage between two UTC days, grouped. `by` is `day` (default), `index`,
    `source_type` or `connection`, or `day` with one other (`day,source_type`). `start`
    and `end` are days, RFC 3339 times or relative forms; the default is the last 30
    days. Any other parameter is refused with 400."""
    _only(request, _SUMMARY_FIELDS, "a usage summary")
    return _service(app).usage_summary(request.str_query("start"), request.str_query("end"),
                                       request.str_query("by", "day"))


def usage_estimate(app: Any, request: Request) -> Any:
    """The cost estimate for a range (default: this month to date) under the price table
    in the `pricing` setting: one line per index, their sum as `usage_amount`, the base
    fee of the table for each calendar month in the range as `base_amount`, and the
    `total` of the two. A month counts its base fee whole, also when the range covers
    part of it or nothing was ingested. `start` and `end` are the only parameters; any
    other is refused with 400. An index whose profile is not known is priced as the
    profile new indexes get, and `notes` says which."""
    _only(request, _ESTIMATE_FIELDS, "a cost estimate")
    return _service(app).estimate(request.str_query("start"), request.str_query("end"))


def usage_quote(app: Any, request: Request) -> Any:
    """What a steady ingest would cost: `gb_per_day` (required), `profile` (full, lean,
    compact or slim; default lean), `retention_days` (default 30) and `hosted_index` (true
    when the hosted service keeps the index instead of your bucket; default false). One
    index, a year of 365 days in 12 equal months, priced by the function that prices real
    usage. The month and the year each show `usage_amount` for the GB, `base_amount` for
    the base fee of the price table and `amount`, their sum. The list price has one rate
    for every profile. The same inputs always give the same figures."""
    _only(request, _QUOTE_FIELDS, "a quote")
    daily = request.str_query("gb_per_day")
    if daily in (None, ""):
        raise ApiError.bad_request("`gb_per_day` is required: the GB of logs a day, for "
                                   "example 250.", field="gb_per_day")
    days = request.str_query("retention_days", "30")
    try:
        days = int(str(days).strip())
    except ValueError:
        raise ApiError.bad_request("`retention_days` must be a whole number of days.",
                                   field="retention_days")
    hosted = str(request.str_query("hosted_index", "false")).strip().lower()
    if hosted not in ("true", "false", "1", "0"):
        raise ApiError.bad_request("`hosted_index` must be true or false.",
                                   field="hosted_index")
    return _service(app).quote(daily, request.str_query("profile", "lean") or "lean", days,
                               hosted in ("true", "1"))
