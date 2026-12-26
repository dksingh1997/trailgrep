"""The price quote tool: what a steady ingest would cost.

The figures come from `GET /v1/usage/quote`, run as the caller, so the tool, the API,
the command line (`trailgrep usage quote`) and the web app all show the same numbers for
the same inputs.
"""

from typing import Any, Dict

from .registry import tool

ROUTE = "/v1/usage/quote"
PROFILES = ["full", "lean", "compact", "slim"]


@tool(
    "get_price_quote",
    title="Quote the cost of an ingest volume",
    description="""Returns what a steady ingest would cost under this workspace's price
    table (the hosted list price when the workspace has none): the monthly and yearly
    GB, the billable GB, the base fee and the amount for the GB as separate figures,
    their sum and the effective rate per GB, with the assumptions the figures rest on.
    Give `gb_per_day`, the GB of logs a day. `profile` (full, lean, compact or slim;
    default lean) says how much of each event is indexed; the list price has one rate
    for every profile. `retention_days` (default 30) says how long events are kept, and
    `hosted_index` (default false) whether the hosted service keeps the index instead of
    your bucket.
    The same inputs always give the same figures, and they are the figures of
    GET /v1/usage/quote. A quote is an estimate, not an invoice: quote it as one.
    Nothing is written. Needs usage:read.""",
    permission="usage:read",
    input_schema={
        "properties": {
            "gb_per_day": {"type": "number", "minimum": 0,
                           "description": "GB of logs a day, for example 250."},
            "profile": {"type": "string", "enum": PROFILES,
                        "description": "Index profile. Default lean."},
            "retention_days": {"type": "integer", "minimum": 1, "maximum": 3660,
                               "description": "Days events are kept. Default 30."},
            "hosted_index": {"type": "boolean",
                             "description": "True when the hosted service keeps the index. "
                                            "Default false."},
        },
        "required": ["gb_per_day"],
    },
    examples=[{"gb_per_day": 250},
              {"gb_per_day": 1000, "profile": "compact", "retention_days": 365,
               "hosted_index": True}],
)
def get_price_quote(ctx: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    query = {"gb_per_day": repr(float(args["gb_per_day"])) if isinstance(
        args["gb_per_day"], float) else str(args["gb_per_day"])}  # type: Dict[str, Any]
    if args.get("profile") is not None:
        query["profile"] = args["profile"]
    if args.get("retention_days") is not None:
        query["retention_days"] = str(int(args["retention_days"]))
    if args.get("hosted_index") is not None:
        query["hosted_index"] = "true" if args["hosted_index"] else "false"
    quote = ctx.api("GET", ROUTE, query=query)
    out = dict(quote or {})
    out["source"] = "GET %s" % ROUTE
    return out
