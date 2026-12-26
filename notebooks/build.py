"""Write the example notebooks.

    /usr/bin/python3 notebooks/build.py            # rewrite the .ipynb files beside this file
    /usr/bin/python3 notebooks/build.py --check    # exit 1 when a file is stale

The notebooks are kept here as plain Python so they can be reviewed and tested. Each one
uses only the Trailgrep SDK (`trailgrep.sdk`) and the standard library. `tests/cli` compiles
every code cell and runs each notebook against an in-memory engine with invented events.

The files are nbformat 4.4 with no outputs: open one in Jupyter, set `TRAILGREP_API_URL` and
`TRAILGREP_API_KEY`, and run it top to bottom.
"""

import json
import os
import sys
from textwrap import dedent
from typing import Any, Dict, List, Tuple

__all__ = ["NOTEBOOKS", "notebook", "render", "main"]

Cell = Tuple[str, str]      # ("markdown" | "code", text)


def md(text: str) -> Cell:
    return "markdown", dedent(text).strip("\n")


def code(text: str) -> Cell:
    return "code", dedent(text).strip("\n")


CONNECT_TEXT = '''
    from trailgrep.sdk import ApiError, Client

    # Reads TRAILGREP_API_URL and TRAILGREP_API_KEY. To be explicit instead:
    #   client = Client("https://trailgrep.example.com", api_key="tgk_...")
    client = Client()
    print(client.status()["status"])
'''
CONNECT = code(CONNECT_TEXT)
# The same cell for a notebook that catches no error.
CONNECT_PLAIN = code(CONNECT_TEXT.replace("import ApiError, Client", "import Client"))

SHOW = code('''
    def show(rows, limit=20):
        """Print rows (a list of dicts) as an aligned table."""
        rows = list(rows)
        if not rows:
            print("(no rows)")
            return
        columns = []
        for row in rows[:limit]:
            for name in row:
                if name not in columns:
                    columns.append(name)
        cells = [[str(row.get(name, "")) for name in columns] for row in rows[:limit]]
        widths = [max(len(name), *(len(line[i]) for line in cells))
                  for i, name in enumerate(columns)]
        for line in [columns] + cells:
            print("  ".join(text.ljust(width) for text, width in zip(line, widths)).rstrip())
        if len(rows) > limit:
            print("... and %d more" % (len(rows) - limit))
''')

FIRST_SEARCH = [
    md('''
        # A first search

        This notebook connects to a Trailgrep server, looks at what is stored, and runs a few
        queries. It needs an API key with the role `reader` or higher.

        It uses only the Trailgrep SDK and the Python standard library.
    '''),
    md('''
        ## Connect

        `Client()` reads the server address from `TRAILGREP_API_URL` and the key from
        `TRAILGREP_API_KEY`. `status()` is a cheap call that proves both work.
    '''),
    CONNECT,
    md('''
        ## See what is stored

        Each index holds the events of one or more sources. The list shows how many
        events an index holds and the time span they cover.
    '''),
    code('''
        for index in client.indexes.iter():
            print(index["name"], index["events"], index.get("earliest_at"), index.get("latest_at"))
    '''),
    md('''
        ## Run a query

        `client.query(text, start, end)` returns the rows as a list of dicts. Times are
        RFC 3339 text, epoch seconds, `now`, or an offset such as `-24h`.

        A query without a stage returns events, newest first.
    '''),
    SHOW,
    code('''
        events = client.query("_index=cloudtrail eventName=ConsoleLogin", start="-24h", limit=5)
        print(len(events), "events;", events.meta.get("matched"), "matched")
        show([{"time": event["_time"], "event": event["eventName"],
               "address": event.get("sourceIPAddress")} for event in events])
    '''),
    md('''
        ## Count and group

        A stage after `|` turns events into a table. The rows then have one key per
        column, and `rows.columns` lists the columns in order.
    '''),
    code('''
        rows = client.query(
            "_index=cloudtrail eventName=ConsoleLogin | stats count() as logins by sourceIPAddress"
            " | sort -logins",
            start="-24h")
        print(rows.columns)
        show(rows)
    '''),
    md('''
        ## Find the fields worth searching

        `indexes.fields` samples the newest events of an index and reports each field
        with how often it is present and its most common values.
    '''),
    code('''
        found = client.indexes.fields("cloudtrail", start="-24h", top=3)
        show([{"field": field["name"], "type": field["type"],
               "coverage": "%d%%" % round(field["coverage"] * 100),
               "top values": ", ".join(str(item["value"]) for item in field["top"])}
              for field in found["fields"]])
    '''),
    md('''
        ## When a query is wrong

        A failed call raises `ApiError`. It carries the HTTP status, the error code, the
        message, and any extra fields of the error. A query that does not parse has a
        `position`: the character where the problem is.
    '''),
    code('''
        try:
            client.query("eventName=ConsoleLogin | stats count( by sourceIPAddress")
        except ApiError as err:
            print(err.status, err.code)
            print(err.message)
            print("at character", err.details.get("position"))
    '''),
    md('''
        ## Large results

        `client.query` returns at most `limit` rows in one response. `client.query_iter`
        runs the query as a background job and yields the rows a page at a time, so a
        large result never sits in memory at once.
    '''),
    code('''
        count = 0
        for event in client.query_iter("_index=cloudtrail", start="-24h", page_size=10):
            count += 1
        print(count, "events read")
    '''),
]

THREAT_HUNT = [
    md('''
        # A CloudTrail threat hunt

        This notebook walks through one hunt in AWS CloudTrail logs: find an address that
        guesses console passwords, check whether it got in, and see what it did next.

        It expects CloudTrail events in an index named `cloudtrail`. Change `INDEX` and
        `SINCE` below to fit your data. The hunt only reads; it changes nothing on the
        server.
    '''),
    CONNECT_PLAIN,
    SHOW,
    code('''
        INDEX = "cloudtrail"
        SINCE = "-7d"


        def hunt(query, **options):
            """Run a query over the index and the period of this hunt."""
            return client.query("_index=%s %s" % (INDEX, query), start=SINCE, **options)
    '''),
    md('''
        ## 1. What is in the index

        Start with the shape of the data: which services were called, and how often.
    '''),
    code('''
        show(hunt("| stats count() as calls by eventSource | sort -calls"))
    '''),
    md('''
        ## 2. Failed console sign-ins by address

        Many failures from one address, or failures for several users from one address,
        are worth a look.
    '''),
    code('''
        failures = hunt(
            "eventName=ConsoleLogin responseElements.ConsoleLogin=Failure"
            " | stats count() as failures, dc(userIdentity.userName) as users by sourceIPAddress"
            " | sort -failures")
        show(failures)
    '''),
    md('''
        ## 3. Did that address get in

        Take the address with the most failures and look for a successful sign-in from
        it. `additionalEventData.MFAUsed` says whether a second factor was used.
    '''),
    code('''
        suspect = failures[0]["sourceIPAddress"] if failures else None
        print("suspect address:", suspect)

        logins = hunt(
            "eventName=ConsoleLogin responseElements.ConsoleLogin=Success sourceIPAddress=%s"
            " | table _time, userIdentity.userName, additionalEventData.MFAUsed" % suspect)
        show(logins)
    '''),
    md('''
        ## 4. Everything the address did

        Group the calls from the address by identity. `values()` collects the distinct
        actions.
    '''),
    code('''
        activity = hunt(
            "sourceIPAddress=%s"
            " | stats count() as calls, values(eventName) as actions by userIdentity.arn" % suspect)
        show(activity)
    '''),
    md('''
        ## 5. Persistence

        After a stolen sign-in, an intruder often creates a way back in: a new access
        key, a new user, a console password, or a wider policy.
    '''),
    code('''
        persistence = hunt(
            "eventName in (CreateAccessKey, CreateUser, CreateLoginProfile, AttachUserPolicy,"
            " PutUserPolicy, StopLogging) not errorCode:*"
            " | table _time, eventName, userIdentity.userName, requestParameters.userName,"
            " sourceIPAddress")
        show(persistence)
    '''),
    md('''
        ## 6. Calls that were denied

        Denied calls show what an identity tried and could not do. A burst of them is
        what probing for permissions looks like.
    '''),
    code('''
        show(hunt(
            "errorCode in (AccessDenied, UnauthorizedOperation)"
            " | stats count() as denied by userIdentity.arn, eventName | sort -denied"))
    '''),
    md('''
        ## 7. Keep the evidence

        `query_iter` pages through every event from the address. Here they are written
        to a JSON lines file, which you can attach to a case.
    '''),
    code('''
        import json
        import os
        import tempfile

        path = os.path.join(tempfile.mkdtemp(prefix="trailgrep-hunt-"), "suspect-events.jsonl")
        written = 0
        with open(path, "w", encoding="utf-8") as handle:
            for event in client.query_iter("_index=%s sourceIPAddress=%s" % (INDEX, suspect),
                                           start=SINCE):
                handle.write(json.dumps(event, sort_keys=True) + "\\n")
                written += 1
        print("wrote", written, "events to", path)
    '''),
    md('''
        ## 8. Sum it up

        The last cell prints the findings as a short note. From here you can open a
        case with `client.cases.create(...)`, or turn step 2 into a detection rule: the
        next notebook backtests one.
    '''),
    code('''
        print("Hunt over %s since %s" % (INDEX, SINCE))
        print("- address with the most failed console sign-ins:", suspect)
        print("- successful sign-ins from it:", len(logins))
        print("- identities it acted as:", ", ".join(row["userIdentity.arn"] for row in activity))
        print("- persistence actions in the period:", len(persistence))
    '''),
]

RULE_TEXT = '''
        RULE = """\\
        id: hunt.console-sign-in-failures-from-one-address
        name: Repeated console sign-in failures from one address
        description: >
          One address failed to sign in to the AWS console several times in ten minutes.
        severity: medium
        status: staging
        query: |
          _type=aws:cloudtrail eventName=ConsoleLogin responseElements.ConsoleLogin=Failure
          | stats count() as failures, values(userIdentity.userName) as users by sourceIPAddress
          | where failures >= 3
        window: 10m
        every: 5m
        group_by: [sourceIPAddress]
        dedup: 1h
        tags: [attack.credential-access, attack.t1110]
        tests:
          - name: three failures from one address raise an alert
            now: "2026-12-20T12:00:00Z"
            events:
              - {_time: "2026-12-20T11:55:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin,
                 sourceIPAddress: "203.0.113.50", responseElements: {ConsoleLogin: Failure},
                 userIdentity: {userName: bob}}
              - {_time: "2026-12-20T11:56:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin,
                 sourceIPAddress: "203.0.113.50", responseElements: {ConsoleLogin: Failure},
                 userIdentity: {userName: bob}}
              - {_time: "2026-12-20T11:57:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin,
                 sourceIPAddress: "203.0.113.50", responseElements: {ConsoleLogin: Failure},
                 userIdentity: {userName: carol}}
            expect: {alerts: 1}
          - name: one failure raises nothing
            now: "2026-12-20T12:00:00Z"
            events:
              - {_time: "2026-12-20T11:55:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin,
                 sourceIPAddress: "198.51.100.7", responseElements: {ConsoleLogin: Failure},
                 userIdentity: {userName: alice}}
            expect: {alerts: 0}
        """
        RULE_ID = "hunt.console-sign-in-failures-from-one-address"
'''

BACKTEST = [
    md('''
        # Backtest a detection rule

        Before a rule goes live you want to know two things: does it work, and how often
        would it have fired. This notebook checks a rule, runs its inline tests, backtests
        it over stored events, tunes it, and saves it as a staging rule.

        It needs an API key with the role `detection_engineer` or higher, and CloudTrail
        events to backtest against.
    '''),
    CONNECT,
    SHOW,
    md('''
        ## The rule

        A rule is a YAML document: a query, how far back each run looks (`window`), how
        often it runs (`every`), and inline tests. Each test gives a few events and says
        how many alerts they must raise.
    '''),
    code(RULE_TEXT),
    md('''
        ## 1. Validate

        `rules.validate` checks the document and parses the query without saving
        anything. It always answers; `valid` says the outcome.
    '''),
    code('''
        checked = client.rules.validate(RULE)
        print("valid:", checked["valid"])
        for problem in checked.get("errors") or []:
            print("-", problem.get("field"), problem.get("message"))
    '''),
    md('''
        ## 2. Run the inline tests

        The tests run on the server against the events written in the rule, not against
        stored data.
    '''),
    code('''
        tested = client.rules.test(RULE)
        print("passed:", tested["passed"], "failed:", tested["failed"])
        for result in tested["tests"]:
            print("PASS" if result["passed"] else "FAIL", result["name"])
            if result.get("message"):
                print("    ", result["message"])
    '''),
    md('''
        ## 3. Backtest over stored events

        `rules.backtest` replays the rule over a past range, with the same window,
        schedule and dedup as the live rule, and reports what it would have raised. The
        `rule` argument backtests this text without saving it.
    '''),
    code('''
        def backtest(rule_text, start="-7d", end="now"):
            return client.rules.backtest(RULE_ID, start=start, end=end, rule=rule_text)


        report = backtest(RULE)
        print("would have raised %d alert(s), %d more suppressed as repeats, from %d events read"
              % (report["would_raise"], report["suppressed"], report["events_scanned"]))
        show(report["days"])
    '''),
    md('''
        The samples show what the alerts would have looked like: the group that fired,
        how many events it held and when.
    '''),
    code('''
        show([{"group": sample.get("group"), "events": sample.get("count"),
               "first": sample.get("first_event_at"), "last": sample.get("last_event_at")}
              for sample in report.get("samples") or []])
    '''),
    md('''
        ## 4. Tune and compare

        If the rule is too noisy, change it and backtest again. Here the threshold goes
        from three failures to five.
    '''),
    code('''
        STRICTER = RULE.replace("where failures >= 3", "where failures >= 5")
        stricter = backtest(STRICTER)
        show([{"threshold": 3, "alerts": report["would_raise"]},
              {"threshold": 5, "alerts": stricter["would_raise"]}])
    '''),
    md('''
        ## 5. Save it as a staging rule

        A staging rule runs on schedule and records what it would raise, but sends
        nothing. `rules.create` refuses an id that exists, so an earlier copy is updated
        instead.
    '''),
    code('''
        try:
            saved = client.rules.create(RULE)
        except ApiError as err:
            if err.status != 409:
                raise
            saved = client.rules.update(RULE_ID, RULE)
        print(saved["id"], saved["status"])
    '''),
    md('''
        When the staging results look right, make the rule active with
        `client.rules.promote(RULE_ID)`. Promoting runs the inline tests again and refuses
        a rule whose tests fail.
    '''),
]

NOTEBOOKS = [
    ("01-first-search.ipynb", FIRST_SEARCH),
    ("02-cloudtrail-threat-hunt.ipynb", THREAT_HUNT),
    ("03-detection-backtest.ipynb", BACKTEST),
]  # type: List[Tuple[str, List[Cell]]]


def _lines(text: str) -> List[str]:
    """Text as nbformat stores it: a list of lines, each but the last ending in `\\n`."""
    lines = text.split("\n")
    return [line + "\n" for line in lines[:-1]] + [lines[-1]]


def notebook(cells: List[Cell]) -> Dict[str, Any]:
    """An nbformat 4.4 document for the cells."""
    out = []  # type: List[Dict[str, Any]]
    for kind, text in cells:
        cell = {"cell_type": kind, "metadata": {}, "source": _lines(text)}  # type: Dict[str, Any]
        if kind == "code":
            cell.update({"execution_count": None, "outputs": []})
        out.append(cell)
    return {
        "cells": out,
        "metadata": {
            "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
            "language_info": {"name": "python"},
        },
        "nbformat": 4,
        "nbformat_minor": 4,
    }


def render(cells: List[Cell]) -> str:
    return json.dumps(notebook(cells), indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv: Any = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    unknown = [word for word in arguments if word != "--check"]
    if unknown:
        sys.stderr.write("usage: python3 notebooks/build.py [--check]\n")
        return 2
    folder = os.path.dirname(os.path.abspath(__file__))
    stale = []
    for name, cells in NOTEBOOKS:
        path = os.path.join(folder, name)
        text = render(cells)
        current = None
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as handle:
                current = handle.read()
        if current == text:
            continue
        stale.append(name)
        if "--check" not in arguments:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
            sys.stdout.write("wrote %s\n" % path)
    if stale and "--check" in arguments:
        sys.stderr.write("stale: %s. Run: python3 notebooks/build.py\n" % ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
