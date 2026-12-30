"""Statements in the Query section that no printed example proves.

`test_docs_query_examples.py` proves every printed result and `test_docs_query_api.py`
every printed HTTP exchange. A page also says things in prose: "a private query does not
exist for anyone else", "a longer table is cut at 10,000 rows". Each test here runs one
such statement against the real parser, the real executor or the real server app, and
quotes the sentence it proves.

Two checks cover whole pages:

- every link with an anchor, `page.md#section` or `#section`, points at a heading that
  the site builder really gives that id;
- every query in a table column headed `Example` on the cheat sheet parses and runs.
"""

import os
import re
import sys
from typing import Any, Dict, List, Tuple

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SITE = os.path.join(ROOT, "site")
for _path in (os.path.join(ROOT, "src"), HERE, SITE):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import docs_query_data as data  # noqa: E402
import test_docs_query_api as api  # noqa: E402
import test_docs_query_examples as pages  # noqa: E402

Failure = Tuple[str, int, str]


# --------------------------------------------------------------------------- anchors


def rendered(path: str) -> Any:
    """The page as the site builder reads it: its headings with their ids, its links."""
    from sitegen import markdown
    with open(path, encoding="utf-8") as handle:
        _, document, _ = markdown.render_page(handle.read())
    return document


def check_anchors(path: str) -> List[Failure]:
    """Every `#anchor` in a link of this page is the id of a heading of the target page."""
    failures = []  # type: List[Failure]
    known = {}  # type: Dict[str, List[str]]
    for link in rendered(path).links:
        target = link["target"]
        if "#" not in target or "://" in target:
            continue
        file_part, anchor = target.split("#", 1)
        other = os.path.normpath(os.path.join(os.path.dirname(path), file_part)) \
            if file_part else path
        if not os.path.isfile(other):
            failures.append((pages.rel(path), link["line"], "%s does not exist" % file_part))
            continue
        if other not in known:
            known[other] = list(rendered(other).ids)
        if anchor not in known[other]:
            failures.append((pages.rel(path), link["line"], "no heading of %s has the id "
                             "`%s`" % (file_part or "this page", anchor)))
    return failures


def own_pages() -> List[str]:
    return [path for path in pages.page_files()
            if os.path.basename(path) not in pages.FOREIGN_PAGES]


@pytest.mark.parametrize("path", own_pages(), ids=[os.path.basename(p) for p in own_pages()])
def test_docs_query_links_point_at_headings_that_exist(path):
    failures = check_anchors(path)
    assert not failures, pages.show(failures)


def test_docs_query_check_anchors_reports_a_missing_heading(tmp_path):
    page = tmp_path / "page.md"
    page.write_text("---\ntitle: T\n---\n\n# Title\n\n## Real part\n\n"
                    "See [one](#real-part) and [two](#no-such-part).\n", encoding="utf-8")
    failures = check_anchors(str(page))
    assert len(failures) == 1 and "no-such-part" in failures[0][2]


# --------------------------------------------------------------------------- cheat sheet

EXAMPLE_HEADER = "Example"


def table_examples(path: str) -> List[Tuple[int, str]]:
    """`(line, query)` for the first code span of the first cell of every row of a table
    whose first column is headed `Example`."""
    _, prose = pages.scan(pages.read_lines(path))
    found = []  # type: List[Tuple[int, str]]
    in_table = False
    previous = ""
    for number, line in prose:
        if not line.lstrip().startswith("|"):
            in_table = False
            previous = line
            continue
        if re.match(r"^\|?\s*:?-{3,}", line.strip()):
            header = pages._cells(previous)
            in_table = bool(header) and header[0] == EXAMPLE_HEADER
            continue
        previous = line
        if in_table:
            spans = re.findall(r"`([^`]+)`", pages._cells(line)[0])
            if spans:
                found.append((number, spans[0]))
    return found


def check_table_examples(path: str) -> List[Failure]:
    from trailgrep.query import parse
    failures = []  # type: List[Failure]
    for number, text in table_examples(path):
        try:
            parse(text)
        except Exception as error:  # noqa: BLE001 - the message is the finding
            failures.append((pages.rel(path), number, "does not parse: %s" % error))
            continue
        try:
            pages.run(text)
        except Exception as error:  # noqa: BLE001
            failures.append((pages.rel(path), number, "does not run: %s: %s"
                             % (type(error).__name__, error)))
    return failures


CHEAT_SHEET = os.path.join(pages.PAGES, "cheat-sheet.md")


def test_docs_query_cheat_sheet_examples_parse_and_run():
    assert len(table_examples(CHEAT_SHEET)) >= 60
    failures = check_table_examples(CHEAT_SHEET)
    assert not failures, pages.show(failures)


def test_docs_query_cheat_sheet_names_every_stage_and_function():
    """The cheat sheet promises the whole language on one page."""
    from trailgrep.query import parser
    words = pages.vocabulary()
    _, prose = pages.scan(pages.read_lines(CHEAT_SHEET))
    spans = " ; ".join(span for _, line in prose
                       for span in pages._CODE_SPAN.findall(line.replace("\\|", "|")))
    missing = [name for name in sorted(words["stages"])
               if not re.search(r"(?<![\w.(])%s(?![\w(.=])" % re.escape(name), spans)]
    missing += [name for name in sorted(parser.KNOWN_FUNCTIONS)
                if not re.search(r"\b%s\(" % re.escape(name), spans)]
    missing += [name for name in sorted(parser.AGG_FUNCTIONS)
                if not re.search(r"\b%s\(" % re.escape(name), spans)]
    assert not missing, "the cheat sheet leaves out: %s" % ", ".join(missing)


def test_docs_query_check_table_examples_reports_a_bad_query(tmp_path):
    page = tmp_path / "sheet.md"
    page.write_text("| Example | Does |\n|---|---|\n| `\\| count` | Counts |\n"
                    "| `\\| nosuchstage 3` | Nothing |\n\n"
                    "| Other | Does |\n|---|---|\n| `\\| nosuchstage 4` | Not checked |\n",
                    encoding="utf-8")
    assert [text for _, text in table_examples(str(page))] == ["| count", "| nosuchstage 3"]
    failures = check_table_examples(str(page))
    assert len(failures) == 1 and failures[0][1] == 4


# --------------------------------------------------------------------------- the language


def small_engine(events: List[Dict[str, Any]], profile: Any = None) -> Any:
    from trailgrep.engine.fake import FakeEngine
    engine = FakeEngine()
    engine.create_index("notes", profile=profile)
    engine.add("notes", events)
    return engine


def count(text: str, engine: Any = None) -> int:
    result = data.run(text, engine=engine)
    return result.rows[0][0]


def test_docs_query_claim_lowercasing_does_no_accent_folding():
    """search.md: "`cafe` does not find `café`"."""
    engine = small_engine([
        {"_time": "2026-12-20T09:00:00.000Z", "_type": "note", "text": "Meet at the Café"},
        {"_time": "2026-12-20T09:01:00.000Z", "_type": "note", "text": "meet at the cafe"},
    ])
    assert count("_index=notes cafe | count", engine) == 1
    assert count("_index=notes café | count", engine) == 1
    assert count("_index=notes CAFÉ | count", engine) == 1


def test_docs_query_claim_a_very_long_token_is_found_by_its_first_200_characters():
    """search.md, the note on very long tokens: a search term of 255 bytes or more is
    refused; the first 200 characters, or a shorter start and `*`, find the event without
    a field name; `field:` does not find it; `field=` does. The same at 255 bytes, the
    shortest token that is not indexed, as at 300."""
    from trailgrep.query import QueryError
    for size in (255, 300):
        token = ("abcdefghij" * 40)[:size]
        for profile in (None, "lean", "compact"):
            engine = small_engine([
                {"_time": "2026-12-20T09:00:00.000Z", "_type": "note", "blob": token},
                {"_time": "2026-12-20T09:01:00.000Z", "_type": "note", "blob": "short"},
            ], profile)
            with pytest.raises(QueryError):
                data.run("_index=notes %s | count" % token, engine=engine)
            with pytest.raises(QueryError):
                data.run("_index=notes blob:%s | count" % token, engine=engine)
            assert count("_index=notes %s | count" % token[:200], engine) == 1
            assert count("_index=notes %s* | count" % token[:100], engine) == 1
            assert count("_index=notes blob:%s | count" % token[:200], engine) == 0
            assert count("_index=notes blob:%s* | count" % token[:100], engine) == 0
            assert count("_index=notes blob=%s | count" % token, engine) == 1
            assert count("_index=notes blob=%s* | count" % token[:100], engine) == 1
            assert count("_index=notes blob:short | count", engine) == 1


def test_docs_query_claim_a_let_table_used_twice_is_one_subquery():
    """joins.md: "A `let` table that you use twice counts as one subquery." Sixteen are
    allowed, so a table used seventeen times passes and seventeen subqueries do not."""
    from trailgrep.query import QueryError, parse
    uses = " or ".join(["sourceIPAddress in $ips"] * 17)
    parse("let ips = {{ _index=okta | stats count() by client.ipAddress }}; "
          "_index=cloudtrail (%s) | count" % uses)
    seventeen = " or ".join(
        ["sourceIPAddress in {{ _index=okta | stats count() by client.ipAddress }}"] * 17)
    with pytest.raises(QueryError):
        parse("_index=cloudtrail (%s) | count" % seventeen)
    sixteen = " or ".join(
        ["sourceIPAddress in {{ _index=okta | stats count() by client.ipAddress }}"] * 16)
    parse("_index=cloudtrail (%s) | count" % sixteen)


def test_docs_query_claim_head_before_sort_sorts_the_newest_rows():
    """pipeline.md: "`head 5 | sort -bytes` sorts the first five rows, which for events
    are the newest five." """
    newest = data.run("_index=cloudtrail | sort -_time | head 5 | table _time").rows
    result = data.run("_index=cloudtrail | head 5 | sort _time | table _time").rows
    assert result == sorted(newest)
    assert len(result) == 5


def many_groups() -> Any:
    """10,050 values of `n` and 1,500 of `half`: more groups than the engine returns."""
    from trailgrep.engine.fake import FakeEngine
    engine = FakeEngine()
    engine.create_index("many")
    events = [{"_time": "2026-12-20T09:00:00.000Z", "_type": "t", "n": "v%05d" % number,
               "half": "h%04d" % (number % 1500), "k": number % 3}
              for number in range(10050)]
    events.extend([{"_time": "2026-12-20T09:00:01.000Z", "_type": "t", "n": "v10049",
                    "half": "h0001", "k": 1}] * 2)
    engine.add("many", events)
    return engine


def test_docs_query_claim_more_groups_than_the_engine_returns():
    """performance.md, "More groups than the engine returns". When the matching events
    fit the scan limit, `stats` and `timechart` are computed again by the gateway, with
    every group and a note. When they do not, the table holds the 10,000 groups with the
    most events (1,000 with two `by` fields) and says so: `partial`, not `exact`, `more`
    and a note. `top` is right either way; `rare` reads rows."""
    engine = many_groups()
    whole = data.run("_index=many | stats count() by n", engine=engine)
    assert len(whole.rows) == 10050
    assert whole.meta["pushdown"] is False and whole.meta["scanned"] == 10052
    assert whole.meta["partial"] is False and whole.meta["exact"] is True
    assert whole.meta["approximate"] is False
    assert whole.meta["notes"] == ["more than 10,000 groups; aggregated in memory"]
    assert count("_index=many | timechart span=1h count() by n | count", engine) == 10050
    two = data.run("_index=many | stats count() by half, k | count", engine=engine)
    assert two.rows == [[1500]]
    assert two.meta["notes"] == ["more than 1,000 groups; aggregated in memory"]

    def small(text: str) -> Any:
        return data.run(text, engine=engine, max_scan=5000)

    cut = small("_index=many | stats count() by n")
    assert len(cut.rows) == 10000 and ["v10049", 3] in cut.rows, "the largest group is kept"
    meta = cut.meta
    assert meta["pushdown"] is True and meta["scanned"] == 0 and meta["matched"] == 10052
    assert meta["partial"] is True and meta["exact"] is False and meta["more"] is True
    assert meta["approximate"] is True
    assert meta["notes"] == ["A list of groups was cut at 10,000, the largest by count; the "
                             "other groups are missing. Narrow the time range or the filter."]
    assert small("_index=many | stats count() by n | count").rows == [[10000]]
    assert small("_index=many | timechart span=1h count() by n | count").rows == [[10000]]
    nested = small("_index=many | stats count() by half, k | count")
    assert nested.rows == [[1000]] and "cut at 1,000" in nested.meta["notes"][0]

    for run in (data.run("_index=many | top 1 n", engine=engine), small("_index=many | top 1 n")):
        assert run.rows[0][:2] == ["v10049", 3]
        assert run.meta["approximate"] is True and run.meta["partial"] is False
        assert run.meta["pushdown"] is True and run.meta["notes"] == []

    rare = data.run("_index=many | rare 3 n", engine=engine)
    assert rare.meta["pushdown"] is False and rare.meta["scanned"] == 10052
    assert any("cut off a list of groups" in note for note in rare.meta["notes"])
    short = small("_index=many | rare 3 n")
    assert short.meta["partial"] is True and short.meta["scanned"] == 5000
    assert any("Read the newest 5,000 of 10,052 matching events" in note
               for note in short.meta["notes"])

    every = data.run("_index=many | eval x = 1 | stats count() by n | count", engine=engine)
    assert every.rows == [[10050]] and every.meta["pushdown"] is False
    # Aggregates without groups cover every matching event, whatever the scan limit.
    for text, rows in (("_index=many | count", [[10052]]), ("_index=many | stats dc(n)", [[10050]]),
                       ("_index=many | stats max(k), earliest()",
                        [[2, "2026-12-20T09:00:00Z"]])):
        covered = small(text)
        assert covered.rows == rows and covered.meta["partial"] is False, text
        assert covered.meta["pushdown"] is True and covered.meta["scanned"] == 0

    from trailgrep.query import QueryError
    with pytest.raises(QueryError):  # a subquery is never cut: here the set is too big
        data.run("_index=many n in {{ _index=many | stats count() by n }} | count",
                 engine=engine)
    joined = ("_index=many | join type=inner {{ _index=many | stats count() as c by n }} on n "
              "| stats dc(n) as names")
    assert data.run(joined, engine=engine).rows == [[10050]], "a subquery computes every group"
    with pytest.raises(QueryError):  # and fails when that needs more than the scan limit
        small(joined)


# --------------------------------------------------------------------------- the API


def answer(response: Any) -> Any:
    return api.as_json(api.body_text(response))


def test_docs_query_claim_a_request_without_start_searches_everything(tmp_path):
    """saved-and-jobs.md: "A request without `start` searches everything you keep." """
    server = api.Server(str(tmp_path))
    try:
        everything = answer(server.send("POST", "/v1/query",
                                        {"query": "_index=cloudtrail | count"}))
        last_hour = answer(server.send("POST", "/v1/query",
                                       {"query": "_index=cloudtrail | count", "start": "-1h"}))
    finally:
        server.close()
    assert everything["rows"] == [[len(data.INDEXES["cloudtrail"])]]
    assert last_hour["rows"] == [[0]]


def test_docs_query_claim_more_events_than_the_limit_gives_the_newest_and_a_note(tmp_path):
    """saved-and-jobs.md: "When more events match than `limit` allows, you get the newest
    ones, `meta.more` is `true`, `meta.matched` is the number that match, and a note says
    how many are shown." """
    server = api.Server(str(tmp_path))
    try:
        found = answer(server.send("POST", "/v1/query", {
            "query": "_index=cloudtrail eventName=ConsoleLogin", "limit": 1}))
        checked = answer(server.send("POST", "/v1/query", {
            "query": "_index=cloudtrail readOnly=true", "limit": 1}))
        none = answer(server.send("POST", "/v1/query", {
            "query": "_index=cloudtrail eventName=ConsoleLogin", "limit": 0}))
    finally:
        server.close()
    assert [event["_time"] for event in found["events"]] == ["2026-12-20T11:00:05Z"]
    assert found["meta"]["matched"] == 6 and found["meta"]["more"] is True
    assert found["meta"]["notes"] == ["Only the first 1 events are shown; narrow the time "
                                      "range, add a filter or raise `limit`."]
    # A filter the gateway checks: `matched` counts the matching events that were read.
    assert checked["meta"]["exact"] is False and checked["meta"]["more"] is True
    assert checked["meta"]["matched"] == 1
    # `limit` 0 returns no event and still counts.
    assert none["events"] == [] and none["meta"]["matched"] == 6 and none["meta"]["more"] is True


def test_docs_query_claim_a_long_table_is_cut_at_ten_thousand_rows(tmp_path):
    """saved-and-jobs.md: "A longer table is cut at 10,000 rows, `meta.truncated` and
    `meta.more` are `true`, and a note says so. Use a job or an export for more." And
    performance.md: when the engine cut the groups, an export and a job hold the same cut
    table and say that it is cut."""
    server = api.Server(str(tmp_path), engine=many_groups())
    try:
        table = answer(server.send("POST", "/v1/query", {"query": "_index=many | table n"}))
        short = answer(server.send("POST", "/v1/query",
                                   {"query": "_index=many | table n | head 10000"}))
        export = api.body_text(server.send("POST", "/v1/query/export", {
            "query": "_index=many | table n", "format": "csv"}))
        job = answer(server.send("POST", "/v1/query/jobs", {
            "query": "_index=many | table n", "limit": 20000}))
        server.wait(job["job_id"])
        kept = answer(server.send("GET", "/v1/query/jobs/%s?limit=1" % job["job_id"]))

        groups = answer(server.send("POST", "/v1/query",
                                    {"query": "_index=many | stats count() by n"}))
        cut = {"query": "_index=many | stats count() by n", "max_scan": 5000}
        cut_groups = answer(server.send("POST", "/v1/query", cut))
        sent = server.send("POST", "/v1/query/export", dict(cut, format="csv"))
        groups_export = api.body_text(sent)
        groups_job = answer(server.send("POST", "/v1/query/jobs", dict(cut, limit=20000)))
        server.wait(groups_job["job_id"])
        groups_kept = answer(server.send(
            "GET", "/v1/query/jobs/%s?limit=1" % groups_job["job_id"]))
    finally:
        server.close()
    assert len(table["rows"]) == 10000
    assert table["meta"]["truncated"] is True and table["meta"]["more"] is True
    assert any("10052 rows" in note for note in table["meta"]["notes"])
    assert len(short["rows"]) == 10000 and "truncated" not in short["meta"]
    assert short["meta"]["more"] is False
    assert len(api.plain(export).split("\n")) == 1 + 10052, "an export has every row"
    assert kept["status"] == "done" and kept["total_rows"] == 10052, "a job has every row"
    assert kept["more"] is False

    # Every group is computed when the events fit the scan limit; the API still shows 10,000.
    assert len(groups["rows"]) == 10000 and groups["meta"]["truncated"] is True
    assert any("10050 rows" in note for note in groups["meta"]["notes"])
    # Past the scan limit the engine's cut list is what everyone gets, and each says so.
    assert len(cut_groups["rows"]) == 10000 and "truncated" not in cut_groups["meta"]
    assert cut_groups["meta"]["partial"] is True and cut_groups["meta"]["more"] is True
    assert any("cut at 10,000" in note for note in cut_groups["meta"]["notes"])
    assert len(api.plain(groups_export).split("\n")) == 1 + 10000
    headers = dict((name.lower(), value) for name, value in sent.headers)
    assert headers["x-trailgrep-more"] == "true" and "x-trailgrep-note" in headers
    assert groups_kept["total_rows"] == 10000 and groups_kept["more"] is True
    assert groups_kept["result"]["meta"]["partial"] is True


def test_docs_query_claim_who_can_see_and_change_a_saved_query(tmp_path):
    """saved-and-jobs.md: "Only the person who saved a query can change or delete it.
    Someone who may change workspace settings can also change or delete a shared query
    ... To anyone else, a private query does not exist: the answer is 404." """
    server = api.Server(str(tmp_path))
    rights = ["query:run", "dashboards:read", "dashboards:write"]
    try:
        owner = server.person("erin", permissions=rights)
        other = server.person("frank", permissions=rights)
        manager = server.person("gina", permissions=rights + ["settings:write"])
        private = answer(server.send("POST", "/v1/saved-queries",
                                     {"name": "mine", "query": "bob | count"}, owner))
        shared = answer(server.send("POST", "/v1/saved-queries", {
            "name": "ours", "query": "bob | count", "sharing": "workspace"}, owner))
        change = {"name": "changed", "query": "bob | count"}

        def status(method: str, record: Any, who: Any, body: Any = None) -> int:
            return server.send(method, "/v1/saved-queries/%s" % record["id"], body, who).status

        for who in (other, manager):
            assert status("GET", private, who) == 404
            assert status("PUT", private, who, change) == 404
            assert status("DELETE", private, who) == 404
        listed = answer(server.send("GET", "/v1/saved-queries", principal=other))
        assert [item["name"] for item in listed["items"]] == ["ours"]

        assert status("GET", shared, other) == 200
        refused = server.send("PUT", "/v1/saved-queries/%s" % shared["id"], change, other)
        assert refused.status == 403 and answer(refused)["error"]["code"] == "forbidden"
        assert status("DELETE", shared, other) == 403

        assert status("PUT", shared, manager, dict(change, sharing="workspace")) == 200
        assert status("DELETE", shared, manager) == 200
        assert status("PUT", private, owner, change) == 200
        assert status("DELETE", private, owner) == 200
    finally:
        server.close()


def test_docs_query_claim_roles_editors_and_taking_ownership(tmp_path):
    """saved-and-jobs.md, "Who can see and change a saved query": the table of who can do
    what, `shared_with_roles`, `editors`, and `POST .../take-ownership`."""
    server = api.Server(str(tmp_path))
    rights = ["query:run", "dashboards:read", "dashboards:write"]
    try:
        owner = server.person("erin", permissions=rights)
        editor = server.person("frank", permissions=rights)
        viewer = server.person("gary", permissions=rights)
        reader = server.person("hana", permissions=["query:run", "dashboards:read"])
        body = {"name": "shared", "query": "bob | count", "visibility": "roles",
                "shared_with_roles": ["role-gary"], "editors": ["role-frank"]}
        saved = answer(server.send("POST", "/v1/saved-queries", body, owner))
        url = "/v1/saved-queries/%s" % saved["id"]
        assert saved["visibility"] == "roles" and saved["sharing"] == "private"
        assert saved["shared"] is False and saved["is_owner"] is True

        # `roles` needs a role, and the role must exist.
        for wrong in ({"visibility": "roles"},
                      {"visibility": "roles", "shared_with_roles": ["nosuchrole"]}):
            refused = server.send("POST", "/v1/saved-queries",
                                  dict({"name": "x", "query": "bob"}, **wrong), owner)
            assert refused.status == 400
            assert answer(refused)["error"]["code"] == "invalid_resource"

        # An editor sees and changes it, but does not delete it or change its sharing.
        seen = answer(server.send("GET", url, principal=editor))
        assert seen["can_edit"] is True and seen["is_owner"] is False
        change = {"name": "renamed", "query": "bob | count"}
        changed = server.send("PUT", url, change, editor)
        assert changed.status == 200
        assert answer(changed)["editors"] == ["role-frank"], "the sharing stays as it was"
        assert server.send("PUT", url, dict(change, visibility="private"), editor).status == 403
        assert server.send("DELETE", url, principal=editor).status == 403

        # Someone it is shared with sees it; changing it needs ownership.
        seen = answer(server.send("GET", url, principal=viewer))
        assert seen["can_edit"] is False
        assert server.send("PUT", url, change, viewer).status == 403
        # Someone outside the roles, and an administrator, do not see it at all.
        assert server.send("GET", url, principal=reader).status == 404
        assert server.send("GET", url).status == 404

        taken = server.send("POST", url + "/take-ownership", None, viewer)
        assert taken.status == 200 and answer(taken)["owner"] == "gary"
        assert server.send("PUT", url, change, viewer).status == 200
        # The previous owner is not in the roles the query is shared with.
        assert server.send("GET", url, principal=owner).status == 404
        assert server.send("DELETE", url, principal=viewer).status == 200
    finally:
        server.close()


def test_docs_query_claim_history_counts_repeats_and_is_personal(tmp_path):
    """saved-and-jobs.md: "`runs`: How often you ran it in a row. Running the same query
    over the same range again updates the newest entry and does not add one." """
    server = api.Server(str(tmp_path))
    try:
        frank = server.person("frank")
        erin = server.person("erin")
        for _ in range(3):
            server.send("POST", "/v1/query",
                        {"query": "_index=okta | count", "start": "-24h"}, frank)
        server.send("POST", "/v1/query", {"query": "_index=okta | count", "start": "-12h"},
                    frank)
        mine = answer(server.send("GET", "/v1/query/history", principal=frank))
        theirs = answer(server.send("GET", "/v1/query/history", principal=erin))
    finally:
        server.close()
    assert [(item["start"], item["runs"]) for item in mine["items"]] == [("-12h", 1),
                                                                         ("-24h", 3)]
    assert theirs["items"] == []


def test_docs_query_claim_a_job_belongs_to_the_one_who_created_it(tmp_path):
    """saved-and-jobs.md: "A job is yours. It belongs to the user or API key that created
    it. Anyone else gets 404, whatever their role." """
    server = api.Server(str(tmp_path))
    try:
        frank = server.person("frank")
        job = answer(server.send("POST", "/v1/query/jobs",
                                 {"query": "_index=okta | count", "start": "-24h"}, frank))
        server.wait(job["job_id"])
        url = "/v1/query/jobs/%s" % job["job_id"]
        assert server.send("GET", url).status == 404, "an administrator is anyone else"
        assert server.send("DELETE", url).status == 404
        mine = answer(server.send("GET", url, principal=frank))
    finally:
        server.close()
    assert mine["status"] == "done" and mine["result"]["rows"] == [[12]]


# --------------------------------------------------------------------------- the cookbook

COOKBOOK = os.path.join(pages.PAGES, "cookbook.md")


def cookbook_sections() -> Dict[str, int]:
    """The number of `trailgrep` blocks under each `##` heading of the cookbook."""
    found = {}  # type: Dict[str, int]
    section = None
    for line in pages.read_lines(COOKBOOK):
        if line.startswith("## "):
            section = line[3:].strip()
        elif line.startswith("```trailgrep") and section is not None:
            found[section] = found.get(section, 0) + 1
    return found


def test_docs_query_cookbook_covers_every_source_and_counts_itself_right():
    """cookbook.md lists its sections with the number of queries in each, and promises
    queries for AWS, identity, SaaS, Kubernetes, network and endpoint logs."""
    found = cookbook_sections()
    for section in ("AWS", "Identity", "SaaS", "Kubernetes", "Network", "Endpoint",
                    "Across sources"):
        assert found.get(section, 0) >= 5, "%s has too few queries" % section
    stated = {}  # type: Dict[str, int]
    for line in pages.read_lines(COOKBOOK):
        match = re.match(r"^\| \[([^\]]+)\]\(#[a-z-]+\) \| (\d+) \|$", line.strip())
        if match:
            stated[match.group(1)] = int(match.group(2))
    assert stated == dict((name, number) for name, number in found.items()
                          if name in stated) and len(stated) == 7
    assert sum(stated.values()) >= 40


def test_docs_query_cookbook_queries_all_find_something():
    """A cookbook query whose result is empty teaches nothing."""
    empty = [block.opened for block, result in pages.examples(COOKBOOK)
             if result is not None and pages.normal(result.text) in ("0 events", "")]
    for block, result in pages.examples(COOKBOOK):
        assert result is not None, "cookbook.md:%d has no result block" % block.opened
        if len(pages.normal(result.text).split("\n")) < 2:
            empty.append(block.opened)
    assert not empty, "cookbook queries with an empty result at lines %s" % empty


# --------------------------------------------------------------------------- surprises


def test_docs_query_claim_a_subquery_that_reaches_the_scan_limit_fails():
    """performance.md: "A subquery never returns a partial result. When a subquery reaches
    the scan limit, the whole query fails with an error." """
    from trailgrep.query import QueryError
    text = ("_index=okta client.ipAddress in {{ _index=cloudtrail | eval x = 1 "
            "| stats count() by sourceIPAddress }} | count")
    assert data.run(text).rows == [[7]]
    with pytest.raises(QueryError):
        data.run(text, max_scan=5)


def test_docs_query_behaviours_that_give_no_error_are_as_the_pages_say():
    """The quiet behaviours the pages warn about, each as a one-line reproduction. A
    change in any of them means a page is out of date."""
    def rows(text: str, **options: Any) -> Any:
        return data.run(text, **options).rows

    # lookups.md: a bare table name after `in` is three words, not a table.
    assert rows("_index=cloudtrail sourceIPAddress in threat_ips | count") == [[0]]
    assert rows('_index=cloudtrail sourceIPAddress in lookuptable("threat_ips") | count') \
        == [[10]]
    # joins.md: `$name` is a `let` value in a filter term and in an expression; in quotes
    # it is text; without a `let` it is refused.
    from trailgrep.query import QueryError
    assert rows('let who = "bob"; _index=cloudtrail userIdentity.userName=$who | count') \
        == [[8]]
    assert rows('let who = "bob"; _index=cloudtrail | where userIdentity.userName = $who '
                '| count') == [[8]]
    assert rows('let who = "bob"; _index=cloudtrail userIdentity.userName="$who" | count') \
        == [[0]]
    with pytest.raises(QueryError):
        rows("_index=cloudtrail userIdentity.userName=$who | count")
    # joins.md: a subquery that returns events matches nothing with `in`.
    assert rows("_index=okta client.ipAddress in {{ _index=cloudtrail "
                "responseElements.ConsoleLogin=Failure }} | count") == [[0]]
    assert rows("_index=okta client.ipAddress in {{ _index=cloudtrail "
                "responseElements.ConsoleLogin=Failure | stats count() by sourceIPAddress }} "
                "| count") == [[5]]
    # indexes.md: a pattern that matches no index searches nothing and a note says so;
    # every event carries `_index`, which a stage can use and a search term cannot see.
    nothing = data.run("_index=no* | count")
    assert nothing.rows == [[0]] and nothing.meta["indexes"] == []
    assert nothing.meta["engine_queries"] == 0
    assert len(nothing.meta["notes"]) == 1 and "nothing was searched" in nothing.meta["notes"][0]
    # joins.md and lookups.md: an empty set matches no event and is not an error.
    empty = "sourceIPAddress in {{ _index=okta nosuchword | fields client.ipAddress }}"
    assert rows("_index=cloudtrail %s | count" % empty) == [[0]]
    assert rows("_index=cloudtrail not %s | count" % empty) == [[19]]
    assert rows('_index=cloudtrail sourceIPAddress in lookuptable("cloud_ip_ranges") | count') \
        == [[0]]
    assert rows("_index=okta _index=github | stats count() by _index") \
        == [["github", 8], ["okta", 12]]
    assert rows("**=okta | count") == [[0]] and rows("*=okta | count") == [[0]]
    # fields.md: a network in quotes is text; without quotes it is a network test.
    assert rows('_index=cloudtrail **.cidrIp="0.0.0.0/0" | count') == [[1]]
    assert rows("_index=cloudtrail **.cidrIp=0.0.0.0/0 | count") == [[0]]
    assert rows('_index=cloudtrail sourceIPAddress="203.0.113.0/24" | count') == [[0]]
    assert rows("_index=cloudtrail sourceIPAddress=203.0.113.0/24 | count") == [[11]]
    # boolean.md: `-` and `!` before a term mean `not`; inside a word they do not.
    assert rows("_index=cloudtrail -bob | count") == rows("_index=cloudtrail not bob | count")
    assert rows("_index=cloudtrail !bob | count") == rows("_index=cloudtrail not bob | count")
    assert rows("_index=cloudtrail aws-cli | count") == [[4]]
    assert rows("_index=cloudtrail bob!StopLogging | count") == [[0]]
    assert rows('_index=cloudtrail "-bob" | count') == rows("_index=cloudtrail bob | count")
    with pytest.raises(QueryError):
        rows("_index=cloudtrail bob - StopLogging | count")
    # search.md: a pasted command-line option is a `not` unless quoted or after a field.
    assert rows("_index=endpoint -WindowStyle | count") == [[5]]
    assert rows('_index=endpoint "-WindowStyle" | count') == [[1]]
    assert rows("_index=endpoint CommandLine:-WindowStyle | count") == [[1]]
    with pytest.raises(QueryError):
        rows("_index=cloudtrail | where !errorCode:* | count")
    # time.md: `_time` takes a full RFC 3339 time and nothing else. `=`, `!=` and `in`
    # compare moments: any way of writing the same moment matches.
    for value in ("-1h", "now", "2026-12-20", "1797757200"):
        with pytest.raises(QueryError):
            rows("_index=cloudtrail _time>%s | count" % value)
    assert rows("_index=cloudtrail _time>=2026-12-20T09:00:00Z | count") == [[16]]
    assert rows("_index=cloudtrail _time>=2026-12-20T09:00:00.000Z | count") == [[16]]
    assert rows("_index=cloudtrail _time=2026-12-20T09:07:45Z | count") == [[1]]
    for same in ("2026-12-20T09:07:45.000Z", "2026-12-20T10:07:45+01:00",
                 '"2026-12-20T09:07:45.000000Z"', "2026-12-20T10:07:45.000+01:00"):
        assert rows("_index=cloudtrail _time=%s | count" % same) == [[1]], same
        assert rows("_index=cloudtrail _time!=%s | count" % same) == [[18]], same
    assert rows("_index=cloudtrail _time in (2026-12-20T09:07:45.000Z, "
                "2026-12-20T10:10:00+00:00) | count") == [[2]]
    one = data.run("_index=cloudtrail _time=2026-12-20T09:07:45.000Z | count").meta
    assert one["exact"] is False and one["scanned"] == 1, "the engine returns that second"
    assert data.run("_index=cloudtrail _time!=2026-12-20T09:07:45Z | count").meta["scanned"] == 19
    # ... and so do `where` and `eval`; a time without a zone is text.
    for same in ("2026-12-20T09:07:45.000Z", "2026-12-20T10:07:45+01:00"):
        assert rows('_index=cloudtrail | where _time = "%s" | count' % same) == [[1]], same
        assert rows('_index=cloudtrail | where _time != "%s" | count' % same) == [[18]], same
    assert rows('_index=cloudtrail | where in(_time, "2026-12-20T09:07:45.000Z", '
                '"2026-12-20T10:10:00+00:00") | count') == [[2]]
    assert rows('_index=cloudtrail | where _time >= "2026-12-20T12:45:00+01:00" | count') \
        == [[2]]
    assert rows('_index=cloudtrail | where _time = "2026-12-20T09:07:45" | count') == [[0]]
    assert rows("_index=cloudtrail _time>=2026-12-20T09:07:45.000Z "
                "_time<2026-12-20T09:07:46.000Z | count") == [[1]]
    # time.md: every time in a result has one form, without a fraction for a whole second:
    # an event's `_time`, `earliest()`, `min(_time)`, `time_bucket` and `timechart`.
    assert data.run("_index=cloudtrail eventName=StopLogging").events[0]["_time"] \
        == "2026-12-20T09:07:45Z"
    assert rows("_index=cloudtrail eventName=StopLogging | stats earliest() as a, "
                "min(_time) as b") == [["2026-12-20T09:07:45Z", "2026-12-20T09:07:45Z"]]
    assert rows("_index=cloudtrail eventName=StopLogging | eval x = 1 | stats earliest() "
                "as a, min(_time) as b") == [["2026-12-20T09:07:45Z", "2026-12-20T09:07:45Z"]]
    assert rows("_index=cloudtrail eventName=StopLogging | timechart span=1h count()") \
        == [["2026-12-20T09:00:00Z", 1]]
    assert rows("_index=cloudtrail eventName=StopLogging | eval x = 1 | timechart span=1h "
                "count()") == [["2026-12-20T09:00:00Z", 1]]
    assert rows('_index=cloudtrail eventName=StopLogging | eval b = time_bucket(_time, "1h") '
                "| table b") == [["2026-12-20T09:00:00Z"]]
    # errors.md: a bare word in `where` is a column; a wrong lookup key adds nothing.
    assert rows("_index=cloudtrail | where eventName = ConsoleLogin | count") == [[0]]
    assert rows("_index=cloudtrail eventName=StopLogging | lookup employees nosuchkey as "
                "userIdentity.userName | table userIdentity.userName, team") \
        == [["bob", None]]
    # performance.md: a partial result is never exact, says `more` and has a note.
    partial = data.run("_index=cloudtrail | eval x = 1 | stats count()", max_scan=10)
    assert partial.rows == [[10]] and partial.meta["partial"] is True
    assert partial.meta["exact"] is False and partial.meta["more"] is True
    assert partial.meta["matched"] == 19 and partial.meta["scanned"] == 10
    assert partial.meta["notes"] == [
        "Read the newest 10 of 19 matching events (the scan limit is 10); the result covers "
        "those only. Narrow the time range or the filter."]
    # aggregations.md: a percentile the engine computes is rounded to four digits; the
    # gateway computes the exact one.
    rounded = data.run("_index=network _type=aws:vpcflow | stats p90(bytes) as p90")
    assert rounded.meta["pushdown"] is True and rounded.rows == [[2378000]]
    assert rounded.meta["approximate"] is True
    exact = data.run("_index=network _type=aws:vpcflow | eval x = 1 | stats p90(bytes) as p90")
    assert exact.meta["pushdown"] is False and exact.meta["approximate"] is False
    assert [[round(value, 3) for value in row] for row in exact.rows] == [[2377600]]


# --------------------------------------------------------------------------- the second round


def test_docs_query_claim_field_wildcard_patterns():
    """fields.md, the table under "Field wildcards": what `*`, `**` and `**.` match."""
    def number(term: str) -> int:
        return count("_index=cloudtrail %s | count" % term)

    assert number("requestParameters.*=svc-backup") == 2
    assert number("requestParameters.**=svc-backup") == 2
    assert number("requestParameters.*.Principal=*") == 0
    assert number("requestParameters.**.Principal=*") == 1
    assert number("*Name=ConsoleLogin") == 6 and number("*Name=bob") == 0
    assert number("**Name=bob") == 8
    assert number("**.eventName=ConsoleLogin") == 6, "`**.` also stands for no segment"
    assert number("*.eventName=ConsoleLogin") == 0
    assert number("**.userName=bob") == number("*.userName=bob") == 8
    assert number("userIdentity.**.userName=bob") == 8
    assert number("userIdentity.**.userName=deploy") == 4
    # An object field exists when something below it has a value.
    assert number("requestParameters=*") == number("requestParameters:*") == 11
    assert number("not requestParameters=*") == 8
    assert number("requestParameters.*=*") == 11


def wide_engine(profile: Any, distinct: int) -> Any:
    """One index whose `host` and `ip` fields hold `distinct` different text values, and
    ten fields `f0`..`f9` with three values each."""
    from trailgrep.engine.fake import FakeEngine
    engine = FakeEngine()
    engine.create_index("many", profile=profile)
    events = []
    for number in range(distinct):
        event = {"_time": "2026-12-20T09:00:00.000Z", "_type": "t",
                 "host": "web-%04d.example.com" % number, "flag": number % 2 == 0,
                 "ip": "10.%d.%d.%d" % (number % 7, number // 250, number % 250)}
        for field in range(10):
            event["f%d" % field] = "x%d-end" % (number % 3)
        events.append(event)
    engine.add("many", events)
    return engine


def by_engine(text: str, engine: Any) -> bool:
    result = data.run("_index=many %s | count" % text, engine=engine)
    assert result.meta["pushdown"] == result.meta["exact"]
    return result.meta["pushdown"]


def test_docs_query_claim_terms_answered_through_the_values_of_a_field():
    """performance.md, "Terms answered through the values of a field": the conditions,
    one by one, and what the profile table says about its rows marked `*`."""
    for profile in ("full", "lean", "compact"):
        few, many = wide_engine(profile, 1000), wide_engine(profile, 1001)
        word_needs_values = profile != "full"
        # At most 1,000 different values to test. A wildcard pattern without a run of three
        # letters or digits is tested against the values of every event that has the field.
        for term in ("host=*07*", "host=a*b", "ip=10.0.0.0/8", "not ip=10.0.0.0/8"):
            assert by_engine(term, few) is True, (profile, term)
            assert by_engine(term, many) is False, (profile, term)
        # A pattern with such a run, or with a whole word, is narrowed first: only the
        # values of the events that hold a word with the run are tested.
        for term in ("host=*007*", "not host=*007*", "ip=*.3.*"):
            assert by_engine(term, many) is True, (profile, term)
        # A run behind a leading `*` costs the engine a walk over every word it knows. When
        # the pattern also has a whole word or the start of one, the gateway first counts
        # the candidates without that run. Up to 2,000 of them, it leaves the run out and
        # checks the candidates: here every host holds `example` and `com` and starts with
        # `web`, so 1,001 candidates hold 1,001 values and are read. With more than 2,000
        # the run is searched as well, and the one candidate is answered by the engine.
        big = wide_engine(profile, 2500)
        for term in ("host=*0007.example.com", "host=web?0007.example.com"):
            assert by_engine(term, few) is True, (profile, term)
            assert by_engine(term, many) is False, (profile, term)
            assert by_engine(term, big) is True, (profile, term)
            read = data.run("_index=many %s | count" % term, engine=many)
            assert read.rows == [[1]] and read.meta["partial"] is False and read.meta["scanned"] == 1001
        for term in ("host:example", "host:exam*", "not host:example"):
            assert by_engine(term, few) is True, (profile, term)
            assert by_engine(term, many) is (not word_needs_values), (profile, term)
        # Only the values among the events that could match are counted.
        assert by_engine("ip=10.1.0.0/16", many) is True
        assert by_engine("host:web-0007", many) is True
        # Direct forms do not depend on the number of values.
        for term in ("host=web-00*", "host>=web-0500", "host=web-0001.example.com"):
            assert by_engine(term, many) is True, (profile, term)
        # At most 64 values or runs of neighbors may pass.
        assert by_engine("host=web-*7.example.com", few) is False, "100 separate values"
        assert by_engine("host=web-0*.example.com", few) is True, "one run of 1,000"
        # A field that holds true and false is never answered that way.
        assert by_engine("flag=t*", few) is False and by_engine("flag=true", few) is False
        assert by_engine("flag=t*e", few) is False
        # A wildcard that is not at the end reads rows on a field of numbers.
        numbers = data.run("_index=network dstport=*43 | count",
                           engine=data.build_engine(profile))
        assert numbers.rows == [[2]] and numbers.meta["pushdown"] is False
        # `=true` is answered directly on a field that holds text only.
        text_only = data.run("_index=cloudtrail eventName=true | count",
                             engine=data.build_engine(profile))
        assert text_only.meta["pushdown"] is True
        # At most 8 lists of values in one query.
        small = wide_engine(profile, 30)
        eight = " ".join("f%d=*end" % field for field in range(8))
        assert by_engine(eight, small) is True
        assert by_engine(eight + " f8=*end", small) is False


def test_docs_query_claim_a_wildcard_pattern_is_narrowed_before_rows_are_read():
    """performance.md, "Wildcards that are not at the end of the value": the engine returns
    the events that hold a word with a run of three or more letters and digits (whole
    words and starts of words, and the longest run behind a leading `*` when there is
    nothing else or when more than 2,000 events are candidates without it); the gateway
    tests their values, or reads those events when they hold more than 1,000 values; a
    pattern without such a run reads every event that has the field."""
    events = [{"_time": "2026-12-20T09:00:00.000Z", "_type": "t", "n": number,
               "path": "/api/login/%04d" % number, "user": "svc-backup-%04d" % number}
              for number in range(1200)]
    events += [{"_time": "2026-12-20T09:00:01.000Z", "_type": "t", "n": number,
                "path": "/static/img/%04d" % number, "user": "admin-%04d" % number}
               for number in range(1300)]
    for profile in ("full", "lean", "compact"):
        engine = small_engine(events, profile)

        def run(text: str, **options: Any) -> Any:
            return data.run("_index=notes " + text, engine=engine, **options)

        where = "the tokens of path" if profile == "full" else "_all"
        note = ("a glob over the whole value: the candidates for path=%s are narrowed "
                "through " + where + " (%s) and then checked row by row")
        # 1,200 candidates with 1,200 values: read and checked, not exact, complete.
        for pattern, asked, matches in (("*login*", "*login*", 1200), ("*log*", "*log*", 1200),
                                        ("*login/00*", "*login", 100)):
            found = run("path=%s | count" % pattern)
            assert found.rows == [[matches]], (profile, pattern)
            assert found.meta["exact"] is False and found.meta["pushdown"] is False
            assert found.meta["partial"] is False
            assert found.meta["scanned"] == 1200, "only the candidates are read"
            assert found.meta["notes"] == [note % (pattern, asked)], (profile, pattern)
        several = run("user=*svc-backup* | count")
        assert several.rows == [[1200]] and several.meta["scanned"] == 1200
        assert several.meta["notes"] == [
            "a glob over the whole value: the candidates for user=*svc-backup* are narrowed "
            "through %s (backup*) and then checked row by row"
            % ("the tokens of user" if profile == "full" else "_all"),
            "1,200 events are candidates without *svc: few enough to check row by row, so the "
            "engine does not search for it"]
        # The scan limit applies to the candidates.
        cut = run("path=*login* | count", max_scan=500)
        assert cut.rows == [[500]] and cut.meta["partial"] is True
        assert "Read the newest 500 of the 1,200 events" in cut.meta["notes"][1]
        # Few values among the candidates: no event is read. `?` lets a word go on.
        for text, matches in (("path=*login/0001 | count", 1), ("path=/api/log?n/0001 | count", 1),
                              ("path=*login/000* | count", 10)):
            found = run(text)
            assert found.rows == [[matches]], (profile, text)
            assert found.meta["exact"] is True and found.meta["pushdown"] is True
            assert found.meta["scanned"] == 0 and found.meta["notes"] == []
        # A `stats` by the field is computed by the engine however many values there are.
        grouped = run("path=*login* | stats count() by path | count")
        assert grouped.rows == [[1200]] and grouped.meta["pushdown"] is True
        # No run of three letters or digits, or a field of numbers: every event is read.
        for text, matches in (("path=*lo* | count", 1200), ("n=*99 | count", 25)):
            found = run(text)
            assert found.rows == [[matches]] and found.meta["scanned"] == 2500, (profile, text)
            assert found.meta["notes"] == ["a glob over the whole value is checked after "
                                           "the engine"]

    # The examples of the page, on the example data.
    for profile in ("full", "lean", "compact"):
        docs = data.build_engine(profile)
        for text, matches in (("eventName=*AccessKey*", 1),
                              ("userIdentity.userName=*svc-backup*", 2)):
            found = data.run("_index=cloudtrail %s | count" % text, engine=docs)
            assert found.rows == [[matches]] and found.meta["exact"] is True, (profile, text)
            assert found.meta["scanned"] == 0


def test_docs_query_claim_index_is_a_column_that_the_gateway_groups_by():
    """indexes.md, "`_index` in the result": stages can use `_index`; grouping by it is one
    aggregation per index and reads no event (`top` on it reads them); a built-in index
    shows without its underscore; search terms do not see it."""
    grouped = data.run("bob | stats count() as events by _index")
    assert grouped.rows == [["cloudtrail", 8], ["endpoint", 3], ["github", 3], ["k8s", 4],
                            ["okta", 5]]
    assert grouped.meta["pushdown"] is True and grouped.meta["scanned"] == 0
    assert any("one aggregation per index" in note for note in grouped.meta["notes"])
    charted = data.run("bob | timechart span=1d count() as events by _index")
    assert charted.meta["pushdown"] is True and charted.meta["scanned"] == 0
    assert sorted(row[1:] for row in charted.rows) == sorted(grouped.rows)
    top = data.run("bob | top 2 _index")
    assert top.meta["pushdown"] is False and top.meta["scanned"] == 23
    by_type = data.run("bob | stats count() as events by _type")
    assert by_type.meta["pushdown"] is True and by_type.meta["scanned"] == 0
    assert data.run("_index=(okta _audit) | stats count() as events by _index").rows \
        == [["audit", 12], ["okta", 12]]
    assert count('_index=(okta github) | where _index = "okta" | count') == 12
    assert count("_index=okta **=okta | count") == 0
    from trailgrep.query import QueryError
    for wrong in ("_index!=okta | count", "_index in (okta, github) | count",
                  "not _index=okta | count", "_index=okta or _index=github | count"):
        with pytest.raises(QueryError):
            data.run(wrong)


def test_docs_query_claim_meta_says_when_more_events_match(tmp_path):
    """performance.md and saved-and-jobs.md: `meta.more` is true when matching events are
    not in the result; for a table only when it is partial or cut; `meta.indexes` names
    the indexes searched; `meta.engine_queries` counts the requests to the engine; a
    `limit` above 10,000 is brought down to 10,000 and a note says so."""
    server = api.Server(str(tmp_path), engine=many_groups())
    try:
        def meta(body: Dict[str, Any]) -> Dict[str, Any]:
            return answer(server.send("POST", "/v1/query", body))["meta"]

        cut = meta({"query": "_index=many", "limit": 5})
        assert cut["more"] is True and cut["matched"] == 10052 and cut["scanned"] == 5
        assert cut["exact"] is True and cut["partial"] is False
        assert cut["indexes"] == ["many"]
        assert cut["notes"] == ["Only the first 5 events are shown; narrow the time range, "
                                "add a filter or raise `limit`."]
        stopped = meta({"query": "_index=many", "limit": 5, "max_scan": 3})
        assert stopped["partial"] is True and stopped["exact"] is False
        assert stopped["more"] is True
        assert stopped["notes"] == ["Read the newest 3 of 10,052 matching events (the scan "
                                    "limit is 3); the result covers those only. Narrow the "
                                    "time range or the filter."]
        whole = meta({"query": "_index=many n=v00001"})
        assert whole["more"] is False and whole["matched"] == 1
        assert meta({"query": "_index=many | head 3", "limit": 100})["more"] is False
        assert meta({"query": "_index=many | sort n", "limit": 5})["more"] is True
        table = meta({"query": "_index=many | stats count()", "limit": 1})
        assert table["more"] is False
        assert isinstance(table["engine_queries"], int) and table["engine_queries"] >= 1
        part = meta({"query": "_index=many | eval x = 1 | stats count()", "max_scan": 10})
        assert part["partial"] is True and part["more"] is True and part["exact"] is False
        most = answer(server.send("POST", "/v1/query", {"query": "_index=many",
                                                        "limit": 10000}))
        assert len(most["events"]) == 10000 and most["meta"]["more"] is True
        over = answer(server.send("POST", "/v1/query", {"query": "_index=many",
                                                        "limit": 10001}))
        assert len(over["events"]) == 10000, "a larger limit is brought down, not refused"
        assert "`limit` was lowered from 10001 to 10000, the most one query may return." \
            in over["meta"]["notes"]
    finally:
        server.close()


# --------------------------------------------------------------------------- the third round


def dated_engine() -> Any:
    """One index whose field `created` holds text in timestamp form, written in several
    ways, and `_time` with and without a fraction of a second."""
    from trailgrep.engine.fake import FakeEngine
    engine = FakeEngine()
    engine.create_index("dates")
    rows = [("zero", "09:00:00.000", "0001-01-01T00:00:00Z"),
            ("offset", "09:00:01.250", "2026-12-20T10:00:00.500+05:30"),
            ("plain", "09:00:02.000", "2026-12-20T10:00:00.000Z"),
            ("far", "09:00:03.000", "9999-12-31T23:59:59Z"),
            ("nozone", "09:00:04.000", "2026-12-20T10:00:00")]
    engine.add("dates", [{"_time": "2026-12-20T%sZ" % clock, "_type": "t", "name": name,
                          "created": created} for name, clock, created in rows])
    return engine


def test_docs_query_claim_timestamps_in_other_fields():
    """time.md, "Event time" and "Timestamps in other fields": the engine keeps a text in
    RFC 3339 form as a moment and hands it back in UTC in its shortest form; `=`, `!=`
    and `in` compare moments, in the filter and in `where`; the gateway checks such terms
    and groups; a year outside 1678-2261 comes back as another time."""
    engine = dated_engine()

    def table(text: str) -> Any:
        return data.run(text, engine=engine)

    shown = dict((row[0], row[1:]) for row in table(
        "_index=dates | table name, _time, created").rows)
    assert shown["plain"] == ["2026-12-20T09:00:02Z", "2026-12-20T10:00:00Z"]
    assert shown["offset"] == ["2026-12-20T09:00:01.25Z", "2026-12-20T04:30:00.5Z"]
    assert shown["nozone"][1] == "2026-12-20T10:00:00", "no zone: kept as text"
    assert shown["zero"][1] == "1754-08-30T22:43:41.128654848Z"
    assert shown["far"][1] == "1816-03-30T05:56:07.066277376Z"

    found = table("_index=dates created=2026-12-20T10:00:00Z | table name")
    assert found.rows == [["plain"]]
    assert found.meta["exact"] is False
    assert any("timestamps" in note for note in found.meta["notes"])
    for same in ('"2026-12-20T10:00:00.000Z"', "2026-12-20T15:30:00+05:30"):
        assert table("_index=dates created=%s | table name" % same).rows == [["plain"]], same
        assert sorted(table("_index=dates created!=%s | table name" % same).rows) \
            == [["far"], ["nozone"], ["offset"], ["zero"]], same
    for same in ("2026-12-20T04:30:00.5Z", "2026-12-20T10:00:00.500+05:30"):
        assert table("_index=dates created=%s | table name" % same).rows == [["offset"]], same
    assert sorted(table("_index=dates created in (2026-12-20T10:00:00.000Z, "
                        "2026-12-20T04:30:00.500Z) | table name").rows) == [["offset"], ["plain"]]
    assert table('_index=dates | where created = "2026-12-20T10:00:00.000Z" '
                 "| table name").rows == [["plain"]]
    # One moment, not one second: the event at 09:00:01.25 is not "09:00:01".
    assert table("_index=dates _time=2026-12-20T09:00:01.250000Z | table name").rows \
        == [["offset"]]
    assert table("_index=dates _time=2026-12-20T09:00:01Z | count").rows == [[0]]
    # A year that does not fit: the filter for the value that was sent finds the event,
    # which shows the other time.
    assert table("_index=dates created=0001-01-01T00:00:00Z | table name").rows == [["zero"]]
    assert table("_index=dates created=9999-12-31T23:59:59Z | table name").rows == [["far"]]

    grouped = table("_index=dates | stats count() by created")
    assert grouped.meta["pushdown"] is False and len(grouped.rows) == 5
    assert any("holds timestamps" in note for note in grouped.meta["notes"])


def test_docs_query_claim_what_the_engine_computes():
    """performance.md, the table under "What the engine computes", and its sentences on
    what the gateway computes and why."""
    def meta(text: str, **options: Any) -> Dict[str, Any]:
        return data.run(text, **options).meta

    engine_side = (
        "_index=cloudtrail | count",
        "_index=cloudtrail | stats count() by eventName",
        "_index=network | stats sum(bytes), avg(bytes), min(bytes), max(bytes), p95(bytes)",
        "_index=network | stats dc(srcaddr)",
        "_index=network | stats count(bytes) by srcaddr",
        "_index=cloudtrail | stats earliest(), latest()",
        "_index=cloudtrail | stats earliest(), latest() by sourceIPAddress",
        "_index=cloudtrail | timechart span=1h count(), earliest(), latest()",
        "_index=cloudtrail | stats min(_time), max(_time), first(_time), last(_time)",
        "_index=cloudtrail | stats max(_time) by eventName",
        "_index=cloudtrail | timechart span=1h max(_time) by eventName",
        "_index=cloudtrail | stats values(eventName) by sourceIPAddress",
        "_index=cloudtrail | stats values(eventName), count()",
        "_index=cloudtrail | timechart span=1h values(eventName)",
    )
    for text in engine_side:
        found = meta(text, max_scan=1)  # the scan limit does not apply to them
        assert found["pushdown"] is True and found["scanned"] == 0, text
        assert found["partial"] is False and found["exact"] is True, text

    reasons = {
        "_index=network _type=nginx:access | stats min(request_uri)": "holds text values",
        "_index=cloudtrail | stats count(eventName)": "values that are not numbers",
        "_index=cloudtrail | stats count(readOnly)": "holds booleans",
        "_index=cloudtrail | stats max(readOnly)": "holds booleans",
        "_index=cloudtrail | stats values(readOnly) by eventName": "values that are not text",
        "_index=network | stats values(dstport) by srcaddr": "values that are not text",
    }
    for text, reason in reasons.items():
        found = meta(text)
        assert found["pushdown"] is False and found["scanned"] > 0, text
        assert any(reason in note for note in found["notes"]), (text, found["notes"])
    for text in ("_index=cloudtrail | stats mode(eventName)",
                 "_index=network | stats stdev(bytes), var(bytes)",
                 "_index=cloudtrail | stats first(eventName), last(eventName)",
                 "_index=cloudtrail | stats sum(len(userAgent))",
                 "_index=cloudtrail | stats count() by eventName, awsRegion, sourceIPAddress"):
        assert meta(text)["pushdown"] is False, text

    # `count(field)` when an event holds a list of numbers in the field.
    from trailgrep.engine.fake import FakeEngine
    lists = FakeEngine()
    lists.create_index("lists")
    lists.add("lists", [{"_time": "2026-12-20T09:00:00.000Z", "_type": "t", "ports": [22, 443]},
                        {"_time": "2026-12-20T09:00:01.000Z", "_type": "t", "ports": 80},
                        {"_time": "2026-12-20T09:00:02.000Z", "_type": "t"}])
    counted = data.run("_index=lists | stats count(ports)", engine=lists)
    assert counted.rows == [[2]] and counted.meta["pushdown"] is False
    assert any("lists of values" in note for note in counted.meta["notes"])

    # `matched` is the engine's count when it answers the filter, also for a scan.
    scanned = meta("_index=cloudtrail | sort eventName | head 3")
    assert scanned["matched"] == 19 and scanned["scanned"] == 19
    assert meta("_index=cloudtrail readOnly=true")["matched"] == 6
    assert meta("_index=cloudtrail")["indexes"] == ["cloudtrail"]


def test_docs_query_claim_request_fields_of_the_api(tmp_path):
    """saved-and-jobs.md, "Run a query": relative times with `w` and `y`, `start` of
    `all`, `index` and `indexes`, a query left out, and a field that is not taken."""
    server = api.Server(str(tmp_path))
    try:
        def send(body: Dict[str, Any], path: str = "/v1/query") -> Any:
            response = server.send("POST", path, body)
            return response.status, answer(response)

        for start in ("-1w", "-2w", "-1y", "all", "ALL"):
            status, found = send({"query": "_index=cloudtrail | count", "start": start})
            assert status == 200 and found["rows"] == [[19]], start
        for body in ({"start": "-1mo"}, {"end": "all"}, {"start": "yesterday"}):
            status, found = send(dict(body, query="_index=cloudtrail | count"))
            assert status == 400 and found["error"]["code"] == "invalid_request", body

        for index in ("cloudtrail", ["cloudtrail"], "cloudtrail,okta", "cloud*"):
            status, found = send({"query": "eventName=ConsoleLogin | count", "index": index})
            assert status == 200 and found["rows"] == [[6]], index
        status, found = send({"query": "bob | count", "indexes": ["cloudtrail", "okta"]})
        assert found["rows"] == [[13]] and found["meta"]["indexes"] == ["cloudtrail", "okta"]
        status, found = send({"query": "_index=cloudtrail bob | count", "index": "okta"})
        assert status == 400 and found["error"]["code"] == "invalid_request"
        assert found["error"]["field"] == "index"
        status, found = send({"query": "bob", "index": "cloudtrail", "indexes": ["okta"]})
        assert status == 400 and found["error"]["code"] == "invalid_request"
        status, found = send({"query": "bob | count", "index": "nosuch"})
        assert status == 400 and found["error"]["code"] == "unknown_index"
        status, found = send({"query": "bob", "index": "nosuch"}, "/v1/query/validate")
        assert status == 400 and found["error"]["code"] == "unknown_index"

        everything = sum(len(data.INDEXES[name]) for name in
                         ("cloudtrail", "okta", "github", "k8s", "network", "endpoint"))
        for body in ({}, {"query": ""}, {"query": "  "}, {"query": "*"}):
            status, found = send(dict(body, limit=1))
            assert status == 200 and found["meta"]["matched"] == everything, body

        accepted = {"/v1/query": ["query", "index", "start", "end", "limit", "max_scan"],
                    "/v1/query/validate": ["query", "index", "start", "end"]}
        for path in ("/v1/query", "/v1/query/validate", "/v1/query/export",
                     "/v1/query/jobs", "/v1/query/histogram", "/v1/query/suggest"):
            status, found = send({"query": "bob", "time_range": "-24h"}, path)
            assert status == 400 and found["error"]["code"] == "invalid_request", path
            assert found["error"]["field"] == "time_range", path
            if path in accepted:
                assert found["error"]["accepted"] == accepted[path]

        # The plan of `validate` is the one the query follows: it knows what fields hold.
        text = "_index=network _type=nginx:access | stats min(request_uri)"
        status, found = send({"query": text}, "/v1/query/validate")
        assert found["plan"]["pushdown"] is False and found["plan"]["plan"] == "rows"
        status, found = send({"query": text})
        assert found["meta"]["pushdown"] is False
    finally:
        server.close()


def test_docs_query_claim_cut_results_say_so_everywhere(tmp_path):
    """saved-and-jobs.md: `query_max_limit` bounds events and table rows alike; an export
    says in its headers whether the file is cut; a job says it in `more`; a histogram
    takes `start` of `all`."""
    small = api.Server(str(tmp_path / "small"), config={"query_max_limit": 10})
    try:
        table = answer(small.send("POST", "/v1/query",
                                  {"query": "_index=cloudtrail | table eventName"}))
        assert len(table["rows"]) == 10 and table["meta"]["truncated"] is True
        assert table["meta"]["more"] is True
        events = answer(small.send("POST", "/v1/query", {"query": "_index=cloudtrail",
                                                         "limit": 50}))
        assert len(events["events"]) == 10 and events["meta"]["more"] is True
        assert "`limit` was lowered from 50 to 10, the most one query may return." \
            in events["meta"]["notes"]
    finally:
        small.close()

    server = api.Server(str(tmp_path / "many"), engine=many_groups())
    try:
        def more(body: Dict[str, Any]) -> Tuple[Any, Any]:
            sent = server.send("POST", "/v1/query/export", dict(body, format="csv"))
            headers = dict((name.lower(), value) for name, value in sent.headers)
            return headers.get("x-trailgrep-more"), headers.get("x-trailgrep-note")

        assert more({"query": "_index=many", "fields": ["n"]}) == ("false", None)
        cut, note = more({"query": "_index=many", "fields": ["n"], "limit": 100})
        assert cut == "true" and "Only the first 100 events are in the file" in note
        # A filter the gateway checks, with more than one page: only the last page tells.
        unknown, note = more({"query": "_index=many not n=*1", "fields": ["n"]})
        assert unknown == "unknown" and "at most 100000 events" in note

        job = answer(server.send("POST", "/v1/query/jobs", {
            "query": "_index=many | table n", "limit": 5}))
        assert job["more"] is False, "false while the job has not finished"
        server.wait(job["job_id"])
        kept = answer(server.send("GET", "/v1/query/jobs/%s" % job["job_id"]))
        assert kept["total_rows"] == 5 and kept["more"] is True
        assert any("Only the first 5 rows are kept" in note
                   for note in kept["result"]["meta"]["notes"])

        chart = answer(server.send("POST", "/v1/query/histogram", {
            "query": "_index=many", "start": "all", "buckets": 2}))
        assert chart["total"] == 10052 and chart["more"] is False
        short = answer(server.send("POST", "/v1/query/histogram", {
            "query": "_index=many | eval x = 1", "start": "all", "buckets": 2}))
        assert short["total"] == 10052, "the chart is of the filter, not of the stages"
    finally:
        server.close()


# --------------------------------------------------------------------------- lists and groups


def test_docs_query_claim_values_lists_from_the_engine():
    """performance.md, "Lists from `values`", and aggregations.md, `values(field)`: the
    engine computes the list of a field that holds text only; a list of more than 100
    values and a value of 255 bytes or more make the result approximate, with a note."""
    names = ["n%03d" % number for number in range(125)]
    events = [{"_time": "2026-12-20T09:00:00.000Z", "_type": "t", "user": "few", "name": "one",
               "num": 1, "flag": True, "when": "2026-12-20T10:00:00Z"}]
    events += [{"_time": "2026-12-20T09:00:01.000Z", "_type": "t", "user": "many", "name": name}
               for name in names]
    events += [{"_time": "2026-12-20T09:00:02.000Z", "_type": "t", "user": "long", "name": name}
               for name in ("L" * 300, "short")]
    cut = ("A group holds more than 100 distinct values in a values() list: the list shows "
           "100 of the most frequent ones, not the smallest as a row scan does.")
    long = ("1 events hold a value of 255 bytes or more in name; the engine lists no value "
            "of that length, so the values() lists do not show it.")
    for profile in ("full", "lean", "compact"):
        engine = small_engine(events, profile)

        def run(text: str) -> Any:
            return data.run("_index=notes " + text, engine=engine)

        few = run("user=few | stats values(name) as v by user")
        assert few.rows == [["few", ["one"]]]
        assert few.meta["pushdown"] is True and few.meta["scanned"] == 0
        assert few.meta["approximate"] is False and few.meta["notes"] == []

        many = run("user=many | stats values(name) as v")
        assert len(many.rows[0][0]) == 100 and set(many.rows[0][0]) <= set(names)
        assert many.meta["pushdown"] is True and many.meta["approximate"] is True
        assert many.meta["notes"] == [cut]
        scan = run("user=many | eval x = 1 | stats values(name) as v")
        assert scan.rows == [[names[:100]]], "the gateway keeps the smallest"
        assert scan.meta["approximate"] is False and scan.meta["notes"] == []

        hidden = run("user=long | stats values(name) as v")
        assert hidden.rows == [[["short"]]]
        assert hidden.meta["pushdown"] is True and hidden.meta["approximate"] is True
        assert hidden.meta["notes"] == [long]
        assert len(run("user=long | eval x = 1 | stats values(name) as v").rows[0][0]) == 2

        for field in ("num", "flag", "when"):
            other = run("| stats values(%s) as v by user" % field)
            assert other.meta["pushdown"] is False and other.meta["scanned"] == len(events)
            assert any("values that are not text" in note for note in other.meta["notes"])


def test_docs_query_claim_a_filter_on_the_by_fields():
    """performance.md, "A filter on the `by` fields": a term that the engine cannot
    answer directly, on a field with more than 1,000 values, reads rows, unless it names
    only the fields the first `stats` groups by. Then the engine aggregates and the
    gateway drops groups. The conditions, one by one, on each profile."""
    for profile in ("full", "lean", "compact"):
        engine = wide_engine(profile, 1001)

        def run(text: str, **options: Any) -> Any:
            return data.run("_index=many " + text, engine=engine, **options)

        def by_engine(text: str) -> bool:
            meta = run(text).meta
            assert meta["pushdown"] == meta["exact"] or not meta["pushdown"], text
            return meta["pushdown"]

        for term, field, groups in (("ip=10.0.0.0/8", "ip", 1001),
                                    ("ip:10.3.*", "ip", 143),
                                    ("host=*7.example.com", "host", 100),
                                    ("not host=*7.example.com", "host", 901),
                                    ("(host=*7.example.com or host=*8.example.com)", "host", 200)):
            if term != "ip:10.3.*":   # a narrow prefix has few values and is answered anyway
                assert by_engine(term + " | count") is False, (profile, term)
            found = run("%s | stats count() by %s" % (term, field))
            meta = found.meta
            assert meta["pushdown"] is True and meta["exact"] is True, (profile, term)
            assert meta["scanned"] == 0 and meta["partial"] is False, (profile, term)
            assert meta["approximate"] is False and meta["matched"] == groups, (profile, term)
            scan = run("%s | eval x = 1 | stats count() by %s" % (term, field))
            assert scan.meta["pushdown"] is False and scan.meta["scanned"] > 0
            assert sorted(found.rows) == sorted(scan.rows) and len(found.rows) == groups

        # The scan limit does not apply, and later stages work on the table.
        small = run("ip=10.0.0.0/8 | stats count() by ip", max_scan=10)
        assert len(small.rows) == 1001 and small.meta["partial"] is False
        assert run("host=*7.example.com | stats count() by host | sort -host | head 1").rows \
            == [["web-0997.example.com", 1]]
        # Other aggregates and a second `by` field are fine; the rest of the filter must be
        # one the engine answers.
        assert by_engine("host=*7.example.com | stats count(), dc(ip) by host") is True
        assert by_engine("host=*7.example.com f0=x1-end | stats count() by host") is True
        assert by_engine("host:example ip=10.3.0.0/16 | stats count() by host, ip") is True
        assert by_engine("host=*7.example.com flag=t* | stats count() by host") is False
        # 1,001 groups are more than the engine returns for two `by` fields.
        assert by_engine("host=*.example.com | stats count() by host, ip") is False
        # A word inside a field: direct on `full`, through the groups on the others.
        assert by_engine("host:example | count") is (profile == "full")
        assert by_engine("host:example | stats count() by host") is True
        # Only `stats`, only terms joined by `and`, only `by` fields, only text.
        for text in ("host=*7.example.com | timechart span=1h count() by host",
                     "host=*7.example.com | top host",
                     "host=*7.example.com | rare host",
                     "(host=*7.example.com or ip=10.3.0.0/16) | stats count() by host",
                     "host=*7.example.com | stats count() by ip",
                     "flag=t* | stats count() by flag"):
            assert by_engine(text) is False, (profile, text)
        # An event with a list in a `by` field: the gateway reads the events, as before.
        engine.add("many", [{"_time": "2026-12-20T09:00:00.000Z", "_type": "t",
                             "host": ["a7.example.com", "b.example.com"], "ip": "10.9.9.9"}])
        listed = run("host=*7.example.com | stats count() by host")
        assert listed.meta["pushdown"] is False and listed.meta["scanned"] > 0
        assert len(listed.rows) == 102, "both values of the list are groups of that event"

    # More groups than the engine returns for one `by` field: the gateway reads the events,
    # or returns a partial table that says so.
    engine = many_groups()
    read = data.run("_index=many n=*9 | stats count() by n", engine=engine)
    assert len(read.rows) == 1005 and read.meta["pushdown"] is False
    assert read.meta["partial"] is False and read.meta["scanned"] == 10052
    cut = data.run("_index=many n=*9 | stats count() by n", engine=engine, max_scan=100)
    assert cut.meta["partial"] is True and cut.meta["exact"] is False
    assert cut.meta["more"] is True and "was cut at 10,000" in cut.meta["notes"][0]

    # The example of the page, on the example data, on each profile.
    for profile in ("full", "lean", "compact"):
        example = data.run("ecs.source.ip:10.* | stats count() by ecs.source.ip",
                           engine=data.build_engine(profile))
        assert example.rows == [["10.0.1.15", 7], ["10.0.2.8", 2]]
        assert example.meta["pushdown"] is True and example.meta["exact"] is True


# --------------------------------------------------------------------------- the plan


def test_docs_query_claim_the_plan_of_validate(tmp_path):
    """performance.md, "See the plan without running the query", and saved-and-jobs.md,
    "Check a query without running it": the plan is the one the query follows."""
    server = api.Server(str(tmp_path / "docs"))
    try:
        def plan(text: str, principal: Any = None) -> Any:
            response = server.send("POST", "/v1/query/validate",
                                   {"query": text, "start": "-24h"}, principal)
            return response.status, answer(response)

        cases = {
            "_index=cloudtrail eventName=ConsoleLogin": ("events", "events", True),
            "_index=cloudtrail | head 5": ("events", "events", True),
            "_index=cloudtrail | stats count() by eventName": ("table", "engine", True),
            "_index=cloudtrail | stats values(eventName) by sourceIPAddress":
                ("table", "engine", True),
            "ecs.source.ip:10.* | stats count() by ecs.source.ip": ("table", "engine", True),
            "_index=cloudtrail | eval x = 1 | stats count()": ("table", "rows", True),
            "_index=cloudtrail readOnly=true | count": ("table", "rows", False),
            "_index=network _type=nginx:access | stats min(request_uri)": ("table", "rows", True),
            "_index=cloudtrail | stats values(readOnly) by eventName": ("table", "rows", True),
        }
        for text, (returns, how, exact) in cases.items():
            status, found = plan(text)
            assert status == 200 and found["ok"] is True, text
            made = found["plan"]
            assert sorted(made) == ["engine_queries", "exact", "notes", "plan", "profile",
                                    "pushdown", "returns"], text
            assert (made["returns"], made["plan"], made["exact"]) == (returns, how, exact), text
            assert made["pushdown"] is (how == "engine") and made["profile"] == "full", text
            assert isinstance(made["engine_queries"], int), text
            ran = answer(server.send("POST", "/v1/query", {"query": text, "start": "-24h"}))
            meta = ran["meta"]
            assert meta["pushdown"] is made["pushdown"] and meta["exact"] is made["exact"], text
            assert made["notes"] == meta["notes"], text
            assert (meta["scanned"] == 0) is (how == "engine"), text

        # A subquery or `let` would have to run: no plan.
        for text in ("eventName in {{ _index=cloudtrail | stats count() by eventName }} | count",
                     "let names = {{ _index=cloudtrail | stats count() by eventName }}; "
                     "_index=cloudtrail eventName in $names | count"):
            status, found = plan(text)
            made = found["plan"]
            assert status == 200 and made["plan"] is None, text
            assert made["exact"] is None and made["pushdown"] is None, text
            assert any("subquery" in note for note in made["notes"]), text

        # Checked as `POST /v1/query` checks: an index that is not there, or not yours.
        status, found = plan("_index=nosuch | count")
        assert status == 400 and found["error"]["code"] == "unknown_index"
        status, found = plan("_index=cloudtrail | count", server.person("pat", indexes=["okta"]))
        assert status == 403 and found["error"]["code"] == "forbidden"
    finally:
        server.close()

    # More groups than the engine returns shows only when the query runs.
    server = api.Server(str(tmp_path / "many"), engine=many_groups())
    try:
        body = {"query": "_index=many | stats count() by n"}
        found = answer(server.send("POST", "/v1/query/validate", body))
        assert found["plan"]["plan"] == "engine"
        ran = answer(server.send("POST", "/v1/query", dict(body, limit=1)))
        assert ran["meta"]["pushdown"] is False
        assert ran["meta"]["notes"][0] == "more than 10,000 groups; aggregated in memory"
    finally:
        server.close()

    # The function behind it.
    from trailgrep.query import parse
    from trailgrep.query.execute import explain
    found = explain(parse("_index=cloudtrail | stats count() by eventName"),
                    data.build_engine(), data.START, data.END)
    assert sorted(found) == ["engine_queries", "exact", "indexes", "notes", "plan", "pushdown"]
    assert found["plan"] == "engine" and found["indexes"] == ["cloudtrail"]


# --------------------------------------------------------------------------- live tail


class Tailed(object):
    """A server over one empty index `live`, whose clock the test moves, and the calls a
    tail makes. Events are console sign-ins numbered from 1, as `api.login` makes them."""

    def __init__(self, folder: Any) -> None:
        from trailgrep.engine.fake import FakeEngine
        self.engine = FakeEngine()
        self.engine.create_index("live")
        self.server = api.Server(str(folder), engine=self.engine)
        self.start = self.server.clock.now

    def arrive(self, number: int, ingested: float, user: str = "bob", **more: Any) -> None:
        """Event `number` was ingested `ingested` seconds after the start of the test."""
        if "happened" in more:
            more["happened"] = self.start + more["happened"]
        self.engine.add("live", [api.login(number, self.start + ingested, user,
                                           "203.0.113.50", **more)])

    def at(self, seconds: float) -> None:
        self.server.clock.now = self.start + seconds

    def call(self, principal: Any = None, **body: Any) -> Any:
        body.setdefault("query", "_index=live")
        response = self.server.send("POST", "/v1/query/tail", body, principal)
        return response.status, answer(response)

    def poll(self, **body: Any) -> Any:
        status, found = self.call(**body)
        assert status == 200, found
        return found

    @staticmethod
    def ids(found: Any) -> List[int]:
        return [int(item["_id"][-8:]) for item in found["items"]]


def test_docs_query_claim_live_tail_order_cursor_and_late_events(tmp_path):
    """live-tail.md: the newest events first, oldest first; then each new one once, in
    the order of ingest; a late event within `settle_ms` is shown once, a later one is
    counted in `skipped`, a much later one is not noticed, and a search finds them all;
    `more`, `lag_ms`, `limit`."""
    tail = Tailed(tmp_path)
    try:
        for number in range(1, 6):
            tail.arrive(number, number - 100)
        first = tail.poll(limit=3)
        assert sorted(first) == ["items", "lag_ms", "meta", "more", "next", "poll_after_ms",
                                 "reset", "settle_ms", "skipped"]
        assert sorted(first["meta"]) == ["engine_ms", "engine_queries", "exact", "indexes",
                                         "notes", "partial"]
        assert tail.ids(first) == [3, 4, 5], "the newest three, oldest first"
        assert first["more"] is False and first["poll_after_ms"] == 2000
        assert first["settle_ms"] == 40000 and first["lag_ms"] == 95000
        assert first["skipped"] == 0 and first["reset"] is False
        assert first["meta"]["notes"] == [] and first["meta"]["indexes"] == ["live"]
        for key in ("_index", "_id", "_ingest_time", "_time"):
            assert key in first["items"][0]
        assert tail.ids(tail.poll(limit=3, after="latest")) == [3, 4, 5]
        assert len(tail.poll()["items"]) == 5, "50 by default"

        # New events, one of them with an old time of its own: in the order of ingest.
        tail.at(5)
        tail.arrive(6, 1, "carol", happened=-7200)
        tail.arrive(7, 2)
        second = tail.poll(after=first["next"])
        assert tail.ids(second) == [6, 7] and second["lag_ms"] == 3000
        assert second["items"][0]["_time"] == "2026-12-20T22:00:00Z"
        # An event that became searchable after newer ones were shown: once.
        tail.arrive(8, 0)
        third = tail.poll(after=second["next"])
        assert tail.ids(third) == [8]
        fourth = tail.poll(after=third["next"])
        assert fourth["items"] == [] and fourth["lag_ms"] is None and fourth["more"] is False
        # One that took longer than `settle_ms` (40 seconds here): left out and counted.
        tail.at(50)
        fifth = tail.poll(after=fourth["next"])
        assert fifth["items"] == [] and fifth["skipped"] == 0
        tail.arrive(9, 5)
        sixth = tail.poll(after=fifth["next"])
        assert sixth["items"] == [] and sixth["skipped"] == 1
        assert sixth["meta"]["partial"] is True and sixth["meta"]["exact"] is False
        assert sixth["meta"]["notes"] == [
            "1 events became searchable more than 40 seconds after they were ingested. The "
            "tail had moved on, so they are left out; a search finds them."]
        seventh = tail.poll(after=sixth["next"])
        assert seventh["skipped"] == 0 and seventh["meta"]["partial"] is False, "counted once"
        # One that took longer than `settle_ms` plus 60 seconds: not noticed.
        tail.at(200)
        eighth = tail.poll(after=seventh["next"])
        tail.arrive(15, 50)
        ninth = tail.poll(after=eighth["next"])
        assert ninth["items"] == [] and ninth["skipped"] == 0 and ninth["meta"]["notes"] == []
        searched = answer(tail.server.send("POST", "/v1/query", {"query": "_index=live | count"}))
        assert searched["rows"] == [[10]], "a search finds every one of them"

        # More waiting than `limit`: `more`, and a short wait.
        for number in range(10, 15):
            tail.arrive(number, 199)
        cursor, seen = ninth["next"], []
        for expected in (True, True, False):
            found = tail.poll(after=cursor, limit=2)
            assert found["more"] is expected
            assert found["poll_after_ms"] == (250 if expected else 2000)
            seen.extend(tail.ids(found))
            cursor = found["next"]
        assert seen == [10, 11, 12, 13, 14]

        # `start` leaves out events whose own time is older; a cursor belongs to its
        # query and its `start`.
        bounded = tail.poll(start="-1h")
        assert 6 not in tail.ids(bounded) and 7 in tail.ids(bounded)
        for body in ({"after": bounded["next"]},
                     {"after": bounded["next"], "start": "-1h", "query": "_index=live bob"},
                     {"after": "not-a-cursor"}, {"after": 7}):
            status, found = tail.call(**body)
            assert status == 400 and found["error"]["code"] == "invalid_cursor", body
        assert tail.poll(after=bounded["next"], start="-1h")["items"] == []
    finally:
        tail.server.close()

    # `limit`: 500 at most, and a larger number is lowered.
    tail = Tailed(tmp_path / "limit")
    try:
        tail.engine.add("live", [api.login(number, tail.start - 30, "bob", "203.0.113.50")
                                 for number in range(600)])
        assert len(tail.poll(limit=500)["items"]) == 500
        assert len(tail.poll(limit=5000)["items"]) == 500
        status, found = tail.call(limit=0)
        assert status == 400 and found["error"]["code"] == "invalid_request"
    finally:
        tail.server.close()


def test_docs_query_claim_live_tail_when_it_cannot_keep_up(tmp_path):
    """live-tail.md, "When the tail cannot keep up": the table, row by row."""
    tail = Tailed(tmp_path / "reset")
    try:
        for number in range(1, 4):
            tail.arrive(number, -30)
        first = tail.poll()
        tail.at(300)
        assert tail.poll(after=first["next"])["reset"] is False, "300 seconds after the call"
        tail.at(301)
        tail.arrive(4, 300)
        late = tail.poll(after=first["next"])
        assert late["reset"] is True and tail.ids(late) == [1, 2, 3, 4]
        assert late["meta"]["notes"] == [
            "The tail was more than 300 seconds behind, so it starts again at the newest "
            "events. The events in between are not shown here; a search finds them."]
    finally:
        tail.server.close()

    # More than 2,000 matching events in one second.
    tail = Tailed(tmp_path / "busy")
    try:
        tail.arrive(1, -30)
        first = tail.poll(limit=5)
        tail.at(4)
        tail.engine.add("live", [api.login(100 + number, tail.start + 2, "bob", "203.0.113.50")
                                 for number in range(2100)])
        cursor, found = first["next"], None
        for _ in range(8):
            found = tail.poll(after=cursor, limit=5)
            cursor = found["next"]
            if found["skipped"]:
                break
            assert found["more"] is True and found["poll_after_ms"] == 250
            assert any(note.startswith("The tail is behind") for note in found["meta"]["notes"])
            # Too many to check for late events: not exact, and a note.
            assert found["meta"]["exact"] is False and found["meta"]["partial"] is False
            assert any(note.startswith("More than 2000 events match in the last")
                       and "cannot tell whether an event became searchable late" in note
                       for note in found["meta"]["notes"])
        assert len(found["items"]) == 5 and found["skipped"] == 2095
        assert found["meta"]["partial"] is True and found["meta"]["exact"] is False
        assert any(note.startswith("More than 2000 matching events were ingested in one second")
                   and "a search finds them" in note for note in found["meta"]["notes"])
        # On the first call: a sample of the newest, and a note.
        fresh = tail.poll(limit=5)
        assert len(fresh["items"]) == 5 and fresh["skipped"] == 0
        assert any(note.startswith("More than 2000 events were ingested in the last")
                   and "a sample of the newest" in note for note in fresh["meta"]["notes"])
    finally:
        tail.server.close()

    # More than 500 events within the settle interval: the cursor moves on early.
    tail = Tailed(tmp_path / "early")
    try:
        first = tail.poll(limit=500)
        tail.at(4)
        tail.engine.add("live", [api.login(number, tail.start + 2, "bob", "203.0.113.50")
                                 for number in range(700)])
        cursor, shown, notes = first["next"], 0, []
        for _ in range(4):
            found = tail.poll(after=cursor, limit=500)
            cursor = found["next"]
            shown += len(found["items"])
            notes.extend(found["meta"]["notes"])
        assert shown == 700, "nothing is lost when the events are searchable"
        assert any(note.startswith("More than 500 events arrived within the look-back window")
                   and "counted in `skipped`" in note for note in notes)
    finally:
        tail.server.close()


def test_docs_query_claim_live_tail_filter_only_and_who_may_call(tmp_path):
    """live-tail.md: a filter only; the fields of the request; the permission and the data
    scope; the rate limit; the audit log and the history."""
    tail = Tailed(tmp_path)
    try:
        for number in range(1, 4):
            tail.arrive(number, -30 + number, "user%d" % number)
        for text in ("_index=live | count", "_index=live | head 5",
                     "let n = 1; _index=live",
                     "_index=live eventName in {{ _index=live | stats count() by eventName }}"):
            status, found = tail.call(query=text)
            assert status == 400 and found["error"]["code"] == "unsupported_query", text
            assert found["error"]["field"] == "query"
        status, found = tail.call(follow=True)
        assert status == 400 and found["error"]["code"] == "invalid_request"
        assert found["error"]["accepted"] == ["query", "index", "after", "limit", "start"]
        status, found = tail.call(query="_index=nosuch")
        assert status == 400 and found["error"]["code"] == "unknown_index"
        status, found = tail.call(query="_index=live bob", index="live")
        assert status == 400 and found["error"]["code"] == "invalid_request"
        # `index`, a query left out, and GET with the same fields.
        assert len(tail.poll(query="userIdentity.userName=user2", index="live")["items"]) == 1
        status, found = tail.call(query="")
        assert status == 200 and len(found["items"]) == 3
        got = tail.server.send("GET", "/v1/query/tail?index=live&query=user2&limit=5")
        assert got.status == 200 and Tailed.ids(answer(got)) == [2]

        # The permission and the data scope of a search.
        server = tail.server
        status, found = tail.call(server.person("nell", permissions=["dashboards:read"]))
        assert status == 403 and found["error"]["code"] == "forbidden"
        status, found = tail.call(server.person("pat", indexes=["okta"]))
        assert status == 403 and found["error"]["code"] == "forbidden"
        status, found = tail.call(server.person("rex", restriction_filter="user2"))
        assert status == 200 and Tailed.ids(found) == [2]
        mia = server.person("mia", masked_fields=["sourceIPAddress"])
        status, found = tail.call(mia)
        assert status == 200 and "sourceIPAddress" not in found["items"][0]
        status, found = tail.call(mia, query="_index=live sourceIPAddress=203.0.113.50")
        assert status == 403 and found["error"]["code"] == "masked_field"
        status, found = tail.call(server.person("ian", masked_fields=["_ingest_time"]))
        assert status == 403 and found["error"]["code"] == "masked_field"
        assert found["error"]["field"] == "_ingest_time"
    finally:
        tail.server.close()

    # The audit log: one event when a tail starts, then at most one a minute. The history
    # does not list the calls.
    tail = Tailed(tmp_path / "audit")
    try:
        written = []
        real = tail.server.app.audit

        def audit(*args: Any, **kwargs: Any) -> Any:
            if len(args) > 1 and args[1] == "query.tail":
                written.append(kwargs.get("detail") or {})
            return real(*args, **kwargs)

        tail.server.app.audit = audit
        tail.arrive(1, -30)
        cursor = tail.poll()["next"]
        assert len(written) == 1 and written[0]["started"] is True
        assert (written[0]["polls"], written[0]["events"]) == (1, 1)
        for step in range(1, 30):
            tail.at(2 * step)
            cursor = tail.poll(after=cursor)["next"]
        assert len(written) == 1, "58 seconds: nothing more"
        tail.arrive(2, 59)
        tail.at(60)
        cursor = tail.poll(after=cursor)["next"]
        assert len(written) == 2 and written[1]["started"] is False
        assert (written[1]["polls"], written[1]["events"]) == (30, 1)
        history = answer(tail.server.send("GET", "/v1/query/history"))
        assert history["items"] == []

        # The rate limit: 30 calls at once, then five a second.
        tail.at(1000)
        codes = [tail.call(limit=1)[0] for _ in range(31)]
        assert codes == [200] * 30 + [429]
        refused = tail.server.send("POST", "/v1/query/tail", {"query": "_index=live"})
        assert refused.status == 429 and answer(refused)["error"]["code"] == "rate_limited"
        assert dict((name.lower(), value) for name, value in refused.headers)["retry-after"] \
            == "1"
        tail.at(1001)
        codes = [tail.call(limit=1)[0] for _ in range(6)]
        assert codes == [200] * 5 + [429]
    finally:
        tail.server.close()


def test_docs_query_live_tail_command_line_example_prints_what_the_page_shows(tmp_path):
    """live-tail.md, the first example: the command of the `bash` block is run in this
    process on the example data, with the scene the page describes (two sign-ins before
    the start, two more while it runs, then Ctrl-C), and prints the `text` block."""
    import io
    import shlex
    from trailgrep.cli.context import Deps
    from trailgrep.cli.main import main
    from trailgrep.server import App

    path = os.path.join(pages.PAGES, "live-tail.md")
    blocks, _ = pages.scan(pages.read_lines(path))
    at = [number for number, block in enumerate(blocks)
          if block.lang == "bash" and block.text.strip().startswith("trailgrep tail ")][0]
    command, printed = blocks[at].text.strip(), blocks[at + 1]
    assert printed.lang == "text"

    engine = data.build_engine()
    clock = api.Clock(data.NOW)
    scene = api.Server.__new__(api.Server)   # the scene needs a clock and an engine only
    scene.clock = clock
    scene.app = type("Held", (object,), {"engine": engine})()
    api.tail_scene(scene, 0)
    steps = [1]

    def sleep(seconds: float) -> None:
        if not steps:
            raise KeyboardInterrupt()
        api.tail_scene(scene, steps.pop())

    def factory(config: Any, env: Any, log: Any) -> Any:
        return App(config, engine=engine, env=env, clock=clock, log=log,
                   auth_overrides={"password_iterations": 1000})

    deps = Deps(app_factory=factory, engine_factory=lambda url: engine,
                engine_probe=lambda url: (True, "answers"), clock=clock, sleep=sleep)
    out, err = io.StringIO(), io.StringIO()
    code = main(["--data-dir", str(tmp_path / "data")] + shlex.split(command)[1:],
                env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"},
                stdout=out, stderr=err, stdin=io.StringIO(""), deps=deps)
    assert code == 0, err.getvalue()
    assert out.getvalue().strip().split("\n") == printed.text.strip().split("\n")
    assert err.getvalue() == "note: Stopped after 4 events.\n"
