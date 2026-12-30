"""A choice of values can also ask for the records that do not have the field.

Not every stored record has every field: one written by another program or by hand may
lack a field that the records of the product all carry, and the store takes it (the
status of a case is not required, a detection is kept as it is). Where the readers give
such a record a meaning (a case without a status is an open one, a detection that does
not say `suppressed` is not suppressed), a list or a count that chooses by that field
has to find it too. A choice of values left it out, and nothing could be put into the
list to ask for it: `None` among the values compared equal to nothing.

`None` in a list of values now stands for the records without the field.
"""

import pytest

from trailgrep.store import ValidationError

#: A kind whose records the store takes as they are.
KIND = "deliveries"


def _titles(store, filters, kind=KIND, **options):
    return [item.body["title"] for item in store.list(kind, filters, **options)]


def _five(store):
    for title, more in (("open", {"status": "open"}), ("closed", {"status": "closed"}),
                        ("null", {"status": None}), ("absent", {}), ("empty", {"status": ""})):
        store.create(KIND, dict(more, title=title))


def test_none_in_a_list_of_values_finds_the_records_without_the_field(store):
    _five(store)
    assert _titles(store, {"status": ["open", None]}) == ["open", "null", "absent"]
    assert _titles(store, {"status": {"in": ["open", None]}}) == ["open", "null", "absent"]
    assert _titles(store, {"status": (None, "open")}) == ["open", "null", "absent"]
    assert _titles(store, {"status": {"open", None}}) == ["open", "null", "absent"]
    assert store.count(KIND, {"status": ("closed", None)}) == 3
    assert store.count(KIND, {"status": ["open", None], "title": ["open", "absent"]}) == 2
    assert _titles(store, {"status": ["open", None]}, order="desc") == [
        "absent", "null", "open"]


def test_none_alone_in_a_list_is_the_records_without_the_field(store):
    _five(store)
    assert _titles(store, {"status": [None]}) == ["null", "absent"]
    assert _titles(store, {"status": {"in": [None, None]}}) == ["null", "absent"]
    assert _titles(store, {"status": None}) == ["null", "absent"], "as it always was"


def test_a_list_without_none_is_what_it_was(store):
    _five(store)
    assert _titles(store, {"status": ["open"]}) == ["open"]
    assert _titles(store, {"status": ["open", "closed"]}) == ["open", "closed"]
    assert _titles(store, {"status": {"in": ["closed"]}}) == ["closed"]
    assert _titles(store, {"status": ["", "open"]}) == ["open", "empty"]
    assert _titles(store, {"status": []}) == []
    assert _titles(store, {"status": {"in": []}}) == []
    assert _titles(store, {"status": "open"}) == ["open"]
    for bad in ({"status": ["open", ["x"]]}, {"status": {"in": [None, {"a": 1}]}}):
        with pytest.raises(ValidationError):
            store.list(KIND, bad)


def test_a_page_of_such_a_choice_is_followed_to_the_end(store):
    for number in range(9):
        more = {"status": "open"} if number % 3 == 0 else \
            {"status": "closed"} if number % 3 == 1 else {}
        store.create(KIND, dict(more, title="d%d" % number))
    filters = {"status": ["open", None]}
    seen, cursor = [], None
    while True:
        page = store.list(KIND, filters, limit=2, cursor=cursor, order="desc")
        seen += [item.body["title"] for item in page.items]
        cursor = page.next_cursor
        if cursor is None:
            break
    assert seen == ["d8", "d6", "d5", "d3", "d2", "d0"]
    first = store.list(KIND, filters, limit=2, order="desc")
    with pytest.raises(ValidationError):        # the cursor belongs to its choice
        store.list(KIND, {"status": ["open"]}, limit=2, cursor=first.next_cursor, order="desc")


def test_a_tally_and_a_grouped_count_take_the_same_choice(store):
    _five(store)
    tallied = store.count_by(KIND, "status", tallies={"open": {"status": ["open", None]}})
    assert {key: row["open"] for key, row in tallied.items()} == {
        "open": 1, "closed": 0, None: 2, "": 0}
    grouped = store.count_by(KIND, "status", {"status": {"in": ["closed", None]}})
    assert {key: row["count"] for key, row in grouped.items()} == {"closed": 1, None: 2}


def test_false_or_absent_is_what_a_flag_that_was_never_set_means(store):
    for name, more in (("no", {"suppressed": False}), ("yes", {"suppressed": True}),
                       ("absent", {}), ("null", {"suppressed": None})):
        store.create("detections", dict(more, detection_id="d_" + name, title=name),
                     id="d_" + name)
    assert _titles(store, {"suppressed": [False, None]}, "detections") == [
        "no", "absent", "null"]
    assert _titles(store, {"suppressed": False}, "detections") == ["no"]
    assert _titles(store, {"suppressed": True}, "detections") == ["yes"]
