"""OTLP/JSON: no whole number of more than 309 digits is read, as a JSON number or as
the text OTLP writes 64-bit numbers in. A request has room for millions of digits, and
Python 3.9 reads a million in seconds in which no other thread of the server runs.

No time is measured: the tests look at what the decoder was given and what it made.
"""

import json

import pytest

from trailgrep.core import jsonnumber
from trailgrep.intake import otlp

DIGITS = 100000
LONG = "9" * DIGITS
FINE = {"body": {"stringValue": "fine"}}


def export(*records):
    return json.dumps({"resourceLogs": [{"scopeLogs": [{"logRecords": list(records)}]}]})


def with_number(number):
    """A request whose first record has an attribute that is this JSON number."""
    record = {"body": {"stringValue": "odd"},
              "attributes": [{"key": "n", "value": {"intValue": "@n"}}]}
    return export(record, FINE).replace('"@n"', number).encode("utf-8")


@pytest.mark.parametrize("number", [LONG, "-" + LONG, "7" * 310, "7" * 309])
def test_a_request_with_a_number_no_float_holds_is_refused_with_the_reason(number):
    with pytest.raises(otlp.OtlpError) as caught:
        otlp.decode_json(with_number(number))
    assert caught.value.status == 400
    assert "does not parse: a whole number of" in caught.value.message
    assert "309 digits" in caught.value.message


def test_the_body_goes_to_the_decoder_that_refuses(monkeypatch):
    seen = []
    real = otlp.jsondepth.loads

    def loads(data, limit=None, *decode):
        assert not decode       # the usual decoder, which is `strict_loads`
        seen.append(len(data))
        return real(data, limit)

    monkeypatch.setattr(otlp.jsondepth, "loads", loads)
    assert otlp.jsondepth.loads.__name__ == "loads" and real.__defaults__[-1] \
        is jsonnumber.strict_loads
    batch = otlp.decode_json(with_number("12"))
    assert seen and len(batch.events) == 2 and batch.rejected == 0


@pytest.mark.parametrize("text", [LONG, "-" + LONG, " " + "7" * 400 + " ", "9" * 310,
                                  "9" * 400 + "x"])
def test_a_number_written_as_text_is_measured_before_it_is_read(text, monkeypatch):
    refused = []
    real = otlp.digits.whole

    def whole(value):
        try:
            return real(value)
        except ValueError as err:
            refused.append(str(err))
            raise

    monkeypatch.setattr(otlp.digits, "whole", whole)
    record = {"body": {"stringValue": "odd"},
              "attributes": [{"key": "n", "value": {"intValue": text}}]}
    batch = otlp.decode_json(export(record, FINE).encode("utf-8"))
    assert batch.rejected == 1 and len(batch.events) == 1
    assert "intValue is not a whole number in range" in batch.message()
    # Refused for its length, the digits unread: `int()` would have said "invalid
    # literal" of the one that ends in a letter.
    assert len(refused) == 1 and "more than the 309 digits" in refused[0]


@pytest.mark.parametrize("text, value", [("42", 42), (" 42 ", 42), ("-7", -7),
                                         ("9223372036854775807", 9223372036854775807),
                                         ("000000042", 42), ("0" * 400 + "42", 42)])
def test_control_a_64_bit_number_written_as_text_is_read_as_before(text, value):
    record = {"body": {"stringValue": "kept"},
              "attributes": [{"key": "n", "value": {"intValue": text}}]}
    batch = otlp.decode_json(export(record).encode("utf-8"))
    assert batch.rejected == 0 and len(batch.events) == 1
    assert json.dumps(value) in json.dumps(batch.events[0])


@pytest.mark.parametrize("text", ["9223372036854775808", "abc", "1.5", ""])
def test_control_text_that_is_no_64_bit_number_rejects_its_record(text):
    record = {"body": {"stringValue": "odd"},
              "attributes": [{"key": "n", "value": {"intValue": text}}]}
    batch = otlp.decode_json(export(record, FINE).encode("utf-8"))
    assert (batch.rejected, len(batch.events)) == (1, 1)
