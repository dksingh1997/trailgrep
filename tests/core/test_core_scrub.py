"""The credential scrubber is one function, below every package that writes a log."""

from trailgrep.core import scrub as core_scrub
from trailgrep.engine.chunk import engine as chunk_engine
from trailgrep.server import logs


def test_the_server_and_the_engine_clean_with_the_same_function():
    assert logs.scrub is core_scrub.scrub
    assert chunk_engine.scrub is core_scrub.scrub
    assert logs.HIDDEN == core_scrub.HIDDEN == "[hidden]"


def test_an_error_the_engine_logs_names_no_credential():
    signed = OSError("GET https://bucket.example.com/seg-1?X-Amz-Signature=0123456789abcdef"
                     "&X-Amz-Credential=AKIAEXAMPLE failed, token=tgk_abcdefgh12345678")
    said = chunk_engine._said(signed)
    assert said.startswith("OSError: GET https://bucket.example.com/seg-1")
    assert "0123456789abcdef" not in said and "tgk_abcdefgh12345678" not in said
    assert core_scrub.HIDDEN in said


def test_an_error_that_cannot_be_written_is_named_by_its_kind():
    class Odd(Exception):
        def __str__(self):
            raise RuntimeError("no text")

    assert chunk_engine._said(Odd()) == "Odd"
