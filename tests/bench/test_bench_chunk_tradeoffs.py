"""Keep the local tuning benchmark honest on a small, generated corpus."""

from argparse import Namespace
from pathlib import Path

import pytest

from bench.harness import chunk_tradeoffs as lab
from trailgrep.engine.chunk import codec


def test_tuning_choices_preserve_answers_and_validate_every_event(dataset, tmp_path, monkeypatch):
    source = Path(dataset["root"])
    prepared = tmp_path / "prepared"
    lab.prepare(source, prepared)
    defaults = (codec._BUNDLE, codec._DEFLATE_WITHIN)
    baseline = None
    for mode in ("default", "fast", "deflate", "tight"):
        index = tmp_path / mode
        args = Namespace(prepared=prepared, index=index, batch=16000, sample=False,
                         bundle=None if mode == "default" else 262144, mode=mode)
        lab.build(args)
        assert (codec._BUNDLE, codec._DEFLATE_WITHIN) == defaults
        config = lab.load(index / "build.json")
        assert config["storage"]["events"] == dataset["manifest"]["totals"]["events"]
        assert config["full_batch"] == {"n": 0}
        with pytest.raises(FileExistsError):
            lab.build(args)
        with monkeypatch.context() as env:
            env.setenv("TRAILGREP_CHUNK_NATIVE", "off")
            lab.verify(args)
        assert lab.load(index / "verified-python.json")["checked"] == config["storage"]["events"]
        output = index / "read.json"
        lab.read(Namespace(index=index, output=output, compare=baseline, rounds=1,
                           clients=2, workers=0))
        assert lab.load(output)["concurrent"]["latency"]["n"] == 6
        baseline = baseline or output


def test_invalid_sample_fails_without_leaving_a_report(dataset, tmp_path):
    source = Path(dataset["root"])
    broken = tmp_path / "broken"
    broken.mkdir()
    lab.dump(broken / "manifest.json", lab.load(source / "manifest.json"))
    with pytest.raises(RuntimeError, match="event count differs"):
        lab.prepare(broken, tmp_path / "prepared")
    assert not (tmp_path / "prepared" / "prepared.json").exists()


def test_writer_keys_checks_the_result_before_reporting_speed(monkeypatch):
    from trailgrep.engine.chunk import native

    if not native.available() or not native.can_hash_ascii():
        pytest.skip("build the current native library")
    result = lab.writer_keys(2, 20)
    assert set(result["median_ms"]) == {"rust", "python"}
    assert result["rows"] == 20 and result["repeats"] == 2 and result["tokens"] > 20
    monkeypatch.setattr(native, "ascii_hashes", lambda leaves: [])
    with pytest.raises(RuntimeError, match="keys differ"):
        lab.writer_keys(2, 20)
