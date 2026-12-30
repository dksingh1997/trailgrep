"""Make `src/` importable without installing the package, and let one run take one part
of the test files.

`--part 2/4` runs the second of four groups of test files. The groups hold about the
same number of bytes of test code, every test file is in exactly one of them, and the
same checkout always gives the same groups. CI runs the unit tests this way, one job a
part, because the whole suite in one job takes longer than a job may run
(.github/workflows/ci.yml). Without the option nothing changes.
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)


def is_test_file(name):
    """Whether pytest reads a file of this name as tests (its default patterns)."""
    return name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py"))


def suite_files(root=HERE):
    """Every test file under `root` as `(path from root with forward slashes, bytes)`."""
    found = []
    for folder, _folders, names in os.walk(root):
        for name in names:
            if is_test_file(name):
                path = os.path.join(folder, name)
                found.append((os.path.relpath(path, root).replace(os.sep, "/"),
                              os.path.getsize(path)))
    return sorted(found)


def split(files, total):
    """`files` (pairs of path and bytes) in `total` groups of about the same weight.

    Folder by folder, because a byte of test code costs very different time from one
    folder to the next (the engine's tests are the slow ones): within a folder the
    largest file first, each to the group that has least of that folder so far, then
    least overall. Equal weights are settled by the path and by the number of the
    group, so the answer depends on nothing but the files. Returns the groups as sorted
    lists of paths."""
    groups = [[] for _ in range(total)]
    overall = [0] * total
    folders = {}
    for path, size in files:
        folders.setdefault(path.split("/")[0] if "/" in path else "", []).append((path, size))
    for folder in sorted(folders):
        local = [0] * total
        for path, size in sorted(folders[folder], key=lambda item: (-item[1], item[0])):
            number = min(range(total), key=lambda group: (local[group], overall[group], group))
            local[number] += size
            overall[number] += size
            groups[number].append(path)
    return [sorted(group) for group in groups]


def read_part(text):
    """`(part, parts)` of `I/N`, both from 1. ValueError says what is wrong."""
    pieces = text.split("/")
    try:
        part, parts = (int(piece) for piece in pieces)
    except ValueError:
        raise ValueError("--part takes I/N, for example 2/4, not %r" % (text,))
    if parts < 1 or not 1 <= part <= parts:
        raise ValueError("--part %s: the part is a number from 1 to %d" % (text, max(parts, 1)))
    return part, parts


def pytest_addoption(parser):
    parser.addoption("--part", default="", metavar="I/N",
                     help="run only part I of N of the test files (the parts hold about "
                          "the same amount of test code; CI runs one job a part)")


def pytest_configure(config):
    text = config.getoption("--part")
    config._trailgrep_part = None
    if not text:
        return
    try:
        part, parts = read_part(text)
    except ValueError as err:
        raise pytest.UsageError(str(err))
    config._trailgrep_part = frozenset(split(suite_files(), parts)[part - 1])


def pytest_ignore_collect(collection_path, config):
    """Leave out the test files of the other parts. Returns None, never False, for a
    file that stays: False would end the question there and undo `--ignore`."""
    keep = getattr(config, "_trailgrep_part", None)
    if keep is None or not is_test_file(collection_path.name):
        return None
    relative = os.path.relpath(str(collection_path), HERE).replace(os.sep, "/")
    if relative.startswith("../") or not collection_path.is_file():
        return None
    return None if relative in keep else True


def pytest_collection_modifyitems(config, items):
    """The same rule for a file named on the command line: pytest collects what it is
    told to by name without asking the hook above."""
    keep = getattr(config, "_trailgrep_part", None)
    if keep is None:
        return
    stay, leave = [], []
    for item in items:
        relative = os.path.relpath(str(item.path), HERE).replace(os.sep, "/")
        other = (not relative.startswith("../") and is_test_file(os.path.basename(relative))
                 and relative not in keep)
        (leave if other else stay).append(item)
    if leave:
        config.hook.pytest_deselected(items=leave)
        items[:] = stay


def pytest_report_header(config):
    keep = getattr(config, "_trailgrep_part", None)
    if keep is None:
        return None
    return "part %s: %d of %d test files" % (config.getoption("--part"), len(keep),
                                             len(suite_files()))
