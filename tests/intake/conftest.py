"""Fixtures for tests/intake.

They are written in `intake_testlib.py`, next to this file: in a run over several test
folders the module name `conftest` belongs to whichever folder pytest imported last, so
the tests here import their helpers from a name no other folder has.
"""

from intake_testlib import *  # noqa: F401,F403 - the fixtures, for pytest
