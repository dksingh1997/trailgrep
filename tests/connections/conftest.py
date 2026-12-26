"""Fixtures and fakes for tests/connections.

They are written in `connections_conftest.py`, next to this file. Other test folders
have a `conftest.py` too, and in a run over several folders the module name `conftest`
belongs to whichever of them pytest imported last; a worker process started by a test
imports its modules by name as well. So the tests here import their helpers from
`connections_conftest`, a name no other folder has, and this file only hands the
fixtures to pytest.
"""

from connections_cloud_fakes import cloud  # noqa: F401 - the fake of GCS and Azure
from connections_conftest import *  # noqa: F401,F403 - the fixtures, for pytest
