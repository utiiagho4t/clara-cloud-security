"""Test isolation.

This file exists because the suite passed for the wrong reason for a while.

`test_platform` set CLARA_DATABASE_URL at module import to point at a throwaway
file. That worked when it happened to be imported first. Once another test
module was imported ahead of it, `app.core.config` had already been imported
and `settings` already built, so the variable arrived too late and the tests ran
against whatever `backend/clara.db` a developer happened to have lying around —
including, in one case, a database where four findings had already been
remediated by hand. The tests didn't fail; they quietly tested something else.

pytest imports conftest before any test module, so setting the variable here is
early enough to be the only answer. The rest of this file resets the two pieces
of process-global state a test can leave behind.
"""
from __future__ import annotations

import os
import tempfile

# Must happen before anything imports app.core.config.
_db_fd, _db_path = tempfile.mkstemp(suffix=".db", prefix="clara-test-")
os.close(_db_fd)
os.environ["CLARA_DATABASE_URL"] = f"sqlite:///{_db_path}"

# Never let a stray key on a developer's machine turn a deterministic test into
# a network call.
os.environ["LLM_PROVIDER"] = "none"
# Backup Gemini keys in a developer's .env would change how many calls the
# chat tests expect; blank wins over .env because dotenv doesn't override.
os.environ["GEMINI_API_KEYS"] = ""

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def isolate_global_state():
    """Reset what a test can leave behind for the next one.

    The demo overlay and the orchestrator singleton both live for the lifetime
    of the process, which is right for a server and wrong for a test suite.
    """
    from app import gemini_keys
    from app.connectors import overlay

    overlay.reset()
    gemini_keys.reset()
    yield
    overlay.reset()
    gemini_keys.reset()


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    try:
        os.unlink(_db_path)
    except OSError:
        pass
