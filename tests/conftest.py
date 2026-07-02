"""pytest bootstrap: make ``daemon`` + ``fakes`` importable from anywhere.

Loaded automatically by pytest (prepend mode). ``tests/`` itself is inserted so
``from fakes import ...`` resolves without making ``tests`` a package.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent       # repo root  -> daemon/
TESTS = Path(__file__).resolve().parent             # tests/      -> fakes.py
for _p in (ROOT, TESTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import pytest  # noqa: E402

from fakes import make_nsec  # noqa: E402  (validates the path setup)


@pytest.fixture
def nsec() -> str:
    return make_nsec()


@pytest.fixture
def event_loop_policy():
    return asyncio.DefaultEventLoopPolicy()
