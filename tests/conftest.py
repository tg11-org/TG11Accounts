# SPDX-License-Identifier: AGPL-3.0-or-later
"""The limiters are per process, so one test's attempts must not count in the next."""
import pytest


@pytest.fixture(autouse=True)
def _fresh_rate_limits():
    try:
        from tg11 import ratelimit
    except ImportError:
        yield
        return
    ratelimit.reset_all()
    yield
    ratelimit.reset_all()
