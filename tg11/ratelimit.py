# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 TG11
"""Attempt limits, kept in memory.

The service runs one worker, so one dictionary is enough; run more and each
keeps its own count. A restart forgets everything, which errs towards letting
people in.

An attempt is counted *before* the guess is checked. Counting afterwards lets a
burst of parallel requests all pass the check before the first one is recorded.

The address limits are deliberately loose: behind Cloudflare and Apache the
address seen here can be a shared Cloudflare one, and a tight limit on it would
lock out strangers. The account limits do the real work.
"""
from __future__ import annotations

import threading
import time
from typing import Dict, Iterable, List, Tuple

_lock = threading.Lock()
_all: List["Limit"] = []
MAX_KEYS = 20_000


class Limit:
    def __init__(self, attempts: int, seconds: int):
        self.attempts, self.seconds = attempts, seconds
        self._hits: Dict[str, List[float]] = {}
        _all.append(self)

    def _recent(self, key: str, now: float) -> List[float]:
        return [t for t in self._hits.get(key, ()) if now - t < self.seconds]

    def _prune(self, now: float) -> None:
        if len(self._hits) > MAX_KEYS:
            self._hits = {k: v for k in list(self._hits) if (v := self._recent(k, now))}


def take(pairs: Iterable[Tuple[Limit, str]]) -> bool:
    """Count one attempt against every limit, or against none if any is used up."""
    pairs = list(pairs)
    now = time.time()
    with _lock:
        recent = [(limit, key, limit._recent(key, now)) for limit, key in pairs]
        if any(len(hits) >= limit.attempts for limit, _k, hits in recent):
            return False
        for limit, key, hits in recent:
            limit._hits[key] = hits + [now]
            limit._prune(now)
    return True


def give_back(pairs: Iterable[Tuple[Limit, str]]) -> None:
    """The attempt was legitimate, so it does not count."""
    with _lock:
        for limit, key in pairs:
            hits = limit._hits.get(key)
            if hits:
                hits.pop()
            if not hits:
                limit._hits.pop(key, None)


def reset_all() -> None:  # for tests
    with _lock:
        for limit in _all:
            limit._hits.clear()


QUARTER, HOUR, DAY = 900, 3600, 86400

LOGIN_HERE = Limit(10, QUARTER)        # one account from one address
LOGIN_ACCOUNT = Limit(50, QUARTER)     # one account from anywhere
LOGIN_ADDRESS = Limit(300, QUARTER)    # one address, any account
CONFIRM_PASSWORD = Limit(10, QUARTER)  # re-entering it while signed in, or on a mailed link
RESET_MAIL = Limit(3, HOUR)            # per account
ACCOUNT_MAIL = Limit(5, HOUR)          # verification and email-change mail, per account
REGISTER = Limit(60, HOUR)             # per address
SMS_USER = Limit(5, HOUR)
SMS_NUMBER = Limit(3, HOUR)
SMS_TOTAL = Limit(100, DAY)            # each one costs money
SMS_GUESS = Limit(5, 600)
