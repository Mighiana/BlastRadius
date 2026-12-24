"""Repository listing for the setup page: a short-lived cache, search and paging."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from blastradius.server.github_api import GitHubAPI
from blastradius.server.github_types import ListedRepository

CACHE_SECONDS = 60.0
MIN_REFRESH_SECONDS = 5.0
MAX_CACHED_INSTALLATIONS = 64
HEALTH_SECONDS = 15.0
MAX_CACHED_CHECKS = 1024


@dataclass(frozen=True)
class Listing:
    repositories: tuple[ListedRepository, ...]
    truncated: bool
    fetched_at: float


class RepositoryLists:
    """Lists per installation, kept in memory only and never longer than a minute."""

    def __init__(self, clock: Callable[[], float] = time.time):
        self.clock = clock
        self.lock = threading.Lock()
        self.entries: dict[tuple[str, int], Listing] = {}
        self.checks: dict[str, tuple[float, str]] = {}
        # Counts changes per installation, so a fetch that began before a webhook
        # cannot store its old answer afterwards.
        self.changes: dict[int, int] = {}
        self.fetching: dict[tuple[str, int], threading.Lock] = {}

    def forget(self, installation_id: int) -> None:
        with self.lock:
            if len(self.changes) >= MAX_CACHED_CHECKS:
                self.changes.clear()
                self.entries.clear()
            self.changes[installation_id] = self.changes.get(installation_id, 0) + 1
            for key in [key for key in self.entries if key[1] == installation_id]:
                del self.entries[key]
            self.checks.clear()

    def health(self, connection_id: str, check: Callable[[], str]) -> tuple[str, float]:
        """One live health check per connection in HEALTH_SECONDS, whoever asks."""
        now = self.clock()
        with self.lock:
            known = self.checks.get(connection_id)
        if known and now - known[0] < HEALTH_SECONDS:
            return known[1], known[0]
        state = check()
        with self.lock:
            if len(self.checks) >= MAX_CACHED_CHECKS:
                self.checks.clear()
            self.checks[connection_id] = (now, state)
        return state, now

    def _fresh(self, key: tuple[str, int], refresh: bool) -> Listing | None:
        entry = self.entries.get(key)
        if entry:
            age = self.clock() - entry.fetched_at
            if age < MIN_REFRESH_SECONDS or (not refresh and age < CACHE_SECONDS):
                return entry
        return None

    def get(
        self,
        api_factory: Callable[[], GitHubAPI],
        organization_id: str,
        installation_id: int,
        account_id: int,
        refresh: bool = False,
    ) -> Listing:
        key = (organization_id, installation_id)
        with self.lock:
            entry = self._fresh(key, refresh)
            if entry:
                return entry
            if len(self.fetching) >= MAX_CACHED_CHECKS:
                self.fetching.clear()
            fetching = self.fetching.setdefault(key, threading.Lock())
        # Requests for the same list share one fetch: the others wait and read its result.
        with fetching:
            with self.lock:
                entry = self._fresh(key, refresh)
                if entry:
                    return entry
                change = self.changes.get(installation_id, 0)
            with api_factory() as api:
                token = api.listing_token(installation_id)
                repositories, truncated = api.repositories(token, account_id)
            repositories.sort(key=lambda item: item.full_name.lower())
            entry = Listing(tuple(repositories), truncated, self.clock())
            with self.lock:
                if self.changes.get(installation_id, 0) == change:
                    if len(self.entries) >= MAX_CACHED_INSTALLATIONS:
                        self.entries.clear()
                    self.entries[key] = entry
            return entry


def search(listing: Listing, query: str) -> list[ListedRepository]:
    words = query.lower().split()
    return [
        item
        for item in listing.repositories
        if all(word in item.full_name.lower() for word in words)
    ]
