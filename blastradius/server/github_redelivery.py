"""Ask GitHub to send again the webhook deliveries that this service never received.

GitHub does not repeat a failed delivery by itself. Its own list of deliveries is
the record of what was tried: every attempt of one delivery carries the same GUID,
which is also the key of `github_deliveries`. A delivery that is sent again enters
through the normal webhook route, so the signature check and the duplicate check
there apply unchanged.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from datetime import datetime

from sqlalchemy import select

from blastradius.server.db import Database
from blastradius.server.github_api import GitHubAPI, GitHubError
from blastradius.server.github_types import HookDelivery
from blastradius.server.models import GitHubDelivery
from blastradius.server.observability import log_event

LOGGER = logging.getLogger(__name__)
INTERVAL_SECONDS = 300
WINDOW_SECONDS = 3 * 3600
MAX_PAGES = 3  # of 100 attempts each, newest first
MAX_PER_ROUND = 10
MAX_REDELIVERIES = 3  # for one delivery, by anyone
# The events that the webhook route stores; it answers every other one without work.
EVENTS = {"installation", "installation_repositories"}
PULL_ACTIONS = {"opened", "synchronize", "reopened", "edited"}


def _delivered(attempt: HookDelivery) -> float | None:
    try:
        return datetime.fromisoformat(attempt.delivered_at.replace("Z", "+00:00")).timestamp()
    except (ValueError, TypeError):
        return None


def _handled(attempt: HookDelivery) -> bool:
    return attempt.event in EVENTS or (
        attempt.event == "pull_request" and attempt.action in PULL_ACTIONS
    )


class MissedDeliveries:
    def __init__(self, db: Database, api_factory: Callable[[], GitHubAPI]):
        self.db, self.api_factory = db, api_factory
        # GUID -> (requests made by this process, time of the last one). GitHub's list
        # shows a new attempt only after it was made, so this bounds the time between.
        self.requested: dict[str, tuple[int, float]] = {}

    def run(self) -> dict[str, int | str]:
        """One round. Never raises; the counts are logged in one line."""
        counts = {"listed": 0, "missed": 0, "requested": 0, "given_up": 0}
        stopped = ""
        try:
            if self._round(counts):
                stopped = "round_limit"
        except GitHubError as error:
            limited = error.rate_limited or error.status == 422  # 422: "endpoint has been spammed"
            stopped = "rate_limited" if limited else error.code
        except Exception as error:
            stopped = type(error).__name__
        log_event(LOGGER, logging.INFO, "github.redelivery_round", stopped=stopped, **counts)
        return {**counts, "stopped": stopped}

    def _round(self, counts: dict[str, int]) -> bool:
        """Whether requests were left for the next round."""
        now = time.time()
        self.requested = {
            guid: made for guid, made in self.requested.items() if made[1] > now - 2 * WINDOW_SECONDS
        }
        attempts: dict[str, list[HookDelivery]] = {}
        with self.api_factory() as api:
            token = api.app_token()
            cursor: str | None = None
            for _page in range(MAX_PAGES):
                page, cursor = api.hook_deliveries(token, cursor)
                recent = [
                    attempt
                    for attempt in page
                    if (_delivered(attempt) or 0) >= now - WINDOW_SECONDS
                ]
                for attempt in recent:
                    attempts.setdefault(attempt.guid, []).append(attempt)
                counts["listed"] += len(recent)
                if cursor is None or len(recent) < len(page):
                    break
            # An old message about the installation would undo what a newer one has set.
            newest: dict[int | None, float] = {}
            for tries in attempts.values():
                if tries[0].event in EVENTS:
                    first = _delivered(tries[-1]) or now
                    for owner in {tries[0].installation_id, None}:
                        newest[owner] = max(newest.get(owner, 0.0), first)
            failed = {
                guid: tries
                for guid, tries in attempts.items()
                if all(not 200 <= attempt.status_code < 400 for attempt in tries)
                and _handled(tries[0])
                # The first attempt must be in view, or older attempts would go uncounted.
                and not tries[-1].redelivery
                and (
                    tries[0].event not in EVENTS
                    or (_delivered(tries[-1]) or 0)
                    >= newest[tries[0].installation_id]
                )
            }
            if failed:
                with self.db.session() as session:
                    stored = set(
                        session.scalars(
                            select(GitHubDelivery.id).where(GitHubDelivery.id.in_(list(failed)))
                        )
                    )
                failed = {guid: tries for guid, tries in failed.items() if guid not in stored}
            counts["missed"] = len(failed)
            waiting: list[tuple[str, int, int]] = []
            for guid, tries in failed.items():
                made = max(
                    sum(attempt.redelivery for attempt in tries),
                    self.requested.get(guid, (0, 0.0))[0],
                )
                if made >= MAX_REDELIVERIES:
                    counts["given_up"] += 1
                else:
                    waiting.append((guid, made, tries[0].id))
            # Oldest first: GitHub's list is newest first, and so is the order of the GUIDs.
            for guid, made, attempt_id in reversed(waiting):
                if counts["requested"] >= MAX_PER_ROUND:
                    return True
                # Counted before the request: an answer that never arrives may still be a send.
                self.requested[guid] = (made + 1, now)
                try:
                    api.redeliver(token, attempt_id)
                except GitHubError as error:
                    if error.status == 404:  # GitHub no longer has this delivery
                        continue
                    raise
                counts["requested"] += 1
        return False
