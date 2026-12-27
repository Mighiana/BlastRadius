"""Short-lived, read-only checks of landed changes."""
from __future__ import annotations

import logging
import math
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from typing import Any
from urllib.parse import urlencode

from fastapi import HTTPException
from pydantic import TypeAdapter, ValidationError

from blastradius.gitsource import reads_other_files_only
from blastradius.graph.topics import ORDER
from blastradius.parser.script_files import differs
from blastradius.server import jobs
from blastradius.server.github_api import GitHubError
from blastradius.server.github_failures import failure_details
from blastradius.server.github_publish import active
from blastradius.server.github_types import Id, Sha
from blastradius.server.observability import log_event
from blastradius.server.results import worker_response

LOGGER = logging.getLogger(__name__)
WAIT_SECONDS = 300
PAGE = 20
SHOWN = 5
REBASED = 30
LOOKED_AT = 15   # merged pull requests, to find five that changed the Terraform of the project
EMPTY: dict[str, Any] = dict(status="none", reason=None, branch=None, root=None, started_at=None,
             finished_at=None, next_allowed_at=None, all_inspected=False, skipped=0, rows=[])
SHA: TypeAdapter[str] = TypeAdapter(Sha)
NUMBER: TypeAdapter[int] = TypeAdapter(Id)


class Unchecked(Exception):
    pass


class Stopped(Exception):
    pass


def recent(api, token, repo):
    merged: dict[int, dict] = {}
    # Descriptions can be long: 20 on a page stay below the size limit for one answer.
    for page in range(1, 6):
        query = urlencode(dict(state="closed", base=repo.default_branch, sort="updated",
                               direction="desc", per_page=PAGE, page=page))
        links: list[str] = []
        pulls = api.request("GET", f"/repos/{repo.full_name}/pulls?{query}", token, links=links)
        if not isinstance(pulls, list) or len(pulls) > PAGE:
            raise GitHubError("github_response_invalid")
        for pull in pulls:
            if not isinstance(pull, dict) or not isinstance(pull.get("merged_at"), str):
                continue
            if not isinstance(pull.get("base"), dict) or pull["base"].get("ref") != repo.default_branch:
                continue
            try:
                number = NUMBER.validate_python(pull.get("number"))
            except ValidationError:
                continue
            merged[number] = pull
        more = any('rel="next"' in link for link in links)
        # GitHub returns UTC ISO timestamps. Updating an old PR can put it on page one.
        newest = sorted(merged.values(), key=lambda p: p["merged_at"], reverse=True)[:LOOKED_AT]
        last = pulls[-1] if pulls and isinstance(pulls[-1], dict) else {}
        if len(newest) == LOOKED_AT and str(last.get("updated_at", "~")) <= newest[-1]["merged_at"]:
            more = False   # everything on later pages was updated, so also merged, earlier than these
        if not more:
            break
    rows = []
    for pull in newest:
        try:
            commit = SHA.validate_python(pull.get("merge_commit_sha"))
        except ValidationError:
            commit = ""  # Keep this row, even when it cannot be checked.
        rows.append(dict(
            number=pull["number"], title=str(pull.get("title", ""))[:200], merged_at=pull["merged_at"],
            url=f"https://github.com/{repo.full_name}/pull/{pull['number']}", commit=commit,
            status="waiting", reason=None, decision=None, headline=None, topics=[], places=[], places_total=0,
        ))
    return rows, not more


def parent(api, token, repo, row):
    prefix = f"/repos/{repo.full_name}"
    sha = row["commit"]
    if not sha:
        raise Unchecked("GitHub did not identify the landed commit.")
    # The Git endpoint has no file list, so a large commit stays a small answer.
    landed = api.request("GET", f"{prefix}/git/commits/{sha}", token)
    if landed.get("sha") != sha or not isinstance(landed.get("parents"), list):
        raise GitHubError("github_response_invalid")
    parents = landed["parents"]
    if not parents:
        raise Unchecked("The landed commit has no parent to compare against.")
    if len(parents) == 1:
        pull = api.request("GET", f"{prefix}/pulls/{row['number']}", token)
        if pull.get("number", row["number"]) != row["number"] or pull.get("merge_commit_sha", sha) != sha:
            raise GitHubError("github_pull_mismatch")
        count = NUMBER.validate_python(pull["commits"])
        if count > 1:
            return before_rebase(api, token, prefix, row, pull, landed, count)
    return SHA.validate_python(parents[0]["sha"])


def before_rebase(api, token, prefix, row, pull, landed, count):
    """The commit before a pull request of `count` commits that landed without a merge commit.

    A squash is one commit, usually with another message. After a rebase the commits of the pull request
    are on the branch one after the other, with their own messages.
    """
    head = SHA.validate_python(pull["head"]["sha"])
    original = api.request("GET", f"{prefix}/git/commits/{head}", token)
    if original.get("sha") != head or not all(isinstance(item["message"], str) for item in (landed, original)):
        raise GitHubError("github_response_invalid")
    if landed["message"] != original["message"]:
        return SHA.validate_python(landed["parents"][0]["sha"])
    unknown = Unchecked("This pull request was rebased, so its full change cannot be identified.")
    if count > REBASED:
        raise unknown
    listed = api.request("GET", f"{prefix}/pulls/{row['number']}/commits?per_page={REBASED}", token)
    messages = [item["commit"]["message"] for item in listed]
    if len(messages) != count:
        raise unknown
    commit = landed
    for message in reversed(messages[:-1]):
        sha = SHA.validate_python(commit["parents"][0]["sha"])
        commit = api.request("GET", f"{prefix}/git/commits/{sha}", token)
        if commit.get("sha") != sha or commit.get("message") != message or len(commit["parents"]) != 1:
            raise unknown
    return SHA.validate_python(commit["parents"][0]["sha"])


def same_terraform(inputs):
    return (inputs.before_files == inputs.after_files and inputs.before_lock == inputs.after_lock
            and inputs.before_diagnostics == inputs.after_diagnostics and not inputs.values_can_differ)


def no_other_file(inputs):
    """No other file differs that Terraform can use. A document counts when the code names one or computes a file name."""
    if inputs.same_files:
        return True
    if not inputs.file_digests_complete:
        return False
    old, new = inputs.before_file_digests, inputs.after_file_digests
    changed = [path for path in old.keys() | new.keys() if differs(old.get(path), new.get(path))]
    return not changed or all(path.endswith(".md") for path in changed) and reads_other_files_only(
        inputs.before_files.values(), [(path, "100644") for path in changed])


def outcome(response):
    result = response["result"]
    places = result.get("places_to_look", [])
    topics = {p["topic"] for p in places}
    return dict(status="checked", decision=result["decision"], headline=result["headline"],
                topics=[topic for topic in ORDER if topic in topics], places_total=len(places),
                places=[{k: p[k] for k in ("address", "text", "topic")} for p in places[:20]])


def reason(code, root, settings):
    message = failure_details(code, root, settings.public_url).split("\n\n", 1)[-1]
    message = re.split(r"(?<=\.)\s+", message, maxsplit=1)[0]
    return re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", message).replace("`", "")


class Replays:
    def __init__(self, service):
        self.service = service
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="replay")
        self.lock = threading.Lock()
        self.records = {}
        self.allowed = {}
        self.running = None

    def forget(self, project):
        with self.lock:
            self.records.pop(project, None)
            if self.running == project:
                self.service.jobs.slots.interrupt.set()

    def expire(self):
        now = time.time()
        with self.lock:
            self.records = {k: r for k, r in self.records.items()
                            if not r["finished_at"] or r["finished_at"] + 3600 > now}
            self.allowed = {k: t for k, t in self.allowed.items() if t > now}

    def record(self, project, org, start=None):
        self.expire()
        with self.lock:
            now = time.time()
            if start is None:
                return dict(self.records.get(project, EMPTY), next_allowed_at=self.allowed.get(org))
            if self.running:
                raise HTTPException(409, "replay_running")
            if org in self.allowed:
                raise HTTPException(429, "replay_too_soon",
                                    headers={"Retry-After": str(math.ceil(self.allowed[org] - now))})
            connection, root, policy = start
            record = dict(EMPTY, status="waiting", root=root, started_at=now, next_allowed_at=now + 3600)
            future = self.executor.submit(self.run, project, connection, policy, deepcopy(record))
            self.service.jobs.track(future)
            self.running = project
            self.allowed[org] = now + 3600
            self.records.pop(project, None)
            if len(self.records) >= 200:
                del self.records[next(iter(self.records))]
            self.records[project] = record
            return record

    def run(self, project, connection, policy, record):
        service = self.service
        slots = service.jobs.slots
        root = record["root"]
        remaining: float = WAIT_SECONDS

        def save(*, check_only=False):
            with self.lock:
                if project not in self.records or service.jobs.draining.is_set():
                    raise Stopped("The replay was cancelled.")
                if not check_only:
                    self.records[project] = deepcopy(record)

        def wait(worker=False):
            nonlocal remaining
            save()
            ready = slots.begin_replay if worker else slots.idle.is_set
            while not ready():
                if remaining <= 0:
                    raise Stopped("Live checks needed the worker for five minutes.")
                waiting = record["status"] == "waiting"
                record["status"] = "waiting"
                save(check_only=waiting)
                started = time.monotonic()
                slots.idle.wait(min(remaining, 0.25))
                remaining -= time.monotonic() - started
            record["status"] = "running"

        def analyze(inputs):
            while True:
                active(service.db, connection)
                wait(worker=True)
                try:   # a live check waits for this part: nothing slow besides the worker, which it interrupts
                    save(check_only=True)
                    raw = jobs.execute(inputs, service.settings, policy, service.db.lease_healthy, slots.interrupt)
                finally:
                    slots.replay_done.set()
                # A live reservation cancels the child. Retry these same snapshots.
                if not slots.interrupt.is_set():
                    response = worker_response(raw)
                    if "error" in response:
                        raise GitHubError(response["error"])
                    return outcome(response)

        try:
            log_event(LOGGER, logging.INFO, "replay.started", project_id=project)
            save(check_only=True)
            link, installation, _ = active(service.db, connection)
            with service.api_factory() as api:
                api.installation(installation.id, installation.account_id)
                token = api.installation_token(installation.id, link.repository_id)
                repo = api.repository(token, link.repository_id, installation.account_id)
                record["branch"] = repo.default_branch
                queue, record["all_inspected"] = recent(api, token, repo)
            blobs: dict[str, str] = {}
            settled: list[dict] = []
            checked = 0
            # A pull request that could not be checked is shown, and does not take the place of an answer.
            while queue and checked < SHOWN:
                record["rows"] = settled + queue[:SHOWN - checked]
                row = queue.pop(0)
                wait()
                save()
                active(service.db, connection)
                try:
                    with service.api_factory() as api:
                        base = parent(api, token, repo, row)
                        inputs = service.inputs(api, token, repo, project, root, base, row["commit"],
                                                repo.default_branch, row["commit"], blobs)
                        if api.rate_limited:   # a group of files was not read for this reason
                            raise GitHubError("github_rate_limited", rate_limited=True)
                    same = same_terraform(inputs)
                    answer = None if same and no_other_file(inputs) else analyze(inputs)
                    # A script that Terraform runs can matter while the Terraform is the same: then the row stays.
                    if answer is None or same and answer["decision"] == "SAFE TO MERGE":
                        record["skipped"] += 1
                        continue
                    row.update(answer)
                    checked += 1
                except Unchecked as exc:
                    row.update(status="unchecked", reason=str(exc))
                except Stopped:
                    raise
                except GitHubError as exc:
                    if exc.rate_limited:   # the next questions would get the same answer
                        raise
                    if exc.code == "github_no_terraform":
                        record["skipped"] += 1
                        continue
                    row.update(status="unchecked", reason=reason(exc.code, root, service.settings))
                except Exception as exc:
                    log_event(LOGGER, logging.ERROR, "replay.failed", project_id=project, error=type(exc).__name__)
                    row.update(status="unchecked", reason="This pull request could not be checked.")
                settled.append(row)
            record["rows"] = settled
            record["status"] = "finished"
        except Stopped as exc:
            record.update(status="stopped", reason=str(exc))
        except GitHubError as exc:
            code = "github_rate_limited" if exc.rate_limited else exc.code
            record.update(status="stopped", reason=reason(code, root, service.settings))
        except Exception as exc:
            log_event(LOGGER, logging.ERROR, "replay.failed", project_id=project, error=type(exc).__name__)
            record.update(status="stopped", reason="The replay could not finish.")
        finally:
            record["finished_at"] = time.time()
            with self.lock:
                if project in self.records:
                    self.records[project] = record
                self.running = None
            log_event(LOGGER, logging.INFO, "replay.ended", project_id=project, status=record["status"])
