from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import os
import posixpath
import re
import stat
import time
from datetime import datetime, timezone
from pathlib import PurePosixPath
from types import TracebackType
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from typing import TypeVar

import httpx
from pydantic import BaseModel, JsonValue, TypeAdapter, ValidationError

from blastradius.gitsource import (
    calls_remote_module,
    harmless_lock,
    is_document,
    other_code_unused,
    passed_by_name,
    reads_other_files_only,
)
from blastradius.parser.code_only import same_code
from blastradius.parser.file_names import configuration_path
from blastradius.parser.file_use import MAX_READ_BYTES, Beside, files_beside
from blastradius.parser.links import MAX_LINK_BYTES, UNFOLLOWED_LINK, linked_files, resolve_link, tree_folders
from blastradius.parser.local_modules import called_folders
from blastradius.parser.script_files import LINK, FileDigests, can_follow
from blastradius.parser.variable_files import (
    MENTIONS_VALUES,
    TERRAFORM,
    all_modules_read,
    gives_values,
    may_set_values,
    read_by_terragrunt,
)
from blastradius.server.config import Settings
from blastradius.server.observability import log_event
from blastradius.server.schemas import terraform_file_name
from blastradius.server.github_types import (
    Account,
    Blob,
    GitCommit,
    HookDelivery,
    Installation,
    InstallationList,
    ListedRepository,
    OrganizationMembership,
    Pull,
    Repositories,
    Repository,
    RepositoryPage,
    Token,
    Tree,
    TreeEntry,
    UserInstallation,
    UserToken,
)

LOGGER = logging.getLogger(__name__)
Model = TypeVar("Model", bound=BaseModel)
READ_PERMISSIONS = {"contents": "read", "pull_requests": "read", "metadata": "read"}
WRITE_PERMISSIONS = {
    "contents": "read",
    "pull_requests": "write",
    "checks": "write",
    "metadata": "read",
}
LIST_PERMISSIONS = {"metadata": "read"}
MAX_RESPONSE = 2 * 1024 * 1024
MAX_LISTED_REPOSITORIES = 2000
# Pages of 100 accounts read for one person who connects GitHub.
MAX_USER_PAGES = 5
# Changed files outside the Terraform files that are read to see whether they can set variables.
MAX_CHECKED_FILES = 40
FILE_NOT_READ = "TERRAFORM_FILE_NOT_READ"   # a file of the analyzed folder that was left out
NOTHING_READ = "_not_read.tf"   # stands for a folder of which no file could be read
MAX_CHECKED_BYTES = 256 * 1024
# More files than MAX_CHECKED_FILES are read together: so many files and bytes with one request, in so many requests.
GROUP_FILES = 100
GROUP_BYTES = 300 * 1024
MAX_GROUPS = 24
KEPT_REQUESTS = 20   # for what follows in the same check
MAX_LINKS_READ = 16   # links to other files, each one a request


def _is_blob(content: bytes, sha: str) -> bool:
    return hashlib.sha1(b"blob %d\0" % len(content) + content, usedforsecurity=False).hexdigest() == sha


class GitHubError(Exception):
    def __init__(
        self,
        code: str,
        retryable: bool = False,
        uncertain: bool = False,
        rate_limited: bool = False,
        retry_after: int | None = None,
        status: int | None = None,
    ):
        super().__init__(code)
        self.code, self.retryable, self.uncertain = code, retryable, uncertain
        self.rate_limited, self.retry_after = rate_limited, retry_after
        self.status = status


def _waiting_time(headers: httpx.Headers) -> int:
    """Seconds GitHub asks us to wait, between 1 second and 1 hour."""
    try:
        if "retry-after" in headers:
            seconds = int(headers["retry-after"])
        else:
            seconds = int(headers["x-ratelimit-reset"]) - int(time.time())
    except (KeyError, ValueError):
        seconds = 60
    return max(1, min(seconds, 3600))


class GitHubAPI:
    def __init__(
        self,
        settings: Settings,
        transport: httpx.BaseTransport | None = None,
        stop: Callable[[], bool] | None = None,
    ):
        self.settings = settings
        self.stop = stop
        self.client = httpx.Client(
            base_url="https://api.github.com",
            timeout=httpx.Timeout(5, connect=3),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )
        self._trees: dict[tuple[str, int, str], Tree] = {}
        self._links: dict[str, bytes] = {}   # where links point to, by their digest
        self.remaining = 160
        self.rate_limited = False
        self.deadline = time.monotonic() + 90

    def __enter__(self) -> GitHubAPI:
        return self

    def __exit__(
        self,
        _type: type[BaseException] | None,
        _value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        self.client.close()

    def request(
        self,
        method: str,
        path: str,
        token: str,
        body: dict[str, JsonValue] | None = None,
        links: list[str] | None = None,
    ) -> JsonValue:
        """`links` receives the `Link` header of the answer, for cursor pagination."""
        if not path.startswith("/") or path.startswith("//") or "://" in path:
            raise GitHubError("invalid_api_path")
        for attempt in range(3 if method == "GET" else 1):
            if self.stop is not None and self.stop():
                raise GitHubError("service_stopping", retryable=True)
            self.remaining -= 1
            if self.remaining < 0 or time.monotonic() >= self.deadline:
                raise GitHubError("github_budget_exceeded")
            try:
                with self.client.stream(
                    method,
                    path,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Accept": "application/vnd.github+json",
                        "X-GitHub-Api-Version": "2022-11-28",
                        "Accept-Encoding": "identity",
                    },
                    json=body,
                ) as response:
                    limited = response.status_code in {403, 429} and (
                        response.headers.get("x-ratelimit-remaining") == "0"
                        or "retry-after" in response.headers
                    )
                    limited = limited or response.status_code == 429
                    wait = _waiting_time(response.headers) if limited else None
                    if response.status_code in {429, 500, 502, 503, 504}:
                        raise GitHubError(
                            "github_unavailable",
                            True,
                            method != "GET",
                            rate_limited=limited,
                            retry_after=wait,
                        )
                    if response.status_code in {401, 403, 404, 422}:
                        raise GitHubError(
                            "github_access_denied",
                            rate_limited=limited,
                            retry_after=wait,
                            status=response.status_code,
                        )
                    if not 200 <= response.status_code < 300:
                        raise GitHubError("github_response_invalid", uncertain=method != "GET")
                    if response.headers.get("content-encoding", "identity") != "identity":
                        raise GitHubError("github_response_encoding", uncertain=method != "GET")
                    chunks = bytearray()
                    for chunk in response.iter_bytes():
                        chunks.extend(chunk)
                        stopping = self.stop is not None and self.stop()
                        if (
                            len(chunks) > MAX_RESPONSE
                            or time.monotonic() >= self.deadline
                            or stopping
                        ):
                            if stopping:
                                raise GitHubError("service_stopping", retryable=True)
                            raise GitHubError("github_response_limit", uncertain=method != "GET")
                    if links is not None:
                        links.append(response.headers.get("link", ""))
                    return TypeAdapter(JsonValue).validate_json(bytes(chunks))
            except httpx.HTTPError:
                error = GitHubError("github_unavailable", True, method != "GET")
            except (ValidationError, ValueError, RecursionError):
                raise GitHubError("github_response_invalid", uncertain=method != "GET") from None
            except GitHubError as exc:
                error = exc
            # GitHub said when to come back; asking again at once only costs quota.
            if not error.retryable or error.rate_limited or method != "GET" or attempt == 2:
                raise error from None
            time.sleep(0.25 * (attempt + 1))
        raise GitHubError("github_unavailable", True)

    def model(
        self,
        cls: type[Model],
        method: str,
        path: str,
        token: str,
        body: dict[str, JsonValue] | None = None,
    ) -> Model:
        try:
            return cls.model_validate(self.request(method, path, token, body))
        except ValidationError:
            raise GitHubError("github_response_invalid", uncertain=method != "GET") from None

    def app_token(self) -> str:
        path = self.settings.github_private_key_file
        if not self.settings.github_enabled or path is None:
            raise GitHubError("github_not_configured")
        try:
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as pem:
                info = os.fstat(pem.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                    raise GitHubError("github_key_unavailable")
                key = pem.read(16385)
                if len(key) > 16384:
                    raise GitHubError("github_key_unavailable")
            # Loaded here: the import is slow, and a start of the service does not need it.
            from authlib.jose import jwt

            now = int(time.time())
            encoded = jwt.encode(
                {"alg": "RS256"},
                {"iat": now - 60, "exp": now + 540, "iss": str(self.settings.github_app_id)},
                key,
            )
            return encoded.decode("ascii")
        except (OSError, ValueError, TypeError):
            raise GitHubError("github_key_unavailable") from None

    def hook_deliveries(
        self, token: str, cursor: str | None = None
    ) -> tuple[list[HookDelivery], str | None]:
        """One page of the App's webhook deliveries, newest first, and the cursor of the next."""
        links: list[str] = []
        path = "/app/hook/deliveries?per_page=100" + (f"&cursor={cursor}" if cursor else "")
        try:
            page: list[HookDelivery] = TypeAdapter(list[HookDelivery]).validate_python(
                self.request("GET", path, token, links=links)
            )
        except ValidationError:
            raise GitHubError("github_response_invalid") from None
        following = re.search(
            r'<[^<>]*[?&]cursor=([A-Za-z0-9_.~-]{1,200})(?:&[^<>]*)?>\s*;\s*rel="next"',
            links[0] if links else "",
        )
        return page, following.group(1) if following else None

    def redeliver(self, token: str, delivery_id: int) -> None:
        self.request("POST", f"/app/hook/deliveries/{delivery_id}/attempts", token)

    def installation(self, installation_id: int, account_id: int) -> Installation:
        record = self.model(
            Installation, "GET", f"/app/installations/{installation_id}", self.app_token()
        )
        if (
            record.id != installation_id
            or record.app_id != self.settings.github_app_id
            or record.account.id != account_id
            or record.suspended_at is not None
            or any(record.permissions.get(k) != v for k, v in WRITE_PERMISSIONS.items())
        ):
            raise GitHubError("github_installation_unavailable")
        return record

    def installation_problem(self, installation_id: int, account_id: int) -> str | None:
        """Why this installation cannot be used, or None. Network errors are raised."""
        try:
            record = self.model(
                Installation, "GET", f"/app/installations/{installation_id}", self.app_token()
            )
        except GitHubError as exc:
            # Only 404 says the installation is gone; 401 is our own credentials.
            if exc.status == 404 and not exc.rate_limited:
                return "installation_removed"
            raise
        if (
            record.id != installation_id
            or record.app_id != self.settings.github_app_id
            or record.account.id != account_id
        ):
            return "installation_removed"
        if record.suspended_at is not None:
            return "installation_suspended"
        if any(record.permissions.get(k) != v for k, v in WRITE_PERMISSIONS.items()):
            return "permissions_missing"
        return None

    def user_token(self, code: str, verifier: str, redirect_uri: str) -> str:
        """Exchange the one-time code of a GitHub sign-in for a token of that user."""
        try:
            response = self.client.post(
                "https://github.com/login/oauth/access_token",
                headers={"Accept": "application/json"},
                data={
                    "client_id": self.settings.github_client_id,
                    "client_secret": self.settings.github_client_secret,
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                },
            )
        except httpx.HTTPError:
            raise GitHubError("github_unavailable", retryable=True) from None
        if response.status_code >= 500 or response.status_code == 429:
            raise GitHubError("github_unavailable", retryable=True)
        try:
            # A refused code is answered with status 200 and an error in place of the token.
            return UserToken.model_validate_json(response.content[:65536]).access_token
        except ValidationError:
            raise GitHubError("github_sign_in_refused") from None

    def revoke_user_token(self, token: str) -> None:
        """Best effort: the token also ends by itself, and nobody holds it after this request."""
        try:
            self.client.request(
                "DELETE",
                f"/applications/{self.settings.github_client_id}/token",
                auth=(self.settings.github_client_id, self.settings.github_client_secret),
                headers={"Accept": "application/vnd.github+json"},
                json={"access_token": token},
            )
        except httpx.HTTPError:
            pass

    def user(self, token: str) -> Account:
        return self.model(Account, "GET", "/user", token)

    def user_installations(self, token: str) -> list[UserInstallation]:
        """Installations of this App that the signed-in user can access."""
        found = []
        for page in range(1, MAX_USER_PAGES + 1):
            listed = self.model(
                InstallationList, "GET", f"/user/installations?per_page=100&page={page}", token
            ).installations
            for entry in listed:
                try:
                    found.append(UserInstallation.model_validate(entry))
                except ValidationError:
                    continue
            if len(listed) < 100:
                break
        return found

    def administered_organizations(self, token: str) -> set[int]:
        """Organizations in which the signed-in user is an active administrator."""
        found: set[int] = set()
        for page in range(1, MAX_USER_PAGES + 1):
            path = f"/user/memberships/orgs?state=active&per_page=100&page={page}"
            try:
                listed: list[OrganizationMembership] = TypeAdapter(
                    list[OrganizationMembership]
                ).validate_python(self.request("GET", path, token))
            except ValidationError:
                raise GitHubError("github_response_invalid") from None
            found.update(
                item.organization.id for item in listed if item.state == "active" and item.role == "admin"
            )
            if len(listed) < 100:
                break
        return found

    def listing_token(self, installation_id: int) -> str:
        """A token that can only read repository metadata of this installation."""
        record = self.model(
            Token,
            "POST",
            f"/app/installations/{installation_id}/access_tokens",
            self.app_token(),
            {"permissions": dict(LIST_PERMISSIONS)},
        )
        try:
            expires = datetime.fromisoformat(record.expires_at.replace("Z", "+00:00"))
            seconds = (expires - datetime.now(timezone.utc)).total_seconds()
        except (ValueError, TypeError):
            raise GitHubError("github_token_invalid") from None
        if not 60 < seconds <= 3660 or record.permissions != LIST_PERMISSIONS:
            raise GitHubError("github_token_invalid")
        return record.token

    def repositories(
        self, token: str, account_id: int, limit: int = MAX_LISTED_REPOSITORIES
    ) -> tuple[list[ListedRepository], bool]:
        """Repositories this installation can access, and whether the list was cut at `limit`."""
        found: dict[int, ListedRepository] = {}
        page, read = 1, 0
        while True:
            response = self.model(
                RepositoryPage,
                "GET",
                f"/installation/repositories?per_page=100&page={page}",
                token,
            )
            for repository in response.repositories:
                read += 1
                if repository.owner.id == account_id and len(found) < limit:
                    found[repository.id] = repository
            if len(response.repositories) < 100 or read >= response.total_count:
                return list(found.values()), read > limit
            # The limit counts records read, so a long list of filtered records ends too.
            if read >= limit:
                return list(found.values()), True
            page += 1

    def installation_token(
        self, installation_id: int, repository_id: int, write: bool = False
    ) -> str:
        permissions = WRITE_PERMISSIONS if write else READ_PERMISSIONS
        record = self.model(
            Token,
            "POST",
            f"/app/installations/{installation_id}/access_tokens",
            self.app_token(),
            {"repository_ids": [repository_id], "permissions": dict(permissions)},
        )
        try:
            expires = datetime.fromisoformat(record.expires_at.replace("Z", "+00:00"))
            seconds = (expires - datetime.now(timezone.utc)).total_seconds()
        except (ValueError, TypeError):
            raise GitHubError("github_token_invalid") from None
        if not 60 < seconds <= 3660 or record.permissions != permissions:
            raise GitHubError("github_token_invalid")
        return record.token

    def repository(self, token: str, repository_id: int, account_id: int) -> Repository:
        response = self.model(Repositories, "GET", "/installation/repositories?per_page=2", token)
        if (
            response.total_count != 1
            or len(response.repositories) != 1
            or response.repositories[0].id != repository_id
            or response.repositories[0].owner.id != account_id
        ):
            raise GitHubError("github_repository_mismatch")
        return response.repositories[0]

    def pull(self, token: str, repository: Repository, number: int) -> Pull:
        pull = self.model(Pull, "GET", f"/repos/{repository.full_name}/pulls/{number}", token)
        if pull.number != number or pull.base.repo.id != repository.id or pull.state != "open":
            raise GitHubError("github_pull_mismatch")
        return pull

    def _tree(self, token: str, repository: Repository, sha: str) -> Tree:
        key = (token, repository.id, sha)
        if key not in self._trees:
            # A commit never changes. The two sides of one change are enough to keep.
            self._trees = {**dict(list(self._trees.items())[-1:]), key: self._read_tree(token, repository, sha)}
        return self._trees[key]

    def _read_tree(self, token: str, repository: Repository, sha: str) -> Tree:
        prefix = f"/repos/{repository.full_name}/git"
        commit = self.model(GitCommit, "GET", f"{prefix}/commits/{sha}", token)
        if commit.sha != sha:
            raise GitHubError("github_commit_mismatch")
        tree = self.model(Tree, "GET", f"{prefix}/trees/{commit.tree.sha}?recursive=1", token)
        if tree.truncated or tree.sha != commit.tree.sha:
            raise GitHubError("github_tree_incomplete")
        return tree

    def changes_other_terraform(self, token: str, repository: Repository, base_sha: str, head_sha: str) -> bool:
        """Whether a Terraform file that the base commit has, in any folder, is changed, moved or gone."""
        before, after = (
            {(entry.path, entry.sha, entry.mode) for entry in self._tree(token, repository, sha).tree
             if entry.path.endswith(TERRAFORM)}
            for sha in (base_sha, head_sha)
        )
        return not before <= after

    def only_read_files_differ(
        self, token: str, repository: Repository, base_sha: str, head_sha: str, root: str,
        base_files: Mapping[str, str], head_files: Mapping[str, str], lock: bool = False, beside: Beside = Beside(),
    ) -> bool:
        """Whether `snapshot` returned every file that differs, apart from those that Terraform does not use."""
        trees = [{(entry.path, entry.sha, entry.mode) for entry in self._tree(token, repository, sha).tree if entry.type != "tree"}
                 for sha in (base_sha, head_sha)]
        texts = [*base_files.values(), *head_files.values()]
        entries = [(path, mode) for path, _, mode in trees[0] | trees[1]]
        if beside.link_used or not beside.no_code_read and not reads_other_files_only(
                texts, [entry for entry in entries if entry[0] not in beside.harmless_links], documents=False, programs=beside.programs):
            return False
        documents, remote = reads_other_files_only(texts, entries), calls_remote_module(texts)
        sides = [{posixpath.normpath(posixpath.join(root, name)): text for name, text in files.items()} for files in (base_files, head_files)]
        folders = {posixpath.dirname(path) or "." for files in sides for path in files}
        changed = {posixpath.dirname(path) or "." for path, _, _ in trees[0] ^ trees[1] if path.endswith(".tf")}
        # A `.tf.json` file is not read, and it can call any folder.
        whole = not any(path.endswith(".tf.json") and (posixpath.dirname(path) or ".") == posixpath.normpath(root) for path, _ in entries
                        ) and (beside.no_code_read and all(map(all_modules_read, sides))
                               or all(other_code_unused(files, root, changed) for files in sides))
        for tree, other, files in ((trees[0], trees[1], base_files), (trees[1], trees[0], head_files)):
            read = {posixpath.normpath(posixpath.join(root, name)) for name in files}
            if not all(path in read and not (remote and passed_by_name(path, posixpath.normpath(root)))
                       or documents and is_document(path, mode) or path in beside.unused
                       or whole and mode.startswith("100") and path.endswith(".tf") and (posixpath.dirname(path) or ".") not in folders
                       or mode.startswith("100") and harmless_lock(path, posixpath.normpath(root), lock) for path, _, mode in tree - other):
                return False
        return True

    def files_beside(
        self, token: str, repository: Repository, base_sha: str, head_sha: str, root: str,
        base_files: Mapping[str, str], head_files: Mapping[str, str], digests: Sequence[FileDigests],
    ) -> Beside:
        """Which changed files beside the Terraform code are certainly not used (`file_use.files_beside`)."""
        directory = posixpath.normpath(root)
        found = [{entry.path: entry for entry in self._tree(token, repository, sha).tree if entry.type != "tree"} for sha in (base_sha, head_sha)]
        # A `.tf.json` file is not read, and it can use any file.
        if any(path.endswith(".tf.json") and (posixpath.dirname(path) or ".") == directory for side in found for path in side):
            return Beside()

        def reader(entries: Mapping[str, TreeEntry]) -> Callable[[Collection[str]], dict[str, str]]:
            def read(paths: Collection[str]) -> dict[str, str]:
                wanted = {entries[path].sha: entries[path].size for path in paths if entries[path].size <= MAX_READ_BYTES}
                texts = self._if_readable(token, repository, wanted)
                return {path: texts[entries[path].sha].decode("utf-8", "replace") for path in paths if entries[path].sha in texts}
            return read

        return files_beside(
            [{posixpath.normpath(posixpath.join(directory, name)): text for name, text in files.items()} for files in (base_files, head_files)],
            directory, [{path: (entry.mode, entry.sha) for path, entry in side.items()} for side in found], digests, map(reader, found))

    def _if_readable(self, token: str, repository: Repository, sizes: Mapping[str, int]) -> dict[str, bytes]:
        """The files with these digests. A check goes on without them when they cannot be read."""
        try:
            return self._contents(token, repository, sizes) or {} if sizes else {}
        except GitHubError as exc:
            if exc.code == "service_stopping":
                raise
            log_event(LOGGER, logging.WARNING, "github.file_not_read", error=exc.code)
            return {}

    def changed_link(self, token: str, repository: Repository, base_sha: str, head_sha: str) -> str:
        """A link or a submodule that differs, or ""."""
        before, after = ({(entry.path, entry.sha, entry.mode) for entry in self._tree(token, repository, sha).tree if entry.type != "tree"}
                         for sha in (base_sha, head_sha))
        return min((path for path, _, mode in before ^ after if not mode.startswith("100")), default="")

    def values_can_differ(
        self, token: str, repository: Repository, base_sha: str, head_sha: str, root: str,
        known: Mapping[str, str] | None = None,
    ) -> bool:
        return bool(self.values_file(token, repository, base_sha, head_sha, root, known))

    def values_file(
        self, token: str, repository: Repository, base_sha: str, head_sha: str, root: str,
        known: Mapping[str, str] | None = None,
    ) -> str:
        """A changed file that is not analyzed and can give Terraform's variables other values, or "".

        `gitsource.values_file` is the same rule for a local repository. `known` holds
        texts that were read before, by their digest.
        """
        before, after = (
            {entry.path: entry for entry in self._tree(token, repository, sha).tree if entry.type != "tree"}
            for sha in (base_sha, head_sha)
        )
        unsure: list[TreeEntry] = []
        directory = posixpath.normpath(root)
        elsewhere = [{path: entry for path, entry in side.items()
                      if path.endswith(TERRAFORM) and (posixpath.dirname(path) or ".") != directory} for side in (before, after)]
        terraform: set[str] = set()
        for path in sorted(before.keys() | after.keys()):
            entries = [entry for entry in (before.get(path), after.get(path)) if entry]
            if len(entries) == 2 and (entries[0].sha, entries[0].mode) == (entries[1].sha, entries[1].mode):
                continue
            by_name = may_set_values(path)
            if by_name or any(entry.mode not in {"100644", "100755"} for entry in entries):
                return path
            if path.endswith(TERRAFORM):
                if (posixpath.dirname(path) or ".") != directory:
                    terraform.add(path)
            elif by_name is None:
                unsure.extend(entries)
        if read_by_terragrunt((entry.path for entry in unsure), before.keys() | after.keys()):
            return sorted(entry.path for entry in unsure)[0]
        texts = {sha: text.encode() for sha, text in (known or {}).items()}
        others = [entry for side in elsewhere for entry in side.values()] if terraform else []
        sizes = {entry.sha: entry.size for entry in [*unsure, *others] if entry.sha not in texts}
        contents = self._contents(token, repository, sizes)
        if contents is None:   # too much to read: not known
            return min(terraform.union(entry.path for entry in unsure))
        texts |= contents
        for entry in unsure:
            if re.search(MENTIONS_VALUES.encode(), texts[entry.sha], re.IGNORECASE):
                return entry.path
        if not terraform:
            return ""
        sides = ({path: texts[entry.sha].decode("utf-8", "replace") for path, entry in side.items()} for side in elsewhere)
        links = {path for side in (before, after) for path, entry in side.items() if entry.mode == "120000"}
        # A file in which only comments or its layout changed gives the values that it gave before.
        same = {path for path in terraform - links if all(path in side for side in elsewhere)
                and same_code(*(texts[side[path].sha].decode("utf-8", "replace") for side in elsewhere))}
        return gives_values(sides, directory, terraform, links, same)

    def _contents(self, token: str, repository: Repository, sizes: Mapping[str, int]) -> dict[str, bytes] | None:
        """The files with these digests, or None when that is too much to read."""
        if any(size > MAX_CHECKED_BYTES for size in sizes.values()):
            return None
        found: dict[str, bytes] = {}
        if len(sizes) > MAX_CHECKED_FILES:
            groups: list[list[str]] = [[]]
            for sha, size in sorted(sizes.items()):
                if len(groups[-1]) == GROUP_FILES or sum(map(sizes.__getitem__, groups[-1])) + size > GROUP_BYTES:
                    groups.append([])
                groups[-1].append(sha)
            if len(groups) > min(MAX_GROUPS, self.remaining - KEPT_REQUESTS):
                return None
            for group in groups:
                if self.rate_limited or time.monotonic() >= self.deadline:
                    return None
                found |= self._group(token, repository, group)
        rest = [sha for sha in sizes if sha not in found]
        if len(rest) > MAX_CHECKED_FILES or rest and self.rate_limited:
            return None
        for sha in rest:
            if self.remaining <= KEPT_REQUESTS or time.monotonic() >= self.deadline:   # a GET can take three attempts
                return None
            blob = self.model(Blob, "GET", f"/repos/{repository.full_name}/git/blobs/{sha}", token)
            try:
                found[sha] = base64.b64decode("".join(blob.content.split()), validate=True)
            except (UnicodeError, binascii.Error):
                raise GitHubError("github_blob_invalid") from None
            if blob.sha != sha or not _is_blob(found[sha], sha):
                raise GitHubError("github_blob_mismatch")
        return found

    def _group(self, token: str, repository: Repository, group: list[str]) -> dict[str, bytes]:
        """Several files with one question. Only a text with the right digest counts: another one is not whole."""
        fields = " ".join(f'f{sha}: object(oid: "{sha}") {{ ... on Blob {{ text }} }}' for sha in group)
        owner, name = repository.full_name.split("/")
        try:
            answer = self.request("POST", "/graphql", token, {
                "query": f"query($owner: String!, $name: String!) {{ repository(owner: $owner, name: $name) {{ {fields} }} }}",
                "variables": {"owner": owner, "name": name},
            })
        except GitHubError as exc:
            if exc.code == "service_stopping":
                raise
            self.rate_limited |= exc.rate_limited
            log_event(LOGGER, logging.WARNING, "github.group_not_read", error=exc.code)
            return {}
        found: dict[str, bytes] = {}
        data = answer.get("data") if isinstance(answer, dict) else None
        errors = answer.get("errors") if isinstance(answer, dict) else None
        self.rate_limited |= isinstance(errors, list) and any(isinstance(e, dict) and e.get("type") == "RATE_LIMITED" for e in errors)
        files = data.get("repository") if isinstance(data, dict) else None
        if not isinstance(files, dict):
            return found
        for sha in group:
            blob = files.get(f"f{sha}")
            text = blob.get("text") if isinstance(blob, dict) else None
            if isinstance(text, str):
                content = text.encode("utf-8", "replace")
                if _is_blob(content, sha):
                    found[sha] = content
        return found

    def _followed(self, token: str, repository: Repository, tree: Tree, links: Iterable[str]) -> dict[str, tuple[str, str]]:
        """What these links of a commit stand for (`linked_files`). A link that cannot be read is left out."""
        entries = {entry.path: entry for entry in tree.tree if entry.type != "tree"}
        # A link can lead to another one, which is read in the next round.
        waiting = {entries[path].sha: entries[path].size for path in links}
        for _ in range(3):
            unread = {sha: size for sha, size in waiting.items() if sha not in self._links and size <= MAX_LINK_BYTES}
            if len(unread) + len(self._links) > MAX_LINKS_READ:
                break
            if unread:
                self._links |= self._if_readable(token, repository, unread)
            waiting = {}

            def target(sha: str) -> bytes | None:
                if sha not in self._links:
                    waiting[sha] = sizes.get(sha, MAX_LINK_BYTES + 1)
                return self._links.get(sha)

            sizes = {entry.sha: entry.size for entry in entries.values() if entry.mode == "120000"}
            found = linked_files({path: (entry.mode, entry.sha) for path, entry in entries.items()}, list(links), target)
            if not waiting:
                return found
        return {}

    def file_digests(
        self, token: str, repository: Repository, sha: str, root: str, files: Mapping[str, str],
    ) -> FileDigests:
        """The files that a start script or a command of `files` can read, by their path relative to `root`.

        That is every file of the repository, because the code can put a name together. `gitsource.file_digests` is the same for a
        local repository. Links are followed in `root`, in the folders of its local modules, and where the name of the link
        or of its folder is written in the Terraform files. Any other link counts as the text that it is.
        Only the names and Git object names are read, and where links point to, never the contents of
        a file. The commit's tree is read already.
        """
        directory = posixpath.normpath(root)
        folders = {posixpath.dirname(name) or "." for name in files} | {"."}
        texts = "\n".join(files.values())
        tree = self._tree(token, repository, sha)
        found: dict[str, str] = {}
        links: dict[str, str] = {}
        for entry in tree.tree:
            if entry.type == "tree":
                continue
            relative = posixpath.relpath(entry.path, directory)
            name = posixpath.basename(entry.path)
            parents = [part for part in relative.split("/")[:-1] if part not in (".", "..")]
            if entry.mode == "160000":   # a submodule, as its commit
                found[relative] = f"{LINK} commit {entry.sha}"
                continue
            links_here = entry.mode == "120000" and (
                any(folder == "." and not relative.startswith("..") or relative.startswith(f"{folder}/") for folder in folders)
                or name in texts or posixpath.splitext(name)[0] in texts or any(part in texts for part in parents))
            found[relative] = LINK if links_here else f"{entry.mode} {entry.sha}"
            if links_here and can_follow(relative):
                links[entry.path] = relative
        followed = self._followed(token, repository, tree, links)
        found |= {links[path]: digest for path, (_, digest) in followed.items()}
        # `_tree` refuses a truncated answer already; a list that is not whole is never complete.
        return FileDigests(found, outside=True, complete=not tree.truncated,
                           targets={links[path]: target for path, (target, _) in followed.items()})

    def snapshot(
        self,
        token: str,
        repository: Repository,
        sha: str,
        root: str,
        blobs: dict[str, str] | None = None,
        diagnostics: list[dict[str, str]] | None = None,
    ) -> dict[str, str]:
        """The `.tf` files of `root` and of the local modules it calls, by their name relative to `root`.

        Symbolic links whose target is a regular file in the same commit are followed; links
        that leave the repository, point to a folder, or make a circle are not followed and
        record a blocking `UNFOLLOWED_LINK` diagnostic when `diagnostics` is provided.
        In `root` itself, a `.tf.json` file, a `.tf` file with an unusual name, one stored with Git LFS and
        something that is not a file are left out and recorded in `diagnostics` in the same way, so the rest
        is analyzed and the answer is never SAFE. A `root` that is a link or lies behind one is recorded too.
        When nothing could be read, the result is one empty file, `NOTHING_READ`. Without `diagnostics`,
        these cases stop with `github_unsupported_terraform` or `github_unsupported_tree`.
        Other folders are not read. A module folder that does not fit in the limits, or that holds
        something else than plain `.tf` files or valid in-repo file links, is left out, and the
        analysis then reports that the module was not read. `blobs` keeps texts by their digest,
        so that a file that two commits share is fetched once.
        """
        blobs = {} if blobs is None else blobs
        link_blobs: dict[str, bytes] = {}
        directory = posixpath.normpath(root)
        folders: dict[str, dict[str, TreeEntry]] = {}
        entry_map: dict[str, TreeEntry] = {}
        modes: dict[str, str] = {}
        seen: set[str] = set()
        for entry in self._tree(token, repository, sha).tree:
            path = PurePosixPath(entry.path)
            if (
                path.is_absolute()
                or ".." in path.parts
                or "\\" in entry.path
                or str(path) != entry.path
                or entry.path in seen
            ):
                raise GitHubError("github_unsafe_tree")
            seen.add(entry.path)
            if entry.mode in {"120000", "160000"} and f"{directory}/".startswith(f"{entry.path}/"):
                if diagnostics is None:
                    raise GitHubError("github_unsupported_tree")   # the folder itself is somewhere else
                kind = "a link" if entry.mode == "120000" else "a Git submodule"
                diagnostics.append({
                    "code": UNFOLLOWED_LINK,
                    "message": f"{entry.path[:200]} is {kind}, so the Terraform folder is somewhere else. "
                               "It was not followed, and nothing of this folder was read.",
                    "source_file": entry.path[:300],
                })
                return {NOTHING_READ: ""}
            if entry.type != "tree":
                entry_map[entry.path] = entry
                modes[entry.path] = entry.mode
            if entry.type != "tree" and configuration_path(entry.path, TERRAFORM):   # as Terraform: not `.x.tf`
                folders.setdefault(posixpath.dirname(entry.path) or ".", {})[path.name] = entry
        all_folders, tf_folders = tree_folders(modes.keys())
        total = 0

        def read_link(link_path: str) -> bytes:
            link_entry = entry_map[link_path]
            if link_entry.size > MAX_LINK_BYTES:
                return b"x" * (MAX_LINK_BYTES + 1)
            if link_entry.sha not in link_blobs:
                if len(link_blobs) >= self.settings.max_files:   # each one is a request to GitHub
                    raise GitHubError("github_source_limit")
                link_blobs[link_entry.sha] = self._blob_bytes(token, repository, link_entry)
            return link_blobs[link_entry.sha]

        def plain(folder: str, name: str, entry: TreeEntry) -> bool:
            return (entry.type == "blob" and entry.mode in {"100644", "100755"}
                    and terraform_file_name(posixpath.relpath(f"{folder}/{name}", directory)))

        def not_read(entry: TreeEntry, hcl_json: bool) -> None:
            """A file of the analyzed folder that is left out: the rest is read, and the answer is REVIEW at best."""
            if diagnostics is None:
                raise GitHubError("github_unsupported_terraform")
            skipped.append(entry.path)
            if len(diagnostics) < min(self.settings.max_files, 128):   # what `AnalysisInput` takes
                diagnostics.append({
                    "code": "UNSUPPORTED_HCL_JSON" if hcl_json else FILE_NOT_READ,
                    "message": (f"{entry.path[:200]} was not read: " + (
                        "Terraform .tf.json files are not modeled; supply a full Terraform plan JSON." if hcl_json
                        else "its name has an unusual form, it is stored with Git LFS, or it is not a normal file. "
                             "What it defines is not part of this answer.")),
                    "source_file": entry.path[:300],
                })

        def read(folder: str) -> dict[str, str]:
            nonlocal total
            entries = folders.get(folder, {})
            resolved_entries: dict[str, TreeEntry] = {}
            unfollowed: list[str] = []
            if len(files) + len(entries) > self.settings.max_files:   # before the first request for a link
                if folder == directory:
                    raise GitHubError("github_source_limit")
                return {}
            if folder == directory:
                if any(entry.mode == "160000" for entry in entries.values()):
                    raise GitHubError("github_unsupported_tree")
                for name, entry in entries.items():
                    rel_name = posixpath.relpath(f"{folder}/{name}", directory)
                    if not terraform_file_name(rel_name):
                        not_read(entry, name.endswith(".tf.json"))
                        continue
                    if entry.mode == "120000":
                        resolved, reason = resolve_link(
                            entry.path, modes, read_link, folders=all_folders, tf_folders=tf_folders
                        )
                        if reason is not None or resolved is None:
                            if diagnostics is None:
                                raise GitHubError("github_unsupported_tree")
                            if len(diagnostics) < min(self.settings.max_files, 128):   # what `AnalysisInput` takes
                                diagnostics.append({
                                    "code": UNFOLLOWED_LINK,
                                    "message": reason or f"Link {entry.path} was not followed.",
                                    "source_file": entry.path,
                                })
                            unfollowed.append(name)
                            continue
                        resolved_entries[name] = entry_map[resolved]
                    elif plain(folder, name, entry):
                        resolved_entries[name] = entry
                    else:
                        not_read(entry, False)
            else:
                for name, entry in entries.items():
                    rel_name = posixpath.relpath(f"{folder}/{name}", directory)
                    if not terraform_file_name(rel_name):
                        return {}
                    if entry.mode == "120000":
                        resolved, reason = resolve_link(
                            entry.path, modes, read_link, folders=all_folders, tf_folders=tf_folders
                        )
                        if reason is not None or resolved is None:
                            return {}
                        resolved_entries[name] = entry_map[resolved]
                    elif plain(folder, name, entry):
                        resolved_entries[name] = entry
                    else:
                        return {}

            size = total + sum(entry.size for entry in resolved_entries.values())
            if size > self.settings.max_body_bytes // 2:
                if folder == directory:
                    raise GitHubError("github_source_limit")
                return {}
            total = size
            texts: dict[str, str] = {}
            for name, entry in resolved_entries.items():
                if entry.sha not in blobs:
                    try:
                        blobs[entry.sha] = self._terraform_text(token, repository, entry)
                    except GitHubError as error:
                        if error.code != "github_unsupported_terraform":   # stored with Git LFS
                            raise
                        if folder != directory:   # the module is then one that was not read
                            for known in texts:
                                del files[posixpath.relpath(f"{folder}/{known}", directory)]
                            return {}
                        not_read(entry, False)
                        continue
                texts[name] = files[posixpath.relpath(f"{folder}/{name}", directory)] = blobs[entry.sha]
            if folder == directory and not resolved_entries and unfollowed:
                files[unfollowed[0]] = ""
                texts[unfollowed[0]] = ""
            if folder == directory and skipped and not texts:
                files[NOTHING_READ] = texts[NOTHING_READ] = ""   # the diagnostics name what is there
            return texts

        files: dict[str, str] = {}
        skipped: list[str] = []
        called_folders(directory, read)
        if not folders.get(directory):
            raise GitHubError("github_no_terraform")
        if len(json.dumps(files).encode()) > self.settings.max_body_bytes:
            raise GitHubError("github_source_limit")
        return files

    def _blob_bytes(self, token: str, repository: Repository, entry: TreeEntry) -> bytes:
        blob = self.model(Blob, "GET", f"/repos/{repository.full_name}/git/blobs/{entry.sha}", token)
        try:
            content = base64.b64decode("".join(blob.content.split()), validate=True)
            digest = hashlib.sha1(
                b"blob " + str(len(content)).encode() + b"\0" + content,
                usedforsecurity=False,
            ).hexdigest()
            if blob.sha != entry.sha or digest != entry.sha or blob.size != entry.size:
                raise GitHubError("github_blob_mismatch")
            if len(content) != entry.size:
                raise GitHubError("github_blob_invalid")
            return content
        except (UnicodeError, binascii.Error):
            raise GitHubError("github_blob_invalid") from None

    def _terraform_text(self, token: str, repository: Repository, entry: TreeEntry) -> str:
        content = self._blob_bytes(token, repository, entry)
        if b"\0" in content:
            raise GitHubError("github_blob_invalid")
        try:
            text = content.decode("utf-8")
        except UnicodeError:
            raise GitHubError("github_blob_invalid") from None
        if text.startswith("version https://git-lfs.github.com/spec/"):
            raise GitHubError("github_unsupported_terraform")
        return text
