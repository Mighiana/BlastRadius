"""Read Terraform from two Git refs without touching the working tree.

Only read-only plumbing commands are used (`rev-parse`, `ls-tree`, `show`), and
file contents are written to caller-provided temporary directories. Nothing is
checked out, stashed, or modified, so this is safe to run on a repository the
developer is actively working in.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import subprocess
from bisect import bisect_left
from dataclasses import dataclass, field
from functools import cache, lru_cache, partial
from pathlib import Path
from typing import Collection, Container, Iterable, List, Literal, Mapping, Optional, Sequence, overload

from blastradius.brand import NAME
from blastradius.parser.file_use import MAX_READ_BYTES, Beside, files_beside
from blastradius.parser.code_only import same_code
from blastradius.parser.file_names import configuration_path, ignored, is_document
from blastradius.parser.limits import MAX_FILES, MAX_INPUT_BYTES, InputLimitError, check_text_depth
from blastradius.parser.links import MAX_LINK_BYTES, UNFOLLOWED_LINK, linked_files, resolve_link, tree_folders
from blastradius.parser.local_modules import called_folders, stored_path
from blastradius.parser.models import Diagnostic
from blastradius.parser.other_files import MAY_HAVE_MOVED, MOVED_MESSAGE
from blastradius.parser.program import same_providers
from blastradius.parser.script_files import LINK, MAX_FOLLOWED, FileDigests, can_follow, without
from blastradius.parser.variable_files import TERRAFORM, all_modules_read, reads_files

GIT_TIMEOUT_SECONDS = 30
MAX_COMPARED = 100   # changed Terraform files of other folders whose code is compared
MAX_NAMED = 500      # changed files that a search names one by one


class GitAnalysisError(Exception):
    """Base class for user-facing Git problems."""


class NotAGitRepository(GitAnalysisError):
    pass


class RefNotFound(GitAnalysisError):
    pass


class NoTerraformFiles(GitAnalysisError):
    pass


class AmbiguousTerraformDir(GitAnalysisError):
    pass


@overload
def _run(repo: Path, args: Sequence[str], binary: Literal[False] = False) -> str: ...


@overload
def _run(repo: Path, args: Sequence[str], binary: Literal[True]) -> bytes: ...


def _run(repo: Path, args: Sequence[str], binary: bool = False) -> str | bytes:
    """Run a read-only git command inside `repo`. A search that finds nothing is not an error."""
    try:
        completed = subprocess.run(
            ["git", "--no-pager", *args],
            cwd=str(repo),
            # Settings that give the path patterns of a search another meaning.
            env={name: value for name, value in os.environ.items() if not name.endswith("_PATHSPECS")},
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError as error:  # pragma: no cover - git missing
        raise GitAnalysisError("git executable not found on PATH") from error
    except subprocess.TimeoutExpired as error:  # pragma: no cover - pathological repo
        raise GitAnalysisError(f"git command timed out: {' '.join(args)}") from error

    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", "replace").strip()
        # `git grep` warns about a working-tree folder it cannot read (`.gitattributes`); it searches commits only.
        warnings_only = all(line.startswith("warning: ") for line in message.splitlines())
        if args[0] == "grep" and completed.returncode == 1 and warnings_only:
            return b"" if binary else ""
        raise GitAnalysisError(message or f"git {' '.join(args)} failed")
    return completed.stdout if binary else completed.stdout.decode("utf-8", "replace")


def is_git_repository(repo: Path | str) -> bool:
    try:
        output = _run(Path(repo), ["rev-parse", "--is-inside-work-tree"])
    except (GitAnalysisError, OSError):
        return False
    return output.strip() == "true"


def require_repository(repo: Path | str) -> Path:
    path = Path(repo)
    if not path.is_dir():
        raise NotAGitRepository(f"Not a directory: {path}")
    if not is_git_repository(path):
        raise NotAGitRepository(f"Not a Git repository: {path}")
    return path


def resolve_ref(repo: Path, ref: str) -> str:
    """Return the commit SHA for `ref`, or raise `RefNotFound`."""
    try:
        return _run(repo, ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}"]).strip()
    except GitAnalysisError as error:
        raise RefNotFound(f"Ref not found in repository: {ref}") from error


def list_terraform_files(repo: Path, ref: str) -> List[str]:
    """All `.tf` paths present at `ref` that Terraform reads, as repo-relative POSIX paths."""
    sha = resolve_ref(repo, ref)
    output = _run(repo, ["ls-tree", "-rz", "--name-only", sha])
    return sorted(path for path in output.split("\0") if configuration_path(path, (".tf",)))


def terraform_directories(repo: Path, ref: str) -> List[str]:
    """Directories that directly contain `.tf` files at `ref` ('.' for the root)."""
    directories = {posixpath.dirname(path) or "." for path in list_terraform_files(repo, ref)}
    return sorted(directories)


def _select_directory(
    repo: Path, base_ref: str, head_ref: str, terraform_dir: Optional[str]
) -> str:
    if terraform_dir:
        return terraform_dir.replace("\\", "/").strip("/") or "."

    candidates = sorted(
        set(terraform_directories(repo, base_ref)) | set(terraform_directories(repo, head_ref))
    )
    if not candidates:
        raise NoTerraformFiles("No .tf files found in either ref")
    if len(candidates) > 1:
        raise AmbiguousTerraformDir(
            "Multiple Terraform directories found: "
            + ", ".join(candidates)
            + ". Choose one with --terraform-dir."
        )
    return candidates[0]


def _tree_entries(repo: Path, ref: str) -> tuple[dict[str, str], dict[str, int]]:
    """Every entry of `ref` as `(modes, sizes)` keyed by repo-relative POSIX path."""
    modes: dict[str, str] = {}
    sizes: dict[str, int] = {}
    for entry in _run(repo, ["ls-tree", "-rzl", ref]).split("\0"):
        if not entry:
            continue
        details, _, path = entry.partition("\t")
        if not path:
            continue
        parts = details.split()
        modes[path] = parts[0]
        sizes[path] = int(parts[3]) if len(parts) >= 4 and parts[3].isdigit() else 0
    return modes, sizes


def _read_link_target(repo: Path, ref: str, sizes: dict[str, int]):
    def reader(path: str) -> bytes:
        if sizes.get(path, 0) > MAX_LINK_BYTES:
            return b"x" * (MAX_LINK_BYTES + 1)
        return _run(repo, ["show", f"{ref}:{path}"], binary=True)
    return reader


def materialize(
    repo: Path,
    ref: str,
    directory: str,
    target: Path,
    *,
    diagnostics: Optional[List[Diagnostic]] = None,
) -> List[str]:
    """Write the `.tf` files of `directory` at `ref` into `target`, and its variable files.

    Returns the `.tf` file names written. Terraform itself is non-recursive, so only
    files directly inside `directory` are extracted. Symbolic links whose target is a
    regular file in the same repository are read through `ref`; links that leave the
    repository, point to a folder, or make a circle are not followed and emit a blocking
    `UNFOLLOWED_LINK` diagnostic when `diagnostics` is provided.
    """
    target.mkdir(parents=True, exist_ok=True)
    modes, sizes = _tree_entries(repo, ref)
    folders, tf_folders = tree_folders(modes.keys())
    read_link = _read_link_target(repo, ref, sizes)
    written: List[str] = []
    unfollowed: List[str] = []

    if directory != ".":
        parts = directory.split("/")
        for idx in range(len(parts)):
            ancestor = "/".join(parts[: idx + 1])
            anc_mode = modes.get(ancestor)
            if anc_mode == "120000":
                _, reason = resolve_link(ancestor, modes, read_link, folders=folders, tf_folders=tf_folders)
                message = reason or f"Link {ancestor} points to a file, not to a folder, and was not followed."
                if diagnostics is not None:
                    diagnostics.append(Diagnostic(UNFOLLOWED_LINK, message, source_file=ancestor, blocks_analysis=True))
                (target / "_unfollowed_link.tf").write_bytes(b"")
                return ["_unfollowed_link.tf"]
            if anc_mode == "160000":
                if diagnostics is not None:
                    diagnostics.append(Diagnostic(
                        UNFOLLOWED_LINK, f"Entry {ancestor} is a Git submodule and was not followed.",
                        source_file=ancestor, blocks_analysis=True))
                (target / "_unfollowed_link.tf").write_bytes(b"")
                return ["_unfollowed_link.tf"]

    tf_paths = sorted(path for path in set(list_terraform_files(repo, ref)) | {p for p in modes if configuration_path(p, (".tf",))}
                      if (posixpath.dirname(path) or ".") == directory)
    if len(tf_paths) > MAX_FILES:
        raise InputLimitError(f"Input exceeds {MAX_FILES} Terraform files")
    total = 0
    for path in tf_paths:
        name = posixpath.basename(path)
        if "\\" in name or ":" in name or name in (".", ".."):
            raise GitAnalysisError(f"Unsafe snapshot filename: {path!r}")
        mode = modes.get(path, "100644")
        source_path = path
        if mode == "120000":
            resolved, reason = resolve_link(path, modes, read_link, folders=folders, tf_folders=tf_folders)
            if reason is not None or resolved is None:
                if diagnostics is not None and len(diagnostics) < MAX_FILES:
                    diagnostics.append(Diagnostic(UNFOLLOWED_LINK, reason or f"Link {path} was not followed.",
                                                  source_file=path, blocks_analysis=True))
                unfollowed.append(name)
                continue
            source_path = resolved
        elif not mode.startswith("100"):
            if diagnostics is not None and len(diagnostics) < MAX_FILES:
                diagnostics.append(Diagnostic(
                    UNFOLLOWED_LINK, f"Entry {path} is not a regular file and was not followed.",
                    source_file=path, blocks_analysis=True))
            unfollowed.append(name)
            continue

        if sizes.get(source_path, 0) > MAX_INPUT_BYTES:
            raise InputLimitError(f"Input exceeds {MAX_INPUT_BYTES} bytes: {name}")
        if total + sizes.get(source_path, 0) > MAX_INPUT_BYTES:   # the parser's limit, before the copy
            raise InputLimitError(f"Terraform root exceeds {MAX_INPUT_BYTES} bytes")
        content = _run(repo, ["show", f"{ref}:{source_path}"], binary=True)
        if len(content) > MAX_INPUT_BYTES:
            raise InputLimitError(f"Input exceeds {MAX_INPUT_BYTES} bytes: {name}")
        total += len(content)
        (target / name).write_bytes(content)
        written.append(name)

    if not written and unfollowed:
        (target / unfollowed[0]).write_bytes(b"")
        written.append(unfollowed[0])

    # A `.tf.json` file is not read, but Terraform applies it. An empty copy makes the parser say so, by name.
    json_paths = [path for path in modes
                  if configuration_path(path, (".tf.json",)) and (posixpath.dirname(path) or ".") == directory]
    if len(tf_paths) + len(json_paths) > MAX_FILES:
        raise InputLimitError(f"Input exceeds {MAX_FILES} Terraform files")
    for path in json_paths:
        name = posixpath.basename(path)
        (target / (name if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}", name) else "_not_read.tf.json")).write_bytes(b"")

    for path, content in _module_files(repo, ref, directory, modes=modes, sizes=sizes).items():
        file = target / stored_path(posixpath.relpath(path, directory))
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(content)
    _materialize_variable_files(repo, ref, directory, target)
    return sorted(written)


def _module_files(
    repo: Path,
    ref: str,
    directory: str,
    *,
    modes: Optional[dict[str, str]] = None,
    sizes: Optional[dict[str, int]] = None,
) -> dict[str, bytes]:
    """The `.tf` files of the local modules that `directory` calls at `ref`, by their path in the repository.

    A folder with an unfollowed link or a `.tf.json` file, or with too many files, is left out, so that its call stays unread.
    """
    if modes is None or sizes is None:
        modes, sizes = _tree_entries(repo, ref)
    all_folders, tf_folders = tree_folders(modes.keys())
    read_link = _read_link_target(repo, ref, sizes)
    folders: dict[str, dict[str, str]] = {}
    for path, mode in modes.items():
        if configuration_path(path):
            folders.setdefault(posixpath.dirname(path) or ".", {})[posixpath.basename(path)] = mode
    contents: dict[str, bytes] = {}

    def read(folder: str) -> dict[str, str]:
        files = folders.get(folder, {})
        if "\\" in folder or ":" in folder:
            return {}
        if folder != directory and any(
                not name.endswith(".tf") or "\\" in name or ":" in name or (not mode.startswith("100") and mode != "120000")
                for name, mode in files.items()):
            return {}
        if folder != directory and len(contents) + len(files) > MAX_FILES:
            return {}
        resolved_paths: dict[str, str] = {}
        for name, mode in files.items():
            path = name if folder == "." else f"{folder}/{name}"
            if mode == "120000":
                resolved, reason = resolve_link(path, modes, read_link, folders=all_folders, tf_folders=tf_folders)
                if reason is not None or resolved is None:
                    if folder != directory:
                        return {}
                    continue
                source_path = resolved
            elif mode.startswith("100"):
                source_path = path
            else:
                if folder != directory:
                    return {}
                continue
            if sizes.get(source_path, 0) > MAX_INPUT_BYTES:
                return {}
            resolved_paths[name] = source_path
        texts = {}
        for name, source_path in resolved_paths.items():
            path = name if folder == "." else f"{folder}/{name}"
            contents[path] = _run(repo, ["show", f"{ref}:{source_path}"], binary=True)
            texts[name] = contents[path].decode("utf-8", "replace")
        return texts

    called = called_folders(directory, read)
    return {path: content for path, content in contents.items() if (posixpath.dirname(path) or ".") in called}


def _materialize_variable_files(repo: Path, ref: str, directory: str, target: Path) -> None:
    """Write the `.tfvars` files in and below `directory`, so a change to one is noticed."""
    from blastradius.parser.variable_files import SUFFIXES

    args = ["ls-tree", "-rz", ref] + ([] if directory == "." else ["--", directory])
    for entry in _run(repo, args).split("\0"):
        details, _, path = entry.partition("\t")
        if not path.endswith(SUFFIXES) or not details.startswith("100"):   # regular files only
            continue
        relative = posixpath.relpath(path, directory)
        if "\\" in relative or ":" in relative or ".." in relative.split("/"):
            raise GitAnalysisError(f"Unsafe snapshot filename: {path!r}")
        file = target / relative
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(_run(repo, ["show", f"{ref}:{path}"], binary=True))


def json_declarations(repo: Path, ref: str, directory: str) -> set[str]:
    """Resources and modules in the `.tf.json` files of `directory` at `ref`, which are not analyzed."""
    args = ["ls-tree", "-z", ref] + ([] if directory == "." else ["--", f"{directory}/"])
    found: set[str] = set()
    for entry in _run(repo, args).split("\0"):
        details, _, path = entry.partition("\t")
        if not configuration_path(path, (".tf.json",)) or not details.startswith("100"):
            continue
        try:
            text = _run(repo, ["show", f"{ref}:{path}"])
            check_text_depth(text)
            data = json.loads(text)
        except (ValueError, RecursionError) as error:
            raise GitAnalysisError(f"{path} is not valid JSON") from error
        for block in _blocks(data):
            found.update(f"module.{name}" for module in _blocks(block.get("module")) for name in module)
            found.update(f"{kind}.{name}" for kinds in _blocks(block.get("resource"))
                         for kind, bodies in kinds.items() for body in _blocks(bodies) for name in body)
    return found


def _blocks(value: object) -> List[dict]:
    """Terraform's JSON syntax allows one object or a list of objects for a block."""
    return [item for item in (value if isinstance(value, list) else [value]) if isinstance(item, dict)]


def other_files(repo: Path, ref: str, directory: str, modules: Collection[str] = (), documents: bool = False,
                unused: Container[str] = ()) -> str:
    """A digest of everything under `directory` and `modules` at `ref` except the files that the analysis reads itself.

    `documents` leaves documents out too, and `unused` holds files that nothing uses.

    Those are the `.tf` files directly in these folders, and variable files where `variable_file_paths` finds them.
    """
    args = ["ls-tree", "-rz", ref] + ([] if "." in (directory, *modules) else ["--", directory, *sorted(modules)])
    entries = [
        entry for entry in _run(repo, args).split("\0")
        if entry and not _analyzed(entry.partition("\t")[2], entry[:6], directory, modules)
        and not (documents and is_document(entry.partition("\t")[2], entry[:6])) and entry.partition("\t")[2] not in unused
        and not (entry.startswith("100") and harmless_lock(entry.partition("\t")[2], posixpath.normpath(directory), False))
    ]
    lock = posixpath.normpath(posixpath.join(directory, ".terraform.lock.hcl"))
    for number, entry in enumerate(entries):
        about, _, path = entry.partition("\t")
        if path == lock and about.startswith("100"):
            from blastradius.parser.program import locked_versions

            # A newer provider is no change to what is analyzed. For AWS only within one major version.
            entries[number] = f"{locked_versions(_run(repo, ['cat-file', 'blob', about.split()[2]])) or about}\t{path}"
    return hashlib.sha256("\0".join(sorted(entries)).encode()).hexdigest()


def _whole_tree(repo: Path, sha: str) -> dict[str, tuple[str, str]]:
    """The mode and the Git name of every file, link and submodule of a commit, by its path from the top of `repo`."""
    entries: dict[str, tuple[str, str]] = {}
    for entry in _run(repo, ["ls-tree", "-rz", sha]).split("\0"):
        details, _, path = entry.partition("\t")
        if path:
            mode, _, name = details.split(" ", 2)
            entries[path] = mode, name
    return entries


def file_digests(repo: Path, sha: str, directory: str) -> FileDigests:
    """Every file of the repository at `sha` by its path relative to `directory`, with its Git object name.

    A link is as what it leads to in the repository (`linked_files`), and a submodule as its commit. Any other link counts as
    a link: what it holds is not known.
    """
    whole = not _run(repo, ["rev-parse", "--show-prefix"]).strip()
    entries = _whole_tree(repo, sha)
    names = {path: path if directory == "." else posixpath.relpath(path, directory) for path in entries}
    links = [path for path, (mode, _) in entries.items() if mode == "120000" and can_follow(names[path])]
    followed = linked_files(entries, links[:MAX_FOLLOWED], lambda name: _link_text(repo, name))
    digests = {names[path]: followed[path][1] if path in followed else LINK if mode == "120000"
               else f"{LINK} commit {name}" if mode == "160000" else f"{mode} {name}" for path, (mode, name) in entries.items()}
    return FileDigests(digests, outside=whole, targets={names[path]: target for path, (target, _) in followed.items()})


@lru_cache(maxsize=2 * MAX_FOLLOWED)
def _link_text(repo: Path, name: str) -> Optional[bytes]:
    """Where a link points to, by its Git name, which never gets another text."""
    if int(_run(repo, ["cat-file", "-s", name])) > MAX_LINK_BYTES:
        return None
    return _run(repo, ["cat-file", "blob", name], binary=True)


def _lock_text(repo: Path, sha: str, directory: str, digests: FileDigests) -> Optional[str]:
    """The provider lock file of `directory` at `sha`, None when it is not there. A link is not followed."""
    from blastradius.parser.other_files import LOCK, linked_lock, unread_lock

    if LOCK not in digests.digests:
        return None
    name = f"{sha}:./{posixpath.join(directory, LOCK)}"
    try:
        large = int(_run(repo, ["cat-file", "-s", name])) > MAX_INPUT_BYTES
        content = b"" if large else _run(repo, ["show", name], binary=True)
    except GitAnalysisError:   # a submodule has no content here
        return unread_lock()
    if large:
        return unread_lock("" if digests.digests[LOCK] == LINK else digests.digests[LOCK])
    if digests.digests[LOCK] == LINK:
        return linked_lock(content, digests.digests)
    return content.decode("utf-8", "replace")


def _analyzed(path: str, mode: str, directory: str, modules: Collection[str] = ()) -> bool:
    """Whether the analysis reads this file of the repository itself."""
    from blastradius.parser.variable_files import SUFFIXES, skipped_folder

    if path.endswith(".tf") and not ignored(posixpath.basename(path)):
        return (posixpath.dirname(path) or ".") in (directory, *modules)
    folders = posixpath.dirname(posixpath.relpath(path, directory)).split("/")
    return (path.endswith(SUFFIXES) and mode.startswith("100") and ".." not in folders
            and not any(map(skipped_folder, folders)))


def values_can_differ(repo: Path, base_sha: str, head_sha: str, directory: str) -> bool:
    return bool(values_file(repo, base_sha, head_sha, directory))


def values_file(repo: Path, base_sha: str, head_sha: str, directory: str) -> str:
    """A changed file, anywhere in the repository, can give Terraform other values for its variables.

    That is a variable file that the analysis does not read, or a file that mentions Terraform,
    such as a workflow with `-var`, or a Terraform file of a folder that calls `directory` as a module
    or gives values to such a folder. Both versions of a file count.
    """
    from blastradius.parser.variable_files import (
        LOCAL_SOURCE,
        MENTIONS_VALUES,
        gives_values,
        may_set_values,
        read_by_terragrunt,
    )

    top = Path(_run(repo, ["rev-parse", "--show-toplevel"]).rstrip("\n"))
    directory = posixpath.normpath(posixpath.join(_run(repo, ["rev-parse", "--show-prefix"]).rstrip("\n"), directory))
    fields = _run(top, ["diff-tree", "-r", "-z", "--no-renames", "--ignore-submodules=none", base_sha, head_sha]).split("\0")
    unsure: set[str] = set()
    terraform: set[str] = set()
    for details, path in zip(fields[::2], fields[1::2]):
        modes = details.lstrip(":").split(" ")[:2]
        if all(mode == "000000" or _analyzed(path, mode, directory) for mode in modes):
            continue
        by_name = may_set_values(path)
        if by_name or any(not mode.startswith(("100", "000")) for mode in modes):   # a link or a submodule: not seen
            return path
        if path.endswith(TERRAFORM):
            terraform.add(path)
        elif by_name is None:
            unsure.add(path)
    # A name that is not UTF-8 is not the one that Git knows.
    among = ["."] if len(unsure) > MAX_NAMED or any("\ufffd" in path for path in unsure) else [f":(literal){path}" for path in sorted(unsure)]
    for sha in (base_sha, head_sha):
        if unsure and read_by_terragrunt(unsure, _run(top, ["ls-tree", "-rz", "--name-only", sha]).split("\0")):
            return sorted(unsure)[0]
        mentioning = sorted(unsure.intersection(_searched(top, sha, MENTIONS_VALUES, among))) if unsure else []
        if mentioning:
            return mentioning[0]
    if not terraform:
        return ""
    same: dict[str, str] = {}   # the text of a file that the change does not touch is read once
    sides = []
    all_links: set[str] = set()
    for sha in (base_sha, head_sha):
        links = [path for details, _, path in (entry.partition("\t") for entry in _run(top, ["ls-tree", "-rz", sha]).split("\0"))
                 if details.startswith("120000")]   # `git grep` leaves them out
        all_links.update(links)
        calling = [path for path in [*_searched(top, sha, LOCAL_SOURCE, [f"*{ending}" for ending in TERRAFORM]), *links]
                   if path.endswith(TERRAFORM) and (posixpath.dirname(path) or ".") != directory]
        texts = {path: same.get(path) or _run(top, ["show", f"{sha}:{path}"]) for path in calling}
        same = {path: text for path, text in texts.items() if path not in terraform}
        sides.append(texts)
    found = gives_values(sides, directory, terraform, all_links)
    if not found or len(terraform) > MAX_COMPARED or not terraform.isdisjoint(all_links):
        return found
    # A file in which only comments or its layout changed gives the values that it gave before.
    trees = [_whole_tree(top, sha) for sha in (base_sha, head_sha)]
    same_text = {path for path in terraform if all(path in tree for tree in trees)
                 and same_code(*(_run(top, ["cat-file", "blob", tree[path][1]]) for tree in trees))}
    return gives_values(sides, directory, terraform, all_links, same_text)


def only_read_files_differ(repo: Path, base_sha: str, head_sha: str, directory: str, base_modules: Collection[str],
                           head_modules: Collection[str], documents: bool, remote: bool = False, lock: bool = False,
                           whole: bool = False, unused: Container[str] = ()) -> bool:
    """Whether the analysis read every changed file of the repository itself. `documents` leaves documents out, and
    `unused` holds files that the code certainly does not use.

    `lock` says that the provider lock file of `directory` changed only as `same_providers` allows; that of another
    folder is not used here. With `remote` a variable file that Terraform does not load by itself is not enough: see `calls_remote_module`.

    `whole` says that every local module was read: then a `.tf` file of another folder is not a part of the analyzed
    code. Whether such a file gives it other values is the question of `values_file`.

    A module folder can be read on one side only, for example because a link was added to it.
    """
    inside = _run(repo, ["rev-parse", "--show-prefix"]).rstrip("\n")
    top = Path(_run(repo, ["rev-parse", "--show-toplevel"]).rstrip("\n"))

    def from_top(folder: str) -> str:
        return posixpath.normpath(posixpath.join(inside, folder))

    root, sides = from_top(directory), [{from_top(m) for m in modules} for modules in (base_modules, head_modules)]
    fields = _run(top, ["diff-tree", "-r", "-z", "--no-renames", "--ignore-submodules=none", base_sha, head_sha]).split("\0")
    return all(mode == "000000" or mode.startswith("100") and _analyzed(path, mode, root, modules)
               and not (remote and passed_by_name(path, root))
               or documents and is_document(path, mode) or path in unused
               or whole and mode.startswith("100") and path.endswith(".tf")
               and (posixpath.dirname(path) or ".") not in {root, *sides[0], *sides[1]}
               or mode.startswith("100") and harmless_lock(path, root, lock)
               for details, path in zip(fields[::2], fields[1::2])
               for mode, modules in zip(details.lstrip(":").split(" ")[:2], sides))


def _changes_other_terraform(repo: Path, base_sha: str, head_sha: str) -> bool:
    """Whether a Terraform file that the base commit has, in any folder, is changed, moved or gone."""
    top = Path(_run(repo, ["rev-parse", "--show-toplevel"]).rstrip("\n"))
    fields = _run(top, ["diff-tree", "-r", "-z", "--no-renames", base_sha, head_sha]).split("\0")
    return any(path.endswith((".tf", ".tf.json")) and not details.startswith(":000000") for details, path in zip(fields[::2], fields[1::2]))


def harmless_lock(path: str, directory: str, same: bool) -> bool:
    return posixpath.basename(path) == ".terraform.lock.hcl" and (same or posixpath.dirname(path) != directory.removeprefix("."))


# The source of a module that is not in this repository. `hashicorp/aws` is a provider.
_REMOTE_MODULE = re.compile(r'\bsource"?\s*[=:]\s*"(?!\.{1,2}/|(?:[\w-]+(?:\.[\w-]+)+/)?[\w-]+/[\w-]+")')


def calls_remote_module(texts: Iterable[str]) -> bool:
    """Whether the code calls a module that is not read. It can get a folder and read every variable file in it."""
    return any(map(_REMOTE_MODULE.search, texts))


def passed_by_name(path: str, directory: str) -> bool:
    """Whether this variable file has a value for Terraform in `directory` only when somebody names it."""
    name = posixpath.basename(path)
    return path.endswith((".tfvars", ".tfvars.json")) and not (
        (posixpath.dirname(path) or ".") == directory
        and (name in ("terraform.tfvars", "terraform.tfvars.json") or name.endswith((".auto.tfvars", ".auto.tfvars.json"))))


_READS = re.compile(r"\b(?:templatefile|file(?:base64\w*|exists|set|md5|sha\w+)?)\s*(?=[(#/])")
_NAME = r'(?:\$\{\s*path\.(?:module|root|cwd)\s*\}/)?[^"$%\\]*\.\w+"'
_READS_ONE = re.compile(rf'\bfile(?:base64\w*|exists|md5|sha\w+)?\s*\(\s*"{_NAME}\s*\)')
_READS_TEMPLATE = re.compile(rf'\btemplatefile\s*\(\s*"{_NAME}\s*,')
_READS_INTERP = re.compile(r'\bfile(?:base64\w*|exists|md5|sha\w+)?\s*\(\s*("[^"\r\n]*")\s*,?\s*\)')
_READS_INTERP_TEMPLATE = re.compile(r'\btemplatefile\s*\(\s*("[^"\r\n]*")\s*,')
_FOLDER = re.compile(r"\bpath\s*\.\s*(?:module|root|cwd)\b")
_IN_A_NAME = re.compile(r'"\$\{\s*path\.(?:module|root|cwd)\s*\}/[^"$%\\]*\.\w+"')
# A Terraform file or a lock file that is named in the code, and functions of a provider.
_CODE_AS_DATA = re.compile(r'\.tf(?:vars)?(?:\.json)?["/\\]|\.lock\.hcl\b|provider::', re.IGNORECASE)
_A_DOCUMENT = re.compile(r'\.md\b|"(?:docs|\.github)(?:/[^"]*)?"', re.IGNORECASE)
# `"./policies"`, but not `source = "./module"` or `"./policy.json"`.
_A_FOLDER = re.compile(r'(?<!source)(?<!source")(?<!\s)\s*[=:,(\[]\s*"\.{1,2}(?:/(?![^"]*\.\w+")[^"]*)?"')
_A_DOT = re.compile(r'\s*[,(]\s*"\.{1,2}"')   # `split(".", name)`
# Every other type can read a file or run a program that does. A block starts on a new line or after a comment.
_REMOTE_STATE = re.compile(
    r'(?:^|\*/)[ \t]*data[ \t]*"?terraform_remote_state"?[ \t]+"?[\w-]+"?[ \t]*\{'
    r'(?:[ \t]*(?:\r?\n|[a-z_][a-z0-9_]*[ \t]*=[ \t]*"[^"\n]*"[ \t]*\r?\n))*'
    r'[ \t]*backend[ \t]*=[ \t]*"(?!local")[a-z0-9]+"[ \t]*(?=\r?\n|$|#|//|/\*)',
    re.MULTILINE,
)
_OTHER_TYPE = (r'[ \t]*(?:/\*|(?:"|(?<=[ \t])(?=\w))'
               r'(?!(?:aws|awscc|random|tls|time|null)_|terraform_data\b|archive_file\b))')
_OTHER_DATA = re.compile(rf"(?:^|\*/)[ \t]*data{_OTHER_TYPE}", re.MULTILINE)
_CAN_READ = re.compile(rf"(?:^|\*/)[ \t]*(?:provisioner\b|resource{_OTHER_TYPE})", re.MULTILINE)


# Words of a comment can look like a file that is read. Text with `${` can belong to a template instead.
_COMMENT = re.compile(r"""^[ \t]*(?:#|//)(?:(?![$%]\{)[^\n])*$|(?<=[ \t])(?:#|//)[^\n"$%]*$""", re.MULTILINE)
# Data sources that ask a service: they get no file of the repository. `external` runs a program, which can read any.
_ASKS_A_SERVICE = re.compile(
    r'(?:^|\*/)[ \t]*data[ \t]*"?(?:http|(?:azuread|azurerm|cloudflare|cloudinit|datadog|dns|fastly|github|gitlab|google|'
    r'kubernetes|newrelic|okta|onepassword|opsgenie|pagerduty|tfe|vault)_\w+)"?(?=[ \t]+"?[\w-]+"?[ \t]*\{)', re.MULTILINE)
_EXTERNAL = re.compile(r'(?:^|\*/)[ \t]*data[ \t]*"?external"?(?=[ \t]+"?[\w-]+"?[ \t]*\{)', re.MULTILINE)
# `template` gets a text; `filename` is an old setting that reads a file itself.
_TEMPLATE = re.compile(r'^[ \t]*data[ \t]*"?template_file"?(?=[ \t]+"?[\w-]+"?[ \t]*\{(?:(?!\bfilename\b|^\})[\s\S])*^\})', re.MULTILINE)
# `fileset(folder, "*.json")` lists no Terraform file, and `"rules/${name}.json"` is none.
_LISTS_OTHERS = re.compile(r'\bfileset\s*\(\s*[^(),\n]*,\s*"[^"${}\\\n]*\.(?!tf|hcl)\w+"\s*\)', re.IGNORECASE)
_OTHER_ENDING = re.compile(r'"[^"\\\n]*\}[^"\\${}%*?\n]*\.(?!tf|hcl)\w+"', re.IGNORECASE)
_IN_A_FOLDER = re.compile(r'"(?:[^"\\\n]*/)?([\w-][\w.-]*)/\$\{[^"{}\n]*\}"')


def _names_no_terraform(argument: str, folders: Container[str]) -> bool:
    """Whether a quoted path with a changing part is certainly no Terraform file: by its ending, or by a
    folder whose name no folder with Terraform files has."""
    if _OTHER_ENDING.fullmatch(argument):
        return ".tf" not in argument.casefold()
    found = _IN_A_FOLDER.fullmatch(argument)
    return bool(found) and found[1] not in folders


# Every text between two quotes. Quotes inside `${...}` would hide the end of a name, so each quote starts one.
_BETWEEN_QUOTES = re.compile(r'(?="([^"\n]*)")')
_THE_SOURCE = re.compile(r'\bsource\s*=\s*"[^"\n]*"')
_FORMATTED = re.compile(r"%[a-z]")   # `format("lambda-%s", name)`
_FROM_A_PLACE = re.compile(r"\$\{\s*path\.(?:module|root|(cwd))\s*\}/")


def names_a_folder(files: Mapping[str, str], root: str, folders: Iterable[str]) -> bool:
    """Whether a text in this code can be the path of one of these `folders`, or of a folder that holds one.

    A module gets a folder as `"src"` or `"../lambda.v2"`, and packs what is in it. The name can start at the file, at the
    analyzed folder `root` or, with `path.cwd`, at the top. Where a part of it is computed, the part that is written counts:
    how the path begins, and how it ends.
    """
    above = {"/".join(steps[:n]) for steps in (folder.split("/") for folder in folders) for n in range(1, len(steps) + 1)} - {"."}
    endings = {"/".join(steps[n:]) for steps in (path.split("/") for path in above) for n in range(len(steps))}
    if not above:
        return False
    ordered = sorted(above)

    def begins(written: str) -> bool:
        place = bisect_left(ordered, written)
        return ordered[place:place + 1] != [] and ordered[place].startswith(written)

    @cache
    def inside(base: str) -> set[str]:
        """How the paths of the folders in `base` can end after a computed part of a name there."""
        below = above if base == "." else {path[len(base) + 1:] for path in above if path.startswith(base + "/")}
        return {path[n:] for path in below for n in range(1, len(path.partition("/")[0]))}

    for path, text in files.items():
        for name in set(_BETWEEN_QUOTES.findall(_THE_SOURCE.sub("", text))):
            place = _FROM_A_PLACE.match(name)
            name = _FORMATTED.sub("${}", name[place.end():] if place else name)
            bases = [posixpath.dirname(path), root, *([""] if place and place[1] else [])]
            start, computed, _ = name.partition("${")
            if not computed and "}" in name:   # the end of `"${lookup(var.m, "a")}-lambda"`
                start = ""
            starts = re.search(r"\w", start)
            if starts:
                written = [posixpath.normpath(posixpath.join(base, start)) for base in bases]
                if any(map(begins if computed else above.__contains__, written)):
                    return True
            _, computed, end = name.rpartition("}")
            if computed and re.search(r"\w", end):
                end = posixpath.normpath(end)
                if end.startswith("/"):
                    if re.sub(r"^/(?:\.\./)*", "", end) in endings:
                        return True
                elif not starts and any(end in inside(posixpath.normpath(posixpath.join(base, start.rpartition("/")[0]))) for base in bases):
                    return True
    return False


def other_code_unused(files: Mapping[str, str], root: str = ".", changed: Iterable[str] = ()) -> bool:
    """Whether a `.tf` file of another folder is certainly no part of this code (`files`: texts by their path in the repository).

    Every local module must be here. This comes on top of `reads_other_files_only`, which trusts a folder name
    in `file("rules/${name}")`: a name with `../` in it leaves that folder. Nothing may be given a whole folder:
    `archive_file` packs the `.tf` files in it too. `changed` holds the folders of the files in question.
    """
    others = set(changed) - {posixpath.dirname(path) or "." for path in files}
    return all_modules_read(files) and not names_a_folder(files, posixpath.normpath(root), others) and not any(
        reads_files(text) or any(not _A_DOT.match(found[0]) for found in _A_FOLDER.finditer(text)) or len(_FOLDER.findall(text)) != len(_IN_A_NAME.findall(text))
        or any(_IN_A_FOLDER.fullmatch(read[1]) for pattern in (_READS_INTERP, _READS_INTERP_TEMPLATE) for read in pattern.finditer(text))
        for text in files.values())


def _has_safe_literal_suffix(arg: str) -> bool:
    """Whether a quoted path ends with `/<literal>` that can never be a Terraform or variable file."""
    if len(arg) < 3 or arg[0] != '"' or arg[-1] != '"':
        return False
    inner = arg[1:-1]
    if ".." in inner or "\\" in inner:
        return False
    slash = inner.rfind("/")
    if slash < 0:
        return False
    suffix = inner[slash + 1:]
    if not suffix or suffix in (".", ".."):
        return False
    if any(ch in suffix for ch in ("$", "%", "{", "}", '"', "*", "?", "\r", "\n")):
        return False
    return ".tf" not in suffix.casefold() and not suffix.casefold().endswith(".hcl")


def reads_other_files_only(texts: Iterable[str], entries: Iterable[tuple[str, str]], documents: bool = True,
                           programs: bool = False) -> bool:
    """Whether Terraform certainly uses no Terraform file as data and, with `documents`, no document.

    Every file that the code (`texts`) reads must have its name written there, and that name must
    not be one of these. A data source of another provider can read any file. So can a program, a
    template or a module that gets a folder; for them only documents are thought of, because
    nobody keeps values for them in a `.tf` file.
    Behind a link (`entries` holds the path and mode of every file in the repository) can be any
    file; one with the name of a document (`AGENTS.md`) is fine when the code names no document,
    and a `.tf` link is already read as Terraform.
    Terraform code in `docs/` can use its texts.
    `programs` says that the programs of `data "external"` read no Terraform file (`programs_read_none`).
    """
    entries = list(entries)
    # A submodule holds files of another repository. When it changed, `only_read_files_differ` says so.
    links = [(path, mode) for path, mode in entries if not mode.startswith("100") and (documents or mode != "160000")]
    folders = {part for path, _ in entries if ".tf" in posixpath.basename(path).casefold() or path.endswith(".terraform.lock.hcl")
               for part in posixpath.dirname(path).split("/")}
    if any(mode != "120000" or not path.lower().endswith((".md", ".tf")) for path, mode in links) or documents and any(
            path.startswith("docs/") and path.lower().endswith((".tf", ".tf.json")) for path, _ in entries):
        return False
    md_links = any(path.lower().endswith(".md") for path, _ in links)

    def certain(text: str) -> bool:
        if not documents:
            text = _ASKS_A_SERVICE.sub("", _LISTS_OTHERS.sub("", _COMMENT.sub("", text)))
            text = _TEMPLATE.sub("", text)
            if programs:
                text = _EXTERNAL.sub("", text)
        reads, named = len(_READS.findall(text)), len(_READS_ONE.findall(text))
        if _CODE_AS_DATA.search(text) or _OTHER_DATA.search(_REMOTE_STATE.sub("", text)) or md_links and _A_DOCUMENT.search(text):
            return False
        if not documents:
            safe_reads = sum(
                1 for match in _READS_INTERP.finditer(text)
                if _READS_ONE.fullmatch(match[0]) or _has_safe_literal_suffix(match[1]) or _names_no_terraform(match[1], folders)
            )
            safe_templates = sum(
                1 for match in _READS_INTERP_TEMPLATE.finditer(text)
                if _READS_TEMPLATE.fullmatch(match[0]) or _has_safe_literal_suffix(match[1]) or _names_no_terraform(match[1], folders)
            )
            return reads == safe_reads + safe_templates
        return reads == named and len(_FOLDER.findall(text)) == len(_IN_A_NAME.findall(text)) and not any(
            pattern.search(text) for pattern in (_A_DOCUMENT, _A_FOLDER, _CAN_READ))

    return all(map(certain, texts))


def _searched(top: Path, sha: str, pattern: str, among: Sequence[str]) -> list[str]:
    """The files at `sha` that contain `pattern`, among those that these path patterns of Git name.

    To search the whole of a large repository takes many seconds.
    """
    found = _run(top, ["grep", "-l", "-z", "-i", "--full-name", "-E", "-e", pattern, sha, "--", *among]).split("\0")
    return [entry.partition(":")[2] for entry in found if entry]


def _texts(repo: Path, tree: Mapping[str, tuple[str, str]], paths: Collection[str]) -> dict[str, str]:
    """The texts of files by their path. One that is too large is left out."""
    return {path: _run(repo, ["cat-file", "blob", tree[path][1]]) for path in paths
            if int(_run(repo, ["cat-file", "-s", tree[path][1]])) <= MAX_READ_BYTES}


@dataclass
class GitComparison:
    """Two materialized Terraform snapshots plus what changed between them."""

    repo: Path
    base_ref: str
    head_ref: str
    base_sha: str
    head_sha: str
    terraform_dir: str
    before_dir: Path
    after_dir: Path
    base_files: List[str] = field(default_factory=list)
    # A file beside the Terraform files differs between the refs. Terraform can read such a
    # file (a policy document, an archive) and the analysis does not.
    other_files_changed: bool = False
    # A file anywhere in the repository that can give variables other values differs; `values_file` is one of them.
    values_can_differ: bool = False
    values_file: str = ""
    # The provider lock file of the Terraform folder on both sides. None when it is not there.
    base_lock: Optional[str] = None
    head_lock: Optional[str] = None
    # Every file that differs, anywhere in the repository, was read or is a document that Terraform does not use.
    same_files: bool = False
    head_files: List[str] = field(default_factory=list)
    # Every file of the repository on both sides, so that a changed script is noticed.
    base_digests: Optional[FileDigests] = None
    head_digests: Optional[FileDigests] = None
    # Blocking diagnostics from materialization (such as unfollowed symlinks).
    base_diagnostics: List[Diagnostic] = field(default_factory=list)
    head_diagnostics: List[Diagnostic] = field(default_factory=list)

    @property
    def added_files(self) -> List[str]:
        return sorted(set(self.head_files) - set(self.base_files))

    @property
    def removed_files(self) -> List[str]:
        return sorted(set(self.base_files) - set(self.head_files))

    @property
    def common_files(self) -> List[str]:
        return sorted(set(self.base_files) & set(self.head_files))

    @property
    def summary(self) -> str:
        parts = [f"{self.base_ref} -> {self.head_ref}", f"dir: {self.terraform_dir}"]
        if self.added_files:
            parts.append(f"added: {', '.join(self.added_files)}")
        if self.removed_files:
            parts.append(f"removed: {', '.join(self.removed_files)}")
        return " | ".join(parts)


def base_policy(comparison: GitComparison):
    return policy_at_ref(comparison.repo, comparison.base_sha)


def policy_at_ref(repo, base_sha):
    import yaml

    from blastradius.policy import POLICY_FILENAMES, Policy, PolicyError, load_policy_data

    paths = _run(repo, [
        "ls-tree", "-rz", "--name-only", base_sha
    ]).split("\0")
    for filename in POLICY_FILENAMES:
        if filename not in paths:
            continue
        text = _run(repo, ["show", f"{base_sha}:{filename}"])
        try:
            return load_policy_data(yaml.safe_load(text), f"{base_sha}:{filename}")
        except yaml.YAMLError as error:
            raise PolicyError(f"Invalid policy at base ref: {error}") from error
    return Policy()


def prepare_comparison(
    repo: Path | str,
    base_ref: str,
    head_ref: str,
    workdir: Path | str,
    terraform_dir: Optional[str] = None,
) -> GitComparison:
    """Materialize both refs into `workdir` and describe the change.

    Raises a `GitAnalysisError` subclass with an actionable message for every
    expected failure: not a repo, unknown ref, no Terraform, or an ambiguous
    Terraform directory.
    """
    repository = require_repository(repo)
    base_sha = resolve_ref(repository, base_ref)
    head_sha = resolve_ref(repository, head_ref)

    directory = _select_directory(
        repository, base_sha, head_sha, terraform_dir or policy_at_ref(repository, base_sha).terraform_dir
    )

    root = Path(workdir)
    before_dir = root / "before"
    after_dir = root / "after"
    base_diagnostics: List[Diagnostic] = []
    head_diagnostics: List[Diagnostic] = []
    base_files = materialize(repository, base_sha, directory, before_dir, diagnostics=base_diagnostics)
    head_files = materialize(repository, head_sha, directory, after_dir, diagnostics=head_diagnostics)

    if not base_files and not head_files:
        raise NoTerraformFiles(
            f"No .tf files in '{directory}' at either {base_ref} or {head_ref}"
        )
    # A new folder, or one that is removed: the other side is an empty configuration.
    for side, files, others in ((before_dir, base_files, head_files), (after_dir, head_files, base_files)):
        if not files:
            (side / others[0]).write_bytes(b"")

    if not base_files and _changes_other_terraform(repository, base_sha, head_sha):
        head_diagnostics.append(Diagnostic(MAY_HAVE_MOVED, MOVED_MESSAGE))
    base_read, head_read = (_module_files(repository, sha, directory) for sha in (base_sha, head_sha))
    base_modules, head_modules = ({posixpath.dirname(path) or "." for path in read} for read in (base_read, head_read))
    top = Path(_run(repository, ["rev-parse", "--show-toplevel"]).rstrip("\n"))
    inside = _run(repository, ["rev-parse", "--show-prefix"]).rstrip("\n")
    trees = [_whole_tree(top, sha) for sha in (base_sha, head_sha)]
    changed = {posixpath.relpath(posixpath.dirname(path) or ".", inside or ".") for path in trees[0].keys() | trees[1].keys()
               if path.endswith(".tf") and trees[0].get(path) != trees[1].get(path)}
    code = [{**{path: content.decode("utf-8", "replace") for path, content in read.items()},
             **{posixpath.normpath(posixpath.join(directory, name)): (side / name).read_text(encoding="utf-8", errors="replace")
                for name in names if (side / name).is_file()}}
            for read, side, names in ((base_read, before_dir, base_files), (head_read, after_dir, head_files))]
    # A `.tf.json` file is not read, and it can call any folder.
    all_read = not any([*before_dir.glob("*.tf.json"), *after_dir.glob("*.tf.json")])
    modules = base_modules | head_modules
    texts = [path.read_text(encoding="utf-8", errors="replace") for path in root.rglob("*") if path.is_file()]
    entries = [(path, mode) for tree in trees for path, (mode, _) in tree.items()]
    documents = reads_other_files_only(texts, entries)
    changed_by = values_file(repository, base_sha, head_sha, directory)
    base_digests, head_digests = (file_digests(repository, sha, directory) for sha in (base_sha, head_sha))
    beside = Beside() if inside or not all_read else files_beside(
        code, directory, trees, (base_digests, head_digests), [partial(_texts, repository, tree) for tree in trees])
    whole = all_read and (beside.no_code_read and all(map(all_modules_read, code))
                          or all(other_code_unused(files, directory, changed) for files in code))
    base_digests, head_digests = (without(digests, beside.unused, directory) for digests in (base_digests, head_digests))
    base_lock, head_lock = _lock_text(repository, base_sha, directory, base_digests), _lock_text(repository, head_sha, directory, head_digests)
    return GitComparison(
        repo=repository,
        base_ref=base_ref,
        head_ref=head_ref,
        base_sha=base_sha,
        head_sha=head_sha,
        terraform_dir=directory,
        before_dir=before_dir,
        after_dir=after_dir,
        base_files=base_files,
        head_files=head_files,
        other_files_changed=(other_files(repository, base_sha, directory, modules, documents, beside.unused)
                             != other_files(repository, head_sha, directory, modules, documents, beside.unused)),
        values_can_differ=bool(changed_by),
        values_file=changed_by,
        base_lock=base_lock,
        head_lock=head_lock,
        same_files=not (base_diagnostics or head_diagnostics) and not beside.link_used and (
            beside.no_code_read or reads_other_files_only(texts, [
                entry for entry in entries if entry[0] not in beside.harmless_links], documents=False, programs=beside.programs)
        ) and only_read_files_differ(
            repository, base_sha, head_sha, directory, base_modules, head_modules, documents,
            calls_remote_module(texts), same_providers(base_lock, head_lock), whole, beside.unused),
        base_digests=base_digests,
        head_digests=head_digests,
        base_diagnostics=base_diagnostics,
        head_diagnostics=head_diagnostics,
    )
