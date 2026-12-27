"""Resolve symbolic links inside a single Git commit tree without touching the filesystem."""

from __future__ import annotations

import hashlib
import posixpath
from collections.abc import Callable, Collection, Mapping
from typing import Optional

from blastradius.parser.file_names import configuration_path

UNFOLLOWED_LINK = "UNFOLLOWED_LINK"
MAX_LINK_HOPS = 16
MAX_LINK_BYTES = 4096


def tree_folders(paths: Collection[str]) -> tuple[set[str], set[str]]:
    """All folders present in a commit tree, and those that directly hold a `.tf` file."""
    folders: set[str] = set()
    tf_folders: set[str] = set()
    for path in paths:
        parent = posixpath.dirname(path)
        if configuration_path(path, (".tf",)):
            tf_folders.add(parent or ".")
        while parent:
            if parent in folders:
                break
            folders.add(parent)
            parent = posixpath.dirname(parent)
    return folders, tf_folders


def _decode_target(raw: bytes, link_path: str) -> tuple[Optional[str], Optional[str]]:
    if len(raw) > MAX_LINK_BYTES:
        return None, f"Link {link_path} target exceeds size limit and was not followed."
    if not raw or b"\x00" in raw:
        return None, f"Link {link_path} has an invalid target and was not followed."
    try:
        target = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, f"Link {link_path} has a non-UTF-8 target and was not followed."
    if "\n" in target or "\r" in target or "\\" in target:
        return None, f"Link {link_path} has an unsupported target path and was not followed."
    if target.startswith("/"):
        return None, f"Link {link_path} leaves the repository and was not followed."
    return target, None


def linked_files(
    entries: Mapping[str, tuple[str, str]], links: Collection[str], read: Callable[[str], Optional[bytes]],
) -> dict[str, tuple[str, str]]:
    """`{link: (where it leads to, digest of what is there)}` for the symbolic `links` of a commit.

    Two digests are the same only when the link leads to the same, unchanged file or folder. A link that leads to nothing
    in this commit is left out, and so is one to a folder with more links in it, other than the link itself (`docs/docs`,
    which leads to `docs`). `entries` has the mode and the Git name of every path; `read` gives the text of a link by its Git name, None when it was not read.
    """
    if not links:
        return {}
    modes = {path: mode for path, (mode, _) in entries.items()}
    folders, tf_folders = tree_folders(modes)
    found: dict[str, tuple[str, str]] = {}
    for link in links:
        # A text that was not read is an empty one here, and an empty link is not followed.
        path, _ = resolve_link(link, modes, lambda path: read(entries[path][1]) or b"", folders=folders, tf_folders=tf_folders,
                               folder=True)
        if path is None:
            continue
        there = [path] if path in entries else [entry for entry in entries if path == "." or entry.startswith(path + "/")]
        inside = [f"{' '.join(entries[entry])} {entry}" for entry in there]
        if path in entries or not any(entries[entry][0] in ("120000", "160000") and entry != link for entry in there):
            found[link] = path, "link to " + hashlib.sha256("\0".join([path, *sorted(inside)]).encode("utf-8", "surrogateescape")).hexdigest()
    return found


def resolve_link(
    link_path: str,
    entries: Mapping[str, str],
    read_target: Callable[[str], bytes],
    *,
    folders: Optional[Collection[str]] = None,
    tf_folders: Optional[Collection[str]] = None,
    folder: bool = False,
) -> tuple[Optional[str], Optional[str]]:
    """Resolve `link_path` (mode `120000`) inside a single commit tree.

    Returns `(resolved_file_path, None)` when the link resolves to a regular file (`100*`)
    in the same repository, or `(None, reason)` when it must not be followed (leaves the
    repository, points to a folder, makes a circle, points to a missing file or submodule,
    or exceeds `MAX_LINK_HOPS`). With `folder` a link to a folder is followed too.
    """
    if folders is None or tf_folders is None:
        folders, tf_folders = tree_folders(entries.keys())

    def not_followed(why: str) -> tuple[None, str]:
        return None, f"Link {link_path} {why} and was not followed."

    # One part of the path at a time, as the operating system does: a link is replaced by its target
    # before the next part counts, so that `..` leaves the folder that the link led to.
    parent, _, name = link_path.rpartition("/")
    done = parent.split("/") if parent else []   # always a folder of this commit
    waiting = [name]
    seen: set[tuple[str, tuple[str, ...]]] = set()
    hops = 0
    while waiting:
        part = waiting.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if not done:
                return not_followed("leaves the repository")
            done.pop()
            continue
        path = "/".join([*done, part])
        mode = entries.get(path)
        if mode == "120000":
            if (path, tuple(waiting)) in seen:
                return not_followed("makes a circle")
            seen.add((path, tuple(waiting)))
            hops += 1
            if hops > MAX_LINK_HOPS:
                return not_followed("follows too many links")
            target, error = _decode_target(read_target(path), link_path)
            if target is None:
                return None, error
            waiting = target.split("/") + waiting
        elif mode == "160000":
            return not_followed("points into a Git submodule" if waiting else "points to a Git submodule")
        elif mode is not None:
            if waiting:   # `file.tf/` and `file.tf/..` are not files
                return not_followed("points to a missing file")
            if mode.startswith("100"):
                return path, None
            return not_followed("does not point to a regular file")
        elif path in folders:
            done.append(part)
        else:
            return not_followed("points to a missing folder" if waiting else "points to a missing file")
    if folder:
        return "/".join(done) or ".", None
    if ("/".join(done) or ".") in tf_folders:
        return not_followed("points to a folder of .tf files")
    return not_followed("points to a folder")
