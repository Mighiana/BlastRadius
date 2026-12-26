"""Resolve symbolic links inside a single Git commit tree without touching the filesystem."""

from __future__ import annotations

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


def resolve_link(
    link_path: str,
    entries: Mapping[str, str],
    read_target: Callable[[str], bytes],
    *,
    folders: Optional[Collection[str]] = None,
    tf_folders: Optional[Collection[str]] = None,
) -> tuple[Optional[str], Optional[str]]:
    """Resolve `link_path` (mode `120000`) inside a single commit tree.

    Returns `(resolved_file_path, None)` when the link resolves to a regular file (`100*`)
    in the same repository, or `(None, reason)` when it must not be followed (leaves the
    repository, points to a folder, makes a circle, points to a missing file or submodule,
    or exceeds `MAX_LINK_HOPS`).
    """
    if folders is None or tf_folders is None:
        folders, tf_folders = tree_folders(entries.keys())

    hops = 0

    def walk(current: str, visited: set[str]) -> tuple[Optional[str], Optional[str]]:
        nonlocal hops
        while True:
            raw = read_target(current)
            target, error = _decode_target(raw, link_path)
            if error or target is None:
                return None, error

            parent = posixpath.dirname(current)
            parts = parent.split("/") if parent else []
            segments = [seg for seg in target.split("/") if seg not in ("", ".")]
            resolved_dir_parts: list[str] = list(parts)

            for index, seg in enumerate(segments):
                if seg == "..":
                    if not resolved_dir_parts:
                        return None, f"Link {link_path} leaves the repository and was not followed."
                    resolved_dir_parts.pop()
                    continue
                resolved_dir_parts.append(seg)
                prefix = "/".join(resolved_dir_parts)
                is_last = index == len(segments) - 1
                if not is_last:
                    prefix_mode = entries.get(prefix)
                    if prefix_mode == "160000":
                        return None, f"Link {link_path} points into a Git submodule and was not followed."
                    if prefix_mode == "120000":
                        if prefix in visited:
                            return None, f"Link {link_path} makes a circle and was not followed."
                        hops += 1
                        if hops > MAX_LINK_HOPS:
                            return None, f"Link {link_path} follows too many links and was not followed."
                        dir_target, dir_error = _resolve_dir_link(prefix, visited | {prefix})
                        if dir_error is not None:
                            return None, dir_error
                        resolved_dir_parts = dir_target.split("/") if dir_target else []

            resolved = "/".join(resolved_dir_parts)
            if not resolved or resolved in folders:
                folder_key = resolved or "."
                if folder_key in tf_folders:
                    return None, f"Link {link_path} points to a folder of .tf files and was not followed."
                return None, f"Link {link_path} points to a folder and was not followed."
            if resolved in visited:
                return None, f"Link {link_path} makes a circle and was not followed."
            mode = entries.get(resolved)
            if mode is None:
                return None, f"Link {link_path} points to a missing file and was not followed."
            if mode == "160000":
                return None, f"Link {link_path} points to a Git submodule and was not followed."
            if mode == "120000":
                hops += 1
                if hops > MAX_LINK_HOPS:
                    return None, f"Link {link_path} follows too many links and was not followed."
                visited = visited | {resolved}
                current = resolved
                continue
            if mode.startswith("100"):
                return resolved, None
            return None, f"Link {link_path} does not point to a regular file and was not followed."

    def _resolve_dir_link(dir_link: str, visited: set[str]) -> tuple[Optional[str], Optional[str]]:
        nonlocal hops
        current = dir_link
        while True:
            raw = read_target(current)
            target, error = _decode_target(raw, link_path)
            if error or target is None:
                return None, error
            parent = posixpath.dirname(current)
            parts = parent.split("/") if parent else []
            for seg in target.split("/"):
                if seg in ("", "."):
                    continue
                if seg == "..":
                    if not parts:
                        return None, f"Link {link_path} leaves the repository and was not followed."
                    parts.pop()
                else:
                    parts.append(seg)
            resolved = "/".join(parts)
            if resolved in visited:
                return None, f"Link {link_path} makes a circle and was not followed."
            mode = entries.get(resolved)
            if mode == "160000":
                return None, f"Link {link_path} points into a Git submodule and was not followed."
            if mode == "120000":
                hops += 1
                if hops > MAX_LINK_HOPS:
                    return None, f"Link {link_path} follows too many links and was not followed."
                visited = visited | {resolved}
                current = resolved
                continue
            if not resolved or resolved in folders:
                return resolved, None
            return None, f"Link {link_path} points to a missing folder and was not followed."

    return walk(link_path, {link_path})
