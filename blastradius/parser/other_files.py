"""Files beside the Terraform files that the analysis does not read, but that other tools use.

OpenTofu reads `*.tofu` and `*.tofu.json` files, and prefers `main.tofu` over a `main.tf` of the
same name. Terragrunt runs Terraform with the `inputs` of `terragrunt.hcl` as variables.
`terraform init` installs the provider versions of `.terraform.lock.hcl`. Only the Terraform
folder itself is looked at, and for OpenTofu files also the folders of its local modules. Only names
and digests are read, apart from the lock file.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from blastradius.brand import NAME
from blastradius.parser.file_names import ignored
from blastradius.parser.limits import MAX_INPUT_BYTES
from blastradius.parser.models import Diagnostic

LOCK = ".terraform.lock.hcl"
MAX_NAMED = 256   # files that are listed when a change is too large to list all
TERRAGRUNT = ("terragrunt.hcl", "terragrunt.hcl.json")
OPENTOFU_FILE = "OPENTOFU_FILE"
TERRAGRUNT_FILE = "TERRAGRUNT_FILE"
MAY_HAVE_MOVED = "TERRAFORM_MAY_HAVE_MOVED"
MOVED_MESSAGE = ("This folder had no Terraform files before, and the change also edits or removes Terraform files of another "
                 "folder. Parts may have moved from there. Everything here counts as new, so what a part lost on the way is not shown.")
PROVIDER_LOCK_CHANGED = "PROVIDER_LOCK_CHANGED"
PROVIDER_SOURCE_CHANGED = "PROVIDER_SOURCE_CHANGED"
_PROVIDER = re.compile(r'provider\s+"([^"\\$%]+)"\s*\{')
_SETTING = re.compile(r'(version|constraints)\s*=\s*"([^"\\$%]*)"')
_HASH = re.compile(r'"([^"\\$%]+)",?')
_UNKNOWN = {"link", "too-large"}   # digests of files whose contents were not looked at
_NOT_READ = "(not read)"   # not a line of a lock file


def kept(path: str) -> bool:
    """Files that matter even when they are the same on both sides, because a note names them."""
    return "/" not in path and (_tofu(path) or path in TERRAGRUNT)


def matters(path: str) -> bool:
    """Files of which a change must be seen even when there are too many changes to list them all."""
    return _tofu(path) or path == LOCK or path in TERRAGRUNT


def callers(changed: Collection[str], every: Collection[str]) -> set[str]:
    """One OpenTofu file of each folder above a changed one: it can call the module that changed."""
    first: dict[str, str] = {}
    for path in sorted(filter(_tofu, every)):
        first.setdefault(posixpath.dirname(path), path)
    above: set[str] = set()
    for path in changed:
        folder = posixpath.dirname(path) if _tofu(path) else ""
        while folder and folder not in above:
            above.add(folder)
            folder = posixpath.dirname(folder)
    return {path for folder, path in first.items() if folder in above}


def _tofu(path: str) -> bool:
    return path.endswith((".tofu", ".tofu.json")) and not ignored(posixpath.basename(path))


def replaced_by(name: str) -> Optional[str]:
    """The OpenTofu file that OpenTofu reads in place of a Terraform file of the same name."""
    for ending, other in ((".tf.json", ".tofu.json"), (".tf", ".tofu")):
        if name.endswith(ending) and not ignored(posixpath.basename(name)):
            return name[: -len(ending)] + other
    return None


def shown(names: list[str]) -> str:
    """Names come from the change under review: no control characters, bounded, at most three."""
    shown = ["".join(c if c.isprintable() else "?" for c in name)[:120] for name in names[:3]]
    return ", ".join(shown) + (f" and {len(names) - 3} more" if len(names) > 3 else "")


def _touched(kind: str, paths: list[str], hidden: set[str]) -> str:
    seen, unseen = [path for path in paths if path not in hidden], [path for path in paths if path in hidden]
    return ((f"This change adds, removes or changes {kind}{shown(seen)}. " if seen else "")
            + (f"Whether {kind}{shown(unseen)} changed is not known: a link is not followed and a large file is "
               "not read. " if unseen else ""))


def beside_diagnostics(old: Optional[dict], new: Optional[dict], modules: Collection[str] = (),
                       cut: bool = False) -> list[Diagnostic]:
    """Notes, and REVIEW when such a file changed, from the digests of the Terraform folder on both sides.

    `modules` are the folders of the local modules, by their path from the Terraform folder. An OpenTofu
    file can call more modules, which are not known, so below a folder with such a file all of them count.
    `cut` says that there were more such files than can be listed.
    """
    if old is None or new is None:
        return []
    every = {*old, *new}
    folders = {".", *modules}
    calling = tuple("" if folder == "." else f"{folder}/" for folder in folders
                    if any(_tofu(path) and (posixpath.dirname(path) or ".") == folder for path in every))
    top = {path for path in every if "/" not in path
           or (_tofu(path) or replaced_by(path) in every)
           and (posixpath.dirname(path) in folders or path.startswith(calling))}
    hidden = {path for path in top if _UNKNOWN & {old.get(path), new.get(path)}}
    changed = sorted(path for path in top if old.get(path) != new.get(path) or path in hidden)
    found: list[Diagnostic] = []
    if cut:
        found.append(Diagnostic(
            OPENTOFU_FILE, f"This change is too large to compare every OpenTofu and Terragrunt file, and {NAME} does "
            "not read them. If you use one of these tools, review those files yourself."))
    tofu = sorted(path for path in top if _tofu(path))
    if tofu:
        replaced = [path for path in changed if replaced_by(path) in tofu]
        touched = [path for path in changed if _tofu(path)]
        if touched or replaced:
            found.append(Diagnostic(
                OPENTOFU_FILE,
                (_touched("the OpenTofu file ", touched, hidden) if touched else "")
                + (f"OpenTofu reads {shown([replaced_by(path) or '' for path in replaced])} in place of the changed "
                   f"{shown(replaced)}. " if replaced else "")
                + f"{NAME} reads only the .tf files: if you use OpenTofu, review this change yourself.",
                source_file=(touched or replaced)[0]))
        else:
            found.append(Diagnostic(
                OPENTOFU_FILE,
                f"OpenTofu also reads {shown(tofu)}, and {NAME} does not. If you use OpenTofu, look at it yourself.",
                severity="info", source_file=tofu[0], blocks_analysis=False))
    terragrunt = sorted(path for path in top if path in TERRAGRUNT)
    if terragrunt:
        touched = [path for path in changed if path in TERRAGRUNT]
        found.append(Diagnostic(
            TERRAGRUNT_FILE,
            f"{_touched('', touched, hidden)}Terragrunt can give the variables other values and run other "
            f"commands; {NAME} does not read it." if touched else
            f"Terragrunt reads {shown(terragrunt)}, which can give the variables other values; {NAME} does not "
            "read it. If Terragrunt runs this folder, look at its inputs yourself.",
            source_file=(touched or terragrunt)[0], severity="warning" if touched else "info",
            blocks_analysis=bool(touched)))
    return found


def unread_lock(fact: str = "") -> str:
    """Stands for a lock file that is there and was not read. Two are the same only when `fact` says so."""
    return f"{_NOT_READ} {fact}".rstrip()


def linked_lock(target: bytes, digests: Mapping[str, str]) -> str:
    """Stands for a lock file that is a link: the same as another only while it points to the same, unchanged file.

    `digests` names every file of the repository by its path from the Terraform folder.
    """
    path = target.decode("utf-8", "replace").removeprefix("./")
    digest = digests.get(path) if posixpath.normpath(path) == path else None
    return unread_lock(f"{path} {digest}" if digest and digest not in _UNKNOWN else "")


def folder_lock(folder: Path) -> Optional[str]:
    """The lock file of a folder on disk, None when there is none. A link is not followed, a large file is not read."""
    path = folder / LOCK
    if not path.is_symlink() and not path.exists():
        return None
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_INPUT_BYTES:
        return unread_lock()
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return unread_lock()


@dataclass(frozen=True)
class LockedProvider:
    version: str = ""
    hashes: frozenset[str] = frozenset()


def lock_providers(text: str) -> Optional[dict[str, LockedProvider]]:
    """The providers of a lock file by their address. None when a line is not as Terraform and OpenTofu write it.

    Only their own layout is read, so that nothing in the file is passed over in silence.
    """
    providers: dict[str, LockedProvider] = {}
    address, version, hashes, listing = "", "", set(), False
    for line in text.removeprefix("\ufeff").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "//")):
            continue
        if listing:
            if line == "]":
                listing = False
            elif found := _HASH.fullmatch(line):
                hashes.add(found[1])
            else:
                return None
        elif not address:
            found = _PROVIDER.fullmatch(line)
            if found is None or found[1] in providers:
                return None
            address, version, hashes = found[1], "", set()
        elif line == "}":
            providers[address] = LockedProvider(version, frozenset(hashes))
            address = ""
        elif line == "hashes = [":
            listing = True
        elif line == "hashes = []":
            continue
        elif found := _SETTING.fullmatch(line):
            version = found[2] if found[1] == "version" else version
        else:
            return None
    return None if address or listing else providers


def lock_diagnostics(old: Optional[str], new: Optional[str]) -> list[Diagnostic]:
    """A note for another provider version, REVIEW for a new provider or another source for the same name."""
    if old == new and new != unread_lock():
        return []
    before, after = lock_providers(old or ""), lock_providers(new or "")
    if before is None or after is None:
        return [Diagnostic(PROVIDER_SOURCE_CHANGED,
                           f"The provider lock file {LOCK} could not be read or compared, so the providers that "
                           "Terraform installs are not known.", source_file=LOCK)]
    reviews, notes = [], []
    for address in sorted(after.keys() - before.keys()):
        name = address.rsplit("/", 1)[-1]
        earlier = sorted(other for other in before if other.rsplit("/", 1)[-1] == name)
        reviews.append(f"{shown([address])} in place of {shown(earlier)}" if earlier else
                       f"{shown([address])}, which was not there before")
    for address in sorted(before.keys() & after.keys()):
        was, now = before[address], after[address]
        if was.version != now.version:
            notes.append(f"{shown([address])} from {shown([was.version])} to {shown([now.version])}")
        elif was.hashes and not was.hashes & now.hashes:   # `terraform init` for another system adds to them
            reviews.append(f"another file for the same version of {shown([address])}: none of its checksums stayed")
    notes += [f"no longer {shown([address])}" for address in sorted(before.keys() - after.keys())
              if address.rsplit("/", 1)[-1] not in {other.rsplit("/", 1)[-1] for other in after}]
    found = []
    if reviews:
        found.append(Diagnostic(PROVIDER_SOURCE_CHANGED,
                                f"The provider lock file {LOCK} now installs " + "; ".join(reviews)
                                + ". A provider is a program that Terraform runs with your credentials.",
                                source_file=LOCK))
    if notes:
        found.append(Diagnostic(PROVIDER_LOCK_CHANGED,
                                f"The provider lock file {LOCK} changes " + "; ".join(notes)
                                + ". A new provider version can have other defaults; this does not change the decision.",
                                severity="info", source_file=LOCK, blocks_analysis=False))
    return found
