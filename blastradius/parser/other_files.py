"""Files beside the Terraform files that the analysis does not read, but that other tools use.

OpenTofu reads `*.tofu` and `*.tofu.json` files, and prefers `main.tofu` over a `main.tf` of the
same name. Terragrunt runs Terraform with the `inputs` of `terragrunt.hcl` as variables.
`terraform init` installs the provider versions of `.terraform.lock.hcl`. Only the Terraform
folder itself is looked at, and only names and digests, apart from the versions of the lock file.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from blastradius.brand import NAME
from blastradius.parser.file_names import ignored
from blastradius.parser.limits import MAX_INPUT_BYTES
from blastradius.parser.models import Diagnostic

LOCK = ".terraform.lock.hcl"
TERRAGRUNT = ("terragrunt.hcl", "terragrunt.hcl.json")
OPENTOFU_FILE = "OPENTOFU_FILE"
TERRAGRUNT_FILE = "TERRAGRUNT_FILE"
PROVIDER_LOCK_CHANGED = "PROVIDER_LOCK_CHANGED"
PROVIDER_SOURCE_CHANGED = "PROVIDER_SOURCE_CHANGED"
_PROVIDER = re.compile(r'^provider\s+"([^"\n]+)"\s*\{(.*?)^\}', re.MULTILINE | re.DOTALL)
_VERSION = re.compile(r'^\s*version\s*=\s*"([^"\n]*)"', re.MULTILINE)


def kept(path: str) -> bool:
    """Files that matter even when they are the same on both sides, because a note names them."""
    return "/" not in path and (_tofu(path) or path in TERRAGRUNT)


def _tofu(name: str) -> bool:
    return name.endswith((".tofu", ".tofu.json")) and not ignored(name)


def _twin(name: str) -> Optional[str]:
    """The OpenTofu file that OpenTofu reads in place of a Terraform file of the same name."""
    for ending, other in ((".tf.json", ".tofu.json"), (".tf", ".tofu")):
        if name.endswith(ending) and not ignored(name):
            return name[: -len(ending)] + other
    return None


def shown(names: list[str]) -> str:
    """Names come from the change under review: no control characters, bounded, at most three."""
    shown = ["".join(c if c.isprintable() else "?" for c in name)[:120] for name in names[:3]]
    return ", ".join(shown) + (f" and {len(names) - 3} more" if len(names) > 3 else "")


def beside_diagnostics(old: Optional[dict], new: Optional[dict]) -> list[Diagnostic]:
    """Notes, and REVIEW when such a file changed, from the digests of the Terraform folder on both sides."""
    if old is None or new is None:
        return []
    top = {path for path in (*old, *new) if "/" not in path}
    changed = sorted(path for path in top if old.get(path) != new.get(path))
    found: list[Diagnostic] = []
    tofu = sorted(path for path in top if _tofu(path))
    if tofu:
        replaced = [path for path in changed if _twin(path) in tofu]
        touched = [path for path in changed if _tofu(path)]
        if touched or replaced:
            found.append(Diagnostic(
                OPENTOFU_FILE,
                (f"This change adds, removes or changes the OpenTofu file {shown(touched)}. " if touched else "")
                + (f"OpenTofu reads {shown([_twin(path) or '' for path in replaced])} in place of the changed "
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
            f"This change changes {shown(touched)}. Terragrunt can give the variables other values and run other "
            f"commands; {NAME} does not read it." if touched else
            f"Terragrunt reads {shown(terragrunt)}, which can give the variables other values; {NAME} does not "
            "read it. If Terragrunt runs this folder, look at its inputs yourself.",
            source_file=(touched or terragrunt)[0], severity="warning" if touched else "info",
            blocks_analysis=bool(touched)))
    return found


def folder_lock(folder: Path) -> Optional[str]:
    """The lock file of a folder on disk. A link is not followed, and a file above the size limit is not read."""
    path = folder / LOCK
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_INPUT_BYTES:
        return None
    return path.read_text(encoding="utf-8", errors="replace")


def lock_providers(text: str) -> Optional[dict[str, str]]:
    """`{provider address: version}` of a lock file. None when it cannot be read so."""
    providers = {address: (match.group(1) if (match := _VERSION.search(body)) else "")
                 for address, body in _PROVIDER.findall(text)}
    if not providers and text.strip() and not text.lstrip().startswith("#"):
        return None
    return providers


def lock_diagnostics(old: Optional[str], new: Optional[str]) -> list[Diagnostic]:
    """A note for another provider version, REVIEW for a new provider or another source for the same name."""
    if old == new:
        return []
    before, after = lock_providers(old or ""), lock_providers(new or "")
    if before is None or after is None:
        return [Diagnostic(PROVIDER_SOURCE_CHANGED,
                           f"The provider lock file {LOCK} changed and could not be read, so the providers that "
                           "Terraform installs are not known.", source_file=LOCK)]
    reviews, notes = [], []
    for address in sorted(after.keys() - before.keys()):
        name = address.rsplit("/", 1)[-1]
        earlier = sorted(other for other in before if other.rsplit("/", 1)[-1] == name)
        reviews.append(f"{shown([address])} in place of {shown(earlier)}" if earlier else
                       f"{shown([address])}, which was not there before")
    for address in sorted(before.keys() & after.keys()):
        if before[address] != after[address]:
            notes.append(f"{shown([address])} from {shown([before[address]])} to {shown([after[address]])}")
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
