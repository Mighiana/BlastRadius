"""Which files of a folder Terraform reads as its configuration.

Terraform leaves out hidden files (`.x.tf`) and editor backups (`x.tf~`, `#x.tf#`), see
`IsIgnoredFile` in its `configs` package, and it reads no folder, even one named `x.tf`.
The endings are case sensitive: `X.TF` is not read either. Variable files are another matter:
Terraform loads a hidden `.x.auto.tfvars`.
"""

from __future__ import annotations

import posixpath
from pathlib import Path

ENDINGS = (".tf", ".tf.json")


def ignored(name: str) -> bool:
    return name.startswith(".") or name.endswith("~") or name.startswith("#") and name.endswith("#")


def configuration_files(folder: Path, ending: str = ".tf") -> list[Path]:
    """The files of `folder` with `ending` that Terraform reads, by name. A link counts, so that it is refused later."""
    return sorted(path for path in folder.glob(f"*{ending}")
                  if not ignored(path.name) and (path.is_symlink() or not path.is_dir()))


def configuration_path(path: str, endings: tuple[str, ...] = ENDINGS) -> bool:
    """Whether Terraform reads the file at `path` of a repository as configuration of its folder.

    Provider downloads and modules in `.terraform/` belong to `terraform init`, not to the project.
    """
    *folders, name = path.split("/")
    return name.endswith(endings) and not ignored(name) and ".terraform" not in folders


_DOCUMENTS = frozenset({"readme.md", "changelog.md", "contributing.md", "security.md", "license.md", "code_of_conduct.md",
                        "support.md", "agents.md", "claude.md"})


def is_document(path: str, mode: str) -> bool:
    """A text for people, by its usual name or place. Any other `.md` file can be data for a program or a module.

    It counts as a file like any other unless `reads_other_files_only` holds.
    """
    return (path.endswith(".md") and mode.startswith("100")
            and (path.startswith(("docs/", ".github/")) or posixpath.basename(path).lower() in _DOCUMENTS))
