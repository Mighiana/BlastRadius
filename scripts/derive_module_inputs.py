#!/usr/bin/env python3
"""Read registry modules and write which of their inputs are a harmless setting and nothing else.

    python scripts/derive_module_inputs.py            # reads GitHub, writes the table
    python scripts/derive_module_inputs.py --check    # reads GitHub, fails when the table differs

An input is accepted for one version of a module only when all of this holds in its source:

* the module declares the variable;
* every place that names `var.NAME` is the argument `NAME = var.NAME` at the top of a resource
  whose setting NAME is in HARMLESS_SETTINGS, or the same argument of a call to a module in the
  same repository that passes this test itself;
* all those places end at the same resource type.

So an input that is also used in `count`, `for_each`, a local, an output, a condition, a nested
block or another resource is refused. Versions are grouped into ranges only where every released
version between the two ends was read and gave the same answer; the versions that were read are
written beside the ranges, and the lookup answers for those only.
"""

from __future__ import annotations

import argparse
import io
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import hcl2  # noqa: E402

from blastradius.parser.harmless import HARMLESS_SETTINGS  # noqa: E402

# Registry source -> GitHub repository, the folders to read, and the first major version to read.
MODULES: Mapping[str, tuple[str, tuple[str, ...], int]] = {
    "terraform-aws-modules/ec2-instance/aws": ("terraform-aws-modules/terraform-aws-ec2-instance", ("",), 4),
    "terraform-aws-modules/rds/aws": ("terraform-aws-modules/terraform-aws-rds", ("", "modules/db_instance"), 5),
    "terraform-aws-modules/rds-aurora/aws": ("terraform-aws-modules/terraform-aws-rds-aurora", ("",), 7),
    "terraform-aws-modules/autoscaling/aws": ("terraform-aws-modules/terraform-aws-autoscaling", ("",), 6),
    "terraform-aws-modules/lambda/aws": ("terraform-aws-modules/terraform-aws-lambda", ("",), 4),
}
NAMES = sorted({"instance_type", "instance_class", "allocated_storage", "max_allocated_storage", "iops",
                "memory_size", "timeout"})
TABLE_FILE = Path(__file__).resolve().parent.parent / "blastradius" / "parser" / "module_inputs_table.py"
Version = tuple[int, int, int]


def _straight(value: object, name: str) -> bool:
    return isinstance(value, str) and re.fullmatch(rf"\$\{{\s*var\.{re.escape(name)}\s*\}}", value) is not None


def _named(name: str) -> re.Pattern[str]:
    """Every way to write the variable: `var.x`, `var . x` and `var["x"]`."""
    return re.compile(rf"""\bvar\s*(?:\.\s*{re.escape(name)}\b|\[\s*["']{re.escape(name)}["']\s*\])""")


def _blocks(parsed: Mapping[str, Any], kind: str) -> Iterable[tuple[tuple[str, ...], Mapping[str, Any]]]:
    """Every block of one kind with its labels."""
    def walk(node: object, labels: tuple[str, ...], depth: int) -> Iterable[tuple[tuple[str, ...], Mapping[str, Any]]]:
        if depth == 0:
            if isinstance(node, Mapping):
                yield labels, node
            return
        for key, inner in (node.items() if isinstance(node, Mapping) else ()):
            yield from walk(inner, labels + (str(key).strip('"'),), depth - 1)
    for entry in parsed.get(kind) or ():
        yield from walk(entry, (), 2 if kind == "resource" else 1)


def derive(root: Path, folder: str, names: Iterable[str], seen: frozenset[str] = frozenset()) -> dict[str, tuple[str, str]]:
    """For the module in `folder` of the repository `root`: input -> (resource type, setting)."""
    directory = (root / folder).resolve()
    if folder in seen or not directory.is_dir() or root.resolve() not in (directory, *directory.parents):
        return {}
    texts, parsed = [], []
    for path in sorted(directory.glob("*.tf")):
        text = path.read_text(encoding="utf-8")
        texts.append(text)
        try:
            parsed.append(hcl2.loads(text))
        except Exception:  # a file that cannot be read proves nothing about the others
            return {}
    if any(directory.glob("*.tf.json")) or not parsed:
        return {}
    declared = {labels[0] for document in parsed for labels, _ in _blocks(document, "variable")}
    found: dict[str, tuple[str, str]] = {}
    for name in names:
        if name not in declared:
            continue
        ends: set[str] = set()
        places = 0
        for document in parsed:
            for labels, body in _blocks(document, "resource"):
                if _straight(body.get(name), name) and name in HARMLESS_SETTINGS.get(labels[0], ()):
                    ends.add(labels[0])
                    places += 1
            for _, body in _blocks(document, "module"):
                source = str(body.get("source", "")).strip('"')
                if not _straight(body.get(name), name) or not source.startswith(("./", "../")) or "${" in source:
                    continue
                inner = PurePosixPath(folder, source).as_posix()
                answer = derive(root, _normal(inner), [name], seen | {folder}).get(name)
                if answer and answer[1] == name:
                    ends.add(answer[0])
                    places += 1
        named = sum(len(_named(name).findall(text)) for text in texts)
        if len(ends) == 1 and places == named:
            found[name] = (next(iter(ends)), name)
    return found


def _normal(path: str) -> str:
    parts: list[str] = []
    for part in path.split("/"):
        if part == "..":
            if not parts:
                return "//outside"
            parts.pop()
        elif part not in ("", "."):
            parts.append(part)
    return "/".join(parts)


def ranges(answers: Mapping[Version, Optional[tuple[str, str]]]) -> list[tuple[Version, Version, str, str]]:
    """Runs of neighbouring versions with the same answer, never across a major version."""
    out: list[tuple[Version, Version, str, str]] = []
    start: Optional[Version] = None
    last: Optional[Version] = None
    for version in sorted(answers):
        answer = answers[version]
        if start is not None and last is not None and (answer != answers[start] or version[0] != start[0]):
            out.append((start, last, *answers[start]))  # type: ignore[misc]
            start = None
        if answer is not None and start is None:
            start = version
        last = version
    if start is not None and last is not None:
        out.append((start, last, *answers[start]))  # type: ignore[misc]
    return out


def released(repository: str, first_major: int) -> list[Version]:
    lines = subprocess.run(["git", "ls-remote", "--tags", "--refs", f"https://github.com/{repository}.git"],
                           check=True, capture_output=True, text=True).stdout.splitlines()
    found = {(int(m[1]), int(m[2]), int(m[3])) for line in lines
             if (m := re.fullmatch(r"\S+\trefs/tags/v(\d+)\.(\d+)\.(\d+)", line))}
    return sorted(version for version in found if version[0] >= first_major)


def fetch(repository: str, version: Version, target: Path) -> Path:
    tag = "v{}.{}.{}".format(*version)
    with urllib.request.urlopen(f"https://codeload.github.com/{repository}/tar.gz/refs/tags/{tag}", timeout=60) as answer:
        data = answer.read()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        archive.extractall(target, filter="data")
    (folder,) = [path for path in target.iterdir() if path.is_dir()]
    return folder


Table = dict[str, dict[str, list[tuple[Version, Version, str, str]]]]


def build() -> tuple[Table, dict[str, list[Version]]]:
    table: Table = {}
    read: dict[str, list[Version]] = {}
    for source, (repository, folders, first_major) in MODULES.items():
        answers: dict[str, dict[str, dict[Version, Optional[tuple[str, str]]]]] = {f: {n: {} for n in NAMES} for f in folders}
        versions = released(repository, first_major)
        for version in versions:
            with tempfile.TemporaryDirectory() as temporary:
                root = fetch(repository, version, Path(temporary))
                for folder in folders:
                    found = derive(root, folder, NAMES)
                    for name in NAMES:
                        answers[folder][name][version] = found.get(name)
            print(f"read {source} {version}", file=sys.stderr)
        for folder in folders:
            inputs = {name: runs for name in NAMES if (runs := ranges(answers[folder][name]))}
            if inputs:
                table[f"{source}//{folder}" if folder else source] = inputs
                read[source] = versions
    return table, read


def render(table: Mapping[str, Mapping[str, Iterable[tuple[Version, Version, str, str]]]],
           read: Mapping[str, Iterable[Version]]) -> str:
    lines = ['"""Written by scripts/derive_module_inputs.py. Do not edit by hand.',
             "",
             "TABLE: module source -> input -> (first version, last version, resource type, setting).",
             "READ: module -> every released version that was read. Only these count: inside a range of",
             'TABLE, a version that is not in READ was never read."""',
             "",
             "TABLE: dict[str, dict[str, tuple[tuple[tuple[int, int, int], tuple[int, int, int], str, str], ...]]] = {"]
    for source in sorted(table):
        lines.append(f'    "{source}": {{')
        for name in sorted(table[source]):
            lines.append(f'        "{name}": (')
            lines.extend(f'            ({low}, {high}, "{kind}", "{setting}"),' for low, high, kind, setting in table[source][name])
            lines.append("        ),")
        lines.append("    },")
    lines += ["}", "", "READ: dict[str, frozenset[tuple[int, int, int]]] = {"]
    for source in sorted(read):
        lines.append(f'    "{source}": frozenset({{')
        versions = sorted(read[source])
        for minor in sorted({version[:2] for version in versions}):
            lines.append("        " + " ".join(f"{version}," for version in versions if version[:2] == minor))
        lines.append("    }),")
    return "\n".join(lines + ["}", ""])


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail when the table in the package differs")
    arguments = parser.parse_args(argv)
    text = render(*build())
    if arguments.check:
        if TABLE_FILE.read_text(encoding="utf-8") != text:
            print("The table differs from the modules as they are released now.", file=sys.stderr)
            return 1
        return 0
    TABLE_FILE.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
