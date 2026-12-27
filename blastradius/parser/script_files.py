"""Files that a server's start script or a command of Terraform reads, and whether they changed.

`user_data = file("boot.sh")` is the same text on both sides of a change when only `boot.sh`
changes. The callers give a digest of every file they can see (`FileDigests`); here the names that
a setting reads are found and their digests compared. Nothing is evaluated and no file is read.
"""

from __future__ import annotations

import os
import posixpath
import re
import stat
import hashlib
from bisect import bisect_left
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Container, Iterable, Iterator, Mapping, Optional

from blastradius.parser.blocks import Block
from blastradius.parser.limits import MAX_INPUT_BYTES

LINK = "link"
TOO_LARGE = "too-large"
MAX_FOLLOWED = 64   # links of one commit whose target is read
LONGEST_NAME = 255
MAX_STEPS = 16   # `cd` in one command
MAX_LISTED = 4096
MAX_SEEN = 100_000
# What `changed_only` keeps of both sides together. Above it nothing is kept, and nothing is known.
MAX_CHANGED_BYTES = 256 * 1024
# Folders of tools, not of the project: provider downloads and Git's own data.
_SKIPPED = frozenset({".git", ".terraform"})
_CALL = re.compile(r"(?<![\w.])(?:file(?:base64|md5|sha1|sha256|sha512|base64sha256|base64sha512)?|templatefile)\s*\(\s*")
_REFERENCE = re.compile(r"(var|local)\.([A-Za-z_][\w-]*)\s*(?=[),])")
_NAMED = re.compile(r"(?<![\w.-])(?:(var|local)\.([A-Za-z_][\w-]*)|data\.([A-Za-z_][\w-]*)\.([A-Za-z_][\w-]*))")
_PIECE = re.compile(r"\$\{\s*([^{}]*?)\s*\}")
_FOLDER = re.compile(r"path\.(module|root|cwd)")
_FILE_NAME = re.compile(r"\.(?:sh|bash|ps1|py|rb|pl|js|ya?ml|json|tpl|tmpl|tftpl|cfg|conf|ini|txt|cmd|bat)$", re.IGNORECASE)
# Settings of data sources of the local and template providers that name a file.
_DATA_FILES = {"local_file": ("filename",), "local_sensitive_file": ("filename",),
               "template_file": ("filename",), "archive_file": ("source_file", "source_dir")}
_ESCAPE = re.compile(r"(?<!\\)((?:\\\\)*)\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))")
# Programs that take what they do from files in their folder, without naming them: `make deploy` reads the `Makefile`.
_BUILDS = frozenset({
    "make", "gmake", "just", "task", "npm", "npx", "yarn", "pnpm", "bun", "docker-compose", "mvn", "mvnw", "gradle", "gradlew", "cargo", "poetry",
    "pipenv", "uv", "sam", "cdk", "serverless", "sls", "ansible-playbook", "helmfile", "skaffold", "bundle", "rake", "composer"})
# Programs that only name such a program: `echo make`, `apt-get install make`.
_NAMES_ONLY = frozenset({"echo", "printf", "which", "type", "hash", "command", "rm", "mkdir", "touch", "ls", "test", "[", "apt", "apt-get", "yum",
                         "dnf", "apk", "brew", "pip", "pip3"})
_CONTAINERS = frozenset({"docker", "podman", "buildah", "nerdctl"})
_NEXT_COMMAND = re.compile(r"&&|\|\||[;|&\n]|\$\((?!\()|`")
_WRAPPERS = frozenset({"sudo", "env", "exec", "time", "nohup", "then", "do", "else", "if", "while", "until", "!", "{"})
_RUNS = re.compile(r"\.|source|(?:ba|z|k|da)?sh|python[\d.]*|node|ruby|perl|php|pwsh|powershell(?:\.exe)?|deno|xargs")
_NAMES_A_FILE = frozenset({"-f", "-k", "--file", "--filename", "--values", "--template-file", "--kustomize", "-File"})
_FORCES = frozenset({"curl", "wget", "rm", "tail", "cp", "mv", "ln", "pkill"})   # `-f` and `-k` mean something else there
# Programs whose words are mostly names in another place (`kubectl get pods -n app`), and what they do with files here.
_ELSEWHERE = frozenset({"aws", "kubectl", "helm", "curl", "wget", "git", "gh", "gcloud", "az", "terraform", "tofu", "terragrunt", "ssh", "eksctl", "vault",
                        *_CONTAINERS, "jq", "yq", "sleep", "grep", "sed", "awk", "psql", "mysql", "sqlite3", "expr"})
_WITH_FILES = frozenset({"build", "cp", "sync", "install", "upgrade", "template", "package"})
_NAMES_NO_FILE = frozenset({"-n", "--namespace", "--context", "--profile", "--name", "-t", "--tag"})   # of the programs in `_ELSEWHERE`
_MODULE = re.compile(r"\$\{\s*path\.module\s*\}")
_ROOT = re.compile(r"\$\{\s*path\.(?:root|cwd)\s*\}")
_PLAIN = re.compile(r"\.?\w[\w.@+ -]*(?:/[\w.@+ -]+)*/?")
_MANY = re.compile(r"((?:\$\{[^{}]*\}/)?(?:[\w.@+-]*/)*)[\w.@+-]*(?:[*?]|(?<=[\w./@+-])[\[{])")
_QUOTED = re.compile(r"""\"[^\"]*\"|'[^']*'""")
_LOOKS_FOR_TEXT = frozenset({"grep", "egrep", "sed", "awk", "psql", "mysql", "sqlite3", "expr", "curl", "wget", "jq", "yq", "aws"})   # `'app/.*'` is no file
_WITH_SPACES = re.compile(r"""(?<=")[\w./@+-]+(?: [\w./@+-]+)+(?=")|(?<=')[\w./@+-]+(?: [\w./@+-]+)+(?=')""")
_SPACE = "\x01"   # a space inside a name
_ANALYZED = re.compile(r"\.(?:tf|tf\.json|tfvars|tfvars\.json)$|(?:^|/)\.terraform\.lock\.hcl$")
_DOCUMENTS = frozenset({"readme.md", "changelog.md", "contributing.md", "security.md", "license.md",
                        "code_of_conduct.md", "agents.md", "claude.md"})


@dataclass(frozen=True)
class FileDigests:
    """What every file looks like, by its path relative to the analyzed folder (`boot.sh`, `../modules/web/x.sh`)."""

    digests: Mapping[str, str]
    # Files outside the analyzed folder (`../scripts/x.sh`) are listed too. Folders on disk list only their own files.
    outside: bool = False
    # Every file is listed. Otherwise a name that is not listed may still be a file.
    complete: bool = True
    # Even OpenTofu, Terragrunt and Terraform files can be missing from the list.
    cut: bool = False
    # Where the links lead to that were followed, by their path like the files.
    targets: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Reads:
    names: frozenset[str] = frozenset()   # paths relative to the analyzed folder; `/x` and `~/x` are elsewhere
    unknown: bool = False                 # a name could not be read completely, for example a variable without a default
    # Command texts with the folders that their paths are relative to: a changed file whose path is a
    # part of one (`./my scripts/x.sh`, `bash run_cmd`) counts as read. The last one is empty after a `cd`.
    texts: frozenset[tuple[str, str, str]] = frozenset()
    folders: frozenset[str] = frozenset()   # a command works with a whole folder (`make -C ..`, `docker build .`)
    words: frozenset[str] = frozenset()     # words of a command that can be the name of a file or a folder
    anywhere: bool = False                  # the name that is not known is certainly that of a file, in any folder

    def __or__(self, other: "Reads") -> "Reads":
        return _together((self, other))

    def __bool__(self) -> bool:
        return bool(self.names or self.folders or self.words) or self.unknown


def unescaped(text: str) -> str:
    """`run\\u002esh` is `run.sh`."""
    def letter(found: re.Match[str]) -> str:
        number = int(found[2] or found[3], 16)
        return found[1] + (chr(number) if number < 0xD800 or 0xDFFF < number <= 0x10FFFF else "\ufffd")   # no half of a letter

    return _ESCAPE.sub(letter, text)


def _around(folder: str) -> bool:
    """`.`, `..` or `../..`: the Terraform folder itself or one that holds it."""
    return set(folder.split("/")) <= {".", ".."}


def _holds(folder: str, path: str) -> bool:
    """Whether a file is in a folder, both from the analyzed folder."""
    if _around(folder):
        return path.split("/").count("..") <= folder.split("/").count("..")
    return path.startswith(folder + "/")


def can_follow(path: str) -> bool:
    """Whether a link can stand for its target. Links to the files of Terraform and its tools have rules of their own."""
    from blastradius.parser.other_files import matters

    return not matters(path) and not _ANALYZED.search(path)


def _printable(relative: str) -> str:
    """A name that is not UTF-8 (`caf\\xe9.sh`), as text that can be written to every report."""
    return relative.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")


def folder_digests(root: Path) -> FileDigests:
    """The files below `root` on disk. Links are not followed: a link counts as a link, whatever it points to.

    A file or folder that cannot be read, or that disappears while it is listed, counts as a link too:
    what it holds is not known.
    """
    from blastradius.parser.other_files import matters

    digests: dict[str, str] = {}
    seen = 0

    def unreadable(error: OSError) -> None:
        if error.filename is not None:
            digests[_printable(Path(error.filename).relative_to(root).as_posix())] = LINK

    for folder, folders, files in os.walk(root, onerror=unreadable, followlinks=False):
        folders[:] = sorted(name for name in folders if name not in _SKIPPED)
        for name in sorted([*files, *(f for f in folders if os.path.islink(os.path.join(folder, f)))]):
            path = Path(folder) / name
            relative = _printable(path.relative_to(root).as_posix())
            seen += 1
            if len(digests) >= MAX_LISTED:   # of the rest only the files that must not be passed over
                if seen > MAX_SEEN or len(digests) >= 2 * MAX_LISTED:
                    return FileDigests(digests, complete=False, cut=True)
                if not matters(relative) and not _ANALYZED.search(relative):
                    continue
            try:
                mode = path.lstat()
                if not stat.S_ISREG(mode.st_mode):
                    digests[relative] = LINK   # a link, a pipe or a device is not a script that can be compared
                elif mode.st_size > MAX_INPUT_BYTES:
                    digests[relative] = TOO_LARGE
                else:
                    digests[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                digests[relative] = LINK
    return FileDigests(digests, complete=seen <= MAX_LISTED)


def _folder(block: Optional[Block], current: str) -> str:
    return posixpath.dirname(block.source_file) or "." if block is not None and block.source_file else current


def _unquote(text: str) -> str:
    return text[1:-1] if len(text) >= 2 and text[0] == '"' and text[-1] == '"' else text


def _string_end(text: str, start: int) -> int:
    """The position of the quote that closes the string opened before `start`, -1 when there is none."""
    depth, position = 0, start
    while position < len(text):
        char = text[position]
        if char == "\\":
            position += 2
            continue
        if text.startswith("${", position):
            depth += 1
            position += 2
            continue
        if char == "}" and depth:
            depth -= 1
        elif char == '"' and not depth:
            return position
        position += 1
    return -1


class _Reader:
    def __init__(self, blocks: Mapping[str, Block]):
        self.blocks = blocks
        self.seen: set[str] = set()
        self.alternatives: set[str] = set()   # the same names read from the root folder

    def literal(self, kind: str, name: str) -> Optional[str]:
        """The text of a local, or of a variable's default, when it is a plain text."""
        block = self.blocks.get(f"{kind}.{name}")
        if block is None:
            return None
        value = block.body
        if kind == "var":
            if not isinstance(value, dict) or block.overrides:
                return None
            value = value.get("default")
        if not isinstance(value, str) or not value.startswith('"') or "${" in value or "%{" in value:
            return None
        return _unquote(value)

    def name(self, text: str, folder: str) -> Optional[str]:
        """A file name written as `"${path.module}/${local.n}.sh"`, relative to the analyzed folder."""
        base = ""
        parts: list[str] = []
        position = 0
        text = unescaped(text)
        for piece in _PIECE.finditer(text):
            parts.append(text[position:piece.start()])
            position = piece.end()
            inner = piece[1]
            where = _FOLDER.fullmatch(inner)
            reference = re.fullmatch(r"(var|local)\.([A-Za-z_][\w-]*)", inner)
            if where and not "".join(parts) and not base:
                base = folder if where[1] == "module" else "."
            elif reference and (value := self.literal(reference[1], reference[2])) is not None:
                parts.append(value)
            else:
                return None
        parts.append(text[position:])
        written = "".join(parts)
        if "%{" in written or "${" in written or not written.strip("/") and not base:
            return None
        if not written.strip("/"):   # `"${path.module}"`
            return base
        if base:
            name = posixpath.normpath(posixpath.join(base, written.lstrip("/")))
            if base != ".":   # a module's input keeps `path.module` as the caller wrote it: it can be the root
                self.alternatives.add(posixpath.normpath(written.lstrip("/")))
            return name
        if written.startswith(("/", "~")) or re.match(r"[A-Za-z]:[\\/]", written):
            return "/" + written.lstrip("/")
        return posixpath.normpath(written)

    def calls(self, text: str, folder: str) -> Reads:
        """The files that `file()`, `filebase64()` and `templatefile()` in `text` read."""
        names: set[str] = set()
        unknown = False
        for call in _CALL.finditer(text):
            start = call.end()
            found: Optional[str] = None
            if text.startswith('"', start):
                end = _string_end(text, start + 1)
                found = self.name(text[start + 1:end], folder) if end > 0 else None
            elif reference := _REFERENCE.match(text, start):
                value = self.literal(reference[1], reference[2])
                found = self.name(value, folder) if value is not None else None
            if found is None:
                unknown = True
            else:
                names.add(found)
        return Reads(frozenset(names), unknown, anywhere=unknown)

    def value(self, value: Any, folder: str) -> Reads:
        """What a setting reads, also through the locals, variables and data sources behind it."""
        found = Reads()
        for text in _texts(value):
            found |= self.calls(text, folder)
            for kind, name, data_type, data_name in _NAMED.findall(text):
                address = f"{kind}.{name}" if kind else f"data.{data_type}.{data_name}"
                if address in self.seen:
                    continue
                self.seen.add(address)
                block = self.blocks.get(address)
                if block is None or block.body is None:
                    continue
                here = _folder(block, folder)
                body = block.body
                if block.kind == "variable":
                    if block.overrides:
                        # A variable file gives it a value: what is read depends on that value.
                        reads = bool(_CALL.search(str(body)) or self.calls(str(block.overrides), here))
                        found |= Reads(unknown=reads, anywhere=reads)
                    body = body.get("default") if isinstance(body, dict) else None
                found |= self.value(body, here)
                if block.kind == "data" and isinstance(body, dict):
                    for setting in _DATA_FILES.get(block.type, ()):
                        if isinstance(body.get(setting), str):
                            found |= self.path(body[setting], here)
        return found

    def path(self, value: Any, folder: str) -> Reads:
        """A setting whose value is the name of a file or a folder, such as `script` of a provisioner."""
        found = Reads()
        for text in _texts(value):
            name = self.name(_unquote(text.strip()), folder) if text.strip() else None
            found |= Reads(frozenset({name}), False) if name else Reads(unknown=True, anywhere=True)
            found |= self.value(text, folder)
        return found

    def command(self, value: Any, folder: str, base: str, here: bool = True) -> Reads:
        """The files that a command names, such as `./boot.sh` or `${path.module}/deploy.py`.

        `here` says that it runs beside the code, where it can use whole folders of the repository, and not on a server.
        """
        found = []
        for text in _texts(value):
            found.append(self.value(text, folder))
            quoted = text.strip().startswith('"')
            text = _unquote(text.strip())
            if quoted:
                text = text.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')
            ran: set[tuple[str, str]] = set()
            # `"my app"` is one word, but `bash -c "cd app"` has two: both are read.
            for version in dict.fromkeys((text, _WITH_SPACES.sub(lambda name: name[0].replace(" ", _SPACE), text))):
                found += self._parts(version, folder, base, here, ran)
            if all(start == base for _, start in ran):
                ran = {(text, base)}
            found.append(Reads(texts=frozenset((_ROOT.sub(".", _MODULE.sub(lambda _: folder, part)).replace(_SPACE, " "), start, folder if start == base else "")
                                               for part, start in ran)))
        return _together(found)

    def _parts(self, text: str, folder: str, base: str, here: bool, ran: set[tuple[str, str]]) -> Iterator[Reads]:
        """What each command in `text` can use. `ran` gets each command with the folders in which it can run."""
        bases = [base]   # `cd app` changes what the paths after it mean
        returns = bool(re.search(r"\(|\bpopd\b|\bcd -", text))   # `(cd app && make) && ./run`
        for part in _NEXT_COMMAND.split(text):
            words = _words(part)
            first = next((number for number, word in enumerate(words)
                          if word not in _WRAPPERS and not word.startswith("-") and not re.match(r"\w+=", word)), len(words))
            if first == len(words):
                continue
            program = posixpath.basename(words[first])
            if program in _LOOKS_FOR_TEXT:
                words = _words(_QUOTED.sub(lambda quoted: re.sub(r"[*?\[{]", "=", quoted[0].replace("${", "\x02")).replace("\x02", "${"), part))
            target = next((number for number in range(first + 1, len(words)) if not words[number].startswith("-")), -1)
            if here and program in ("cd", "pushd") and target > 0:
                where = self.name(words[target], folder) if "$" not in words[target].replace("${", "") else None
                if where is None or len(bases) > MAX_STEPS:
                    yield Reads(unknown=True, anywhere=True)
                elif not where.startswith("/") and words[target] != "-":
                    bases.append(posixpath.normpath(where if "${" in words[target] else posixpath.join(bases[-1], where)))
                continue
            if bases[-1] not in (".", base, folder):   # it went there to work with what is there
                yield Reads(folders=frozenset({bases[-1]}))
            starts = bases[::-1] if returns else bases[-1:]
            ran.update((part, start) for start in starts)
            named_only = program in _NAMES_ONLY and "|" not in text   # `echo make`
            local = program not in _ELSEWHERE or any(
                word in _WITH_FILES and words[number - 1] not in _NAMES_NO_FILE for number, word in enumerate(words))
            option = ""
            for number, word in enumerate(words):
                name = posixpath.basename(word)
                if here and not named_only and (name in _BUILDS or word in ("compose", "bake") and program in _CONTAINERS):
                    yield Reads(folders=frozenset(starts))
                if word.startswith("-") and "=" in word:   # `--file=x`
                    option, _, word = word.partition("=")
                    word = word.strip("'\"")
                elif word.startswith("-"):
                    option = word
                    continue
                file = option in _NAMES_A_FILE and program not in _FORCES
                module = option == "-m" and program.startswith("python")
                other = option in _NAMES_NO_FILE and program in _ELSEWHERE
                goes = option == "-chdir"   # `terraform -chdir=app apply`
                option = ""
                if word == "." and (number == first or program in ("jq", "yq")) or word in (".", "..") and named_only and program == "ls":
                    continue   # `. ./env.sh`, `jq .` and `ls ..`
                if module and here and _PLAIN.fullmatch(word):   # `python -m app.main`
                    word = word.replace(".", "/")
                    yield Reads(words=frozenset(posixpath.normpath(posixpath.join(start, end)) for start in starts for end in (word, word + ".py")))
                    continue
                runs = number == first or number == target and bool(_RUNS.fullmatch(program)) or file
                plain = here and (not named_only and (runs and number != first or local and number != first and not other or goes or "/" in word)
                                  or program in ("pip", "pip3") and "/" in word)   # `pip install app/`, but `pip install app` is a package
                for written in dict.fromkeys((word, word.replace("\\", "/"))):
                    yield self._word(written, folder, starts, runs, here, plain, here and not named_only)

    def _word(self, word: str, folder: str, bases: list[str], runs: bool, here: bool, plain: bool, many: bool) -> Reads:
        """What one word of a command can name. `runs`: it is in the place of a script or a file. `plain`: it can be a folder. `many`: with `*`."""
        if many and (files := _MANY.match(re.sub("[\"']", "", word))) and (files[1] or files[0][-1] in "*?"):   # `../app/src/*`
            if files[1].startswith("/"):
                return Reads()
            word = files[1] or "./"
        if word in (".", ".."):
            word += "/"
        elif here and _PLAIN.fullmatch(word):   # `docker build app`
            named = self._file(word, folder, bases) if _FILE_NAME.search(word) else None
            return _together([named or Reads(), Reads(words=frozenset(posixpath.normpath(posixpath.join(base, word)) for base in bases) if plain else frozenset())])
        if "=" in word.split("${")[0] and not word.startswith(("./", "../")):
            return Reads()
        looks = word.startswith(("./", "../", "${path.")) or bool(_FILE_NAME.search(word))
        if not looks and not re.match(r"\$\{\s*(?:var|local)\.", word):
            return Reads()   # `${self.public_ip}`: not a file
        found = self._file(word, folder, bases)
        # `bash ${var.dir}/deploy` runs a file. `--region ${var.region}` can be any text.
        return Reads(unknown=True, anywhere=looks or runs) if found is None else found if here else replace(found, folders=frozenset())

    def _file(self, word: str, folder: str, bases: list[str]) -> Optional[Reads]:
        """The file that a word names in the first of `bases`, where the command runs. In the others it can be one."""
        name = self.name(word, folder)
        if name is None:
            return None
        if word.startswith("${path."):   # not from the folder of the command
            bases = ["."]
        if name.startswith("/"):
            return Reads(frozenset({name}))
        names = [posixpath.normpath(posixpath.join(base, name)) for base in bases]
        if _around(name) or word.endswith("/") or re.fullmatch(r"\$\{\s*path\.\w+\s*\}", word):
            return Reads(folders=frozenset(names))
        return Reads(frozenset(names[:1]), words=frozenset(names[1:]))


def _together(found: Iterable[Reads]) -> Reads:
    listed = list(found)
    return Reads(frozenset().union(*(one.names for one in listed)), any(one.unknown for one in listed),
                 frozenset().union(*(one.texts for one in listed)), frozenset().union(*(one.folders for one in listed)),
                 frozenset().union(*(one.words for one in listed)), any(one.anywhere for one in listed))


def _words(part: str) -> list[str]:
    words = [word.strip("'\";&|()<>`").replace(_SPACE, " ") for word in part.split()]
    return [word for word in words if word]


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            if not str(key).startswith("__"):
                yield from _texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item)


def server_reads(block: Optional[Block], blocks: Mapping[str, Block]) -> Reads:
    """The files that the start script of a server is made of."""
    if block is None or not isinstance(block.body, dict):
        return Reads()
    reader = _Reader(blocks)
    folder = _folder(block, ".")
    found = reader.value([block.body.get(name) for name in ("user_data", "user_data_base64")], folder)
    return found | Reads(frozenset(reader.alternatives))


def command_reads(block: Optional[Block], blocks: Mapping[str, Block]) -> Reads:
    """The files that a provisioner or a `data "external"` program runs or uploads."""
    if block is None or not isinstance(block.body, dict):
        return Reads()
    reader = _Reader(blocks)
    folder = _folder(block, ".")
    found = Reads()
    if block.kind == "data" and block.type == "external":
        program = block.body.get("program")
        whole = " ".join(_unquote(text.strip()) for text in _texts(program))   # `["docker", "compose", "run"]` is one command
        found |= _commands(reader, folder, [program, whole, block.body.get("query")],
                           block.body.get("working_dir"))
    else:
        # `triggers = { hash = filesha256("deploy.sh") }` runs the command again when that file changes.
        found |= reader.value([block.body.get("triggers"), block.body.get("triggers_replace")], folder)
    for provisioner in block.body.get("provisioner") or []:
        for kind, settings in (provisioner.items() if isinstance(provisioner, dict) else ()):
            if not isinstance(settings, dict):
                continue
            kind = _unquote(str(kind))
            if kind == "local-exec":
                found |= _commands(reader, folder, [settings.get(name) for name in ("command", "interpreter", "environment")],
                                   settings.get("working_dir"))
            elif kind == "remote-exec":
                found |= reader.path([settings.get("script"), settings.get("scripts")], folder)
                found |= reader.command(settings.get("inline"), folder, ".", here=False)
            elif kind == "file":
                found |= reader.path(settings.get("source"), folder)
            else:
                found |= reader.value(settings, folder)
    return found | Reads(frozenset(reader.alternatives))


def _commands(reader: _Reader, folder: str, command: Any, working_dir: Any) -> Reads:
    base = "."
    if isinstance(working_dir, str):
        named = reader.name(_unquote(working_dir), folder)
        if named is None:
            return reader.command(command, folder, ".") | Reads(unknown=True, anywhere=True)
        base = named
    return reader.command(command, folder, base)


def _under(path: str, name: str) -> bool:
    return path == name or path.startswith(name.rstrip("/") + "/") or name == "." and not path.startswith("..")


def differs(old: str | None, new: str | None) -> bool:
    """A link is not followed and a file above the size limit is not read: what they hold is not known."""
    return old != new or bool({LINK, TOO_LARGE} & {old, new})


def changed_only(old: FileDigests, new: FileDigests, limit: int = MAX_CHANGED_BYTES,
                 entries: int = MAX_LISTED) -> tuple[FileDigests, FileDigests]:
    """Both sides with only the files that differ, and the links and large files, whose contents are not known.

    A file that is not listed is then the same on both sides, or on neither. When the files that
    differ do not fit in `limit` bytes or `entries` entries, only the OpenTofu, Terragrunt and lock files, and
    the Terraform files that an OpenTofu file replaces, are kept and both sides are not complete:
    every file that a script reads then counts as changed. `cut` says that even those did not fit in
    `MAX_NAMED` entries. OpenTofu and Terragrunt files beside the Terraform files are kept even when they are the same, because a note names them.
    """
    from blastradius.parser.other_files import MAX_NAMED, callers, kept as named, matters, replaced_by

    paths = sorted(path for path in old.digests.keys() | new.digests.keys()
                   if differs(old.digests.get(path), new.digests.get(path)) or named(path))
    # The OpenTofu file that takes the place of a changed Terraform file.
    twins = [twin for path in paths if (twin := replaced_by(path)) and (twin in old.digests or twin in new.digests)]
    paths = sorted({*paths, *twins, *callers({*paths, *twins}, old.digests.keys() | new.digests.keys())})
    size = sum(len(path.encode()) + len(old.digests.get(path, "")) + len(new.digests.get(path, "")) for path in paths)
    fits = size <= limit and len(paths) <= entries
    complete = old.complete and new.complete and fits
    # The changed files, and those that replace one, come first.
    few = sorted((path for path in paths if matters(path) or replaced_by(path) in twins),
                 key=lambda path: path not in twins and not differs(old.digests.get(path), new.digests.get(path)))
    kept = paths if fits else few[:MAX_NAMED]
    cut = old.cut or new.cut or not fits and len(few) > MAX_NAMED
    return (FileDigests({path: old.digests[path] for path in kept if path in old.digests}, old.outside, complete, cut),
            FileDigests({path: new.digests[path] for path in kept if path in new.digests}, new.outside, complete, cut))


def without(files: FileDigests, unused: Container[str], directory: str = ".") -> FileDigests:
    """The same files without those that nothing uses, which are given by their path in the repository."""
    return replace(files, digests={path: digest for path, digest in files.digests.items()
                                   if posixpath.normpath(posixpath.join(directory, path)) not in unused})


_RUN = re.compile(r"[\w.-]+")
_GOES_ON = re.compile(r"[\w-]|\.\w")


def _runs(text: str) -> dict[str, list[int]]:
    """Where each word of a text begins, also without what follows a point (`x.sh.`). No name of a file is longer than `LONGEST_NAME`."""
    found: dict[str, list[int]] = {}
    for run in _RUN.finditer(text):
        for end in {len(run[0]), *(at for at, letter in enumerate(run[0][:LONGEST_NAME + 1]) if letter == ".")}:
            found.setdefault(run[0][:end], []).append(run.start())
    return found


def _places(name: str, text: str) -> list[int]:
    found = [text.find(name)]
    while found[-1] >= 0:
        found.append(text.find(name, found[-1] + 1))
    return found[:-1]


def _named_in(path: str, texts: Iterable[tuple[str, str, str, dict[str, list[int]]]]) -> bool:
    """Whether `path`, from the analyzed folder or from a command's own folder, is a part of a command text (with its `_runs`)."""
    for text, base, folder, runs in texts:
        for form in {path, posixpath.relpath(path, base), posixpath.relpath(path, folder)} if folder else {posixpath.relpath(path, base)}:
            # The word of the name that is the least often in the text: `x7` of `app/x7`. A name such as `@` has none.
            words = [(runs.get(word[0], []), word.start()) for word in _RUN.finditer(form)] or [(_places(form, text), 0)]
            places, offset = min(words, key=lambda found: len(found[0]))
            for place in places:
                at, end = place - offset, place - offset + len(form)
                if at >= 0 and text.startswith(form, at) and not _GOES_ON.match(text, end) and not (at and _RUN.match(text[at - 1])):
                    return True
    return False


def _in_folder(name: str, paths: list[str]) -> list[str]:
    """The file `name`, or the files in the folder `name`. `paths` is sorted."""
    if name == ".":
        return [path for path in paths if not path.startswith("..")]
    at, start, end = (bisect_left(paths, text) for text in (name, name + "/", name + "0"))   # `0` follows `/`
    return paths[at:at + 1 if paths[at:at + 1] == [name] else at] + paths[start:end]


def _ends(path: str) -> Iterator[int]:
    """Where the names of a file and of each folder that holds it end."""
    yield from (found.start() for found in re.finditer("/", path))
    yield len(path)


def _counted(path: str) -> bool:
    """Terraform files are analyzed, and documents are not run."""
    return not _ANALYZED.search(path) and posixpath.basename(path).lower() not in _DOCUMENTS


def changed_names(reads: Reads, folders: Iterable[str], old: Optional[FileDigests],
                  new: Optional[FileDigests]) -> tuple[list[str], list[str], list[str]]:
    """The files that `reads` names and that differ, those that it can read, and the names of those that could not be seen.

    The name of a file that is not complete can be every file of the repository. Without a repository, and for a part of a
    command that can be anything, it is every file in the analyzed folder and in the folders of its local modules (`folders`).
    Terraform files, which are analyzed, and documents never count.
    The callers leave out the files that the code certainly does not use (`file_use.files_beside`).
    A changed file whose path is a part of a command text counts as read too.
    """
    unknown = "a file whose name is set outside the Terraform files"
    if old is None or new is None:
        return [], [], sorted(reads.names) + ([unknown] if reads.unknown else [])
    changed: list[str] = []
    possible: list[str] = []   # shown as "can use"
    unseen: list[str] = []
    complete = old.complete and new.complete
    every = sorted(old.digests.keys() | new.digests.keys())
    for name in sorted(reads.names):
        if name.startswith("/") or name.startswith("..") and not (old.outside and new.outside):
            unseen.append(name)
            continue
        keys = _in_folder(name, every)   # and the links on the way to it
        keys += [name[:end] for end in _ends(name) if name[:end] not in keys[:1] and any(
            side.digests.get(name[:end], "").startswith(LINK) for side in (old, new))]
        differ = [path for path in sorted(keys) if differs(old.digests.get(path), new.digests.get(path))]
        if not keys and not complete:
            changed.append(name)   # not listed, so not known
        elif any(_under(name, path) for path in differ):
            changed.append(name)
        else:
            possible += differ   # files in a folder with that name
    differing = [path for path in every
                 if differs(old.digests.get(path), new.digests.get(path)) and _counted(path)]
    if reads.unknown:
        if not complete:
            possible.append("files of the Terraform folder")
        roots = {posixpath.normpath(folder) for folder in folders} | {"."}
        possible += [path for path in differing if reads.anywhere and old.outside and new.outside or any(
            _under(path, root) and not (root == "." and path.startswith("..")) for root in roots)]
    if reads.folders:
        if not complete:
            possible.append("files in the folder of a command")
        possible += [path for path in differing if any(_holds(folder, path) for folder in reads.folders)]
    if reads.words:
        possible += [path for path in differing if any(path[:end] in reads.words for end in _ends(path))]
    if reads.texts:
        if not complete:
            changed.append("files that a command names")
        found = set(changed)
        texts = [(text, base, folder, _runs(text)) for text, base, folder in reads.texts]
        changed += [path for path in differing if path not in found and _named_in(path, texts)]
    certain = dict.fromkeys(changed)
    return list(certain), [path for path in dict.fromkeys(possible) if path not in certain], unseen
