"""Which changed files of a repository the Terraform code can use, and which it certainly does not.

An application and its Terraform code often live in one repository. A change of the application says nothing about
the Terraform code, unless the code reads that file, packs it, or gives its folder to something. Terraform finds a
file only by a path, and the path is written somewhere in the code, as a whole or in parts. So every text between two
quotes is taken as a path here, whatever it is for: a file that no text can lead to is not used.

Where that cannot be known (`file(var.name)`, a folder that a variable gives, a program, a module that was not read),
every file counts as used.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Callable, Collection, Container, Iterable, Mapping, Optional

from blastradius.parser.script_files import FileDigests, unescaped
from blastradius.parser.variable_files import all_modules_read

MAX_PROGRAMS = 8               # programs of one change whose text is read
MAX_TEMPLATES = 40             # and templates, which can read files too
MAX_NAMES = 200                # local values and variables that are followed
MAX_READ_BYTES = 64 * 1024     # the longest of these texts
MAX_ONE_BY_ONE = 500           # changed files that are looked at one by one

# Texts for people by their name. A changelog is not one of them: programs read the version in it.
_FOR_PEOPLE = frozenset({"readme.md", "contributing.md", "security.md", "license.md", "code_of_conduct.md", "support.md",
                         "agents.md", "claude.md"})

# A comment, unless it holds `${`: then it can belong to a text over several lines, where Terraform fills it in.
_COMMENT = re.compile(r"""^[ \t]*(?:#|//)(?:(?![$%]\{)[^\n])*$|(?<=[ \t])(?:#|//)[^\n"$%]*$""", re.MULTILINE)
_DESCRIPTION = re.compile(r'^([ \t]*(?:description|error_message)[ \t]*=[ \t]*)"(?:[^"\\\n$%]|\\.|\$(?!\{)|%(?!\{))*"', re.MULTILINE)
_SOURCE = re.compile(r'\bsource\s*=\s*"[^"\n]*"')   # the folder of a module is looked at elsewhere, or is not in the repository
_PLACE = r"path\s*\.\s*(module|root|cwd)\b"
# The name of the folder, without the folders above it: `basename(abspath(path.module))`, `regex("/infra/([^/]+)/x$", ...)[0]`.
_ONLY_A_NAME = re.compile(
    rf"\bbasename\s*\(\s*(?:(?:abspath|dirname)\s*\(\s*)*{_PLACE}[\s)]*"
    rf'|\bregex\s*\(\s*"[^"()\[\]\\]*\(\[\^/\]\+\)[^"()\[\]\\]*"\s*,\s*(?:abspath\s*\(\s*)?{_PLACE}[\s)]*')
_PLACE_IN_TEXT = re.compile(rf"\$\{{\s*(?:abspath\s*\(\s*)?{_PLACE}\s*\)?\s*\}}(?=/)")
_ANY_PLACE = re.compile(rf"(?<![\w.-]){_PLACE}")
_QUOTED = re.compile(r'(?="([^"\n]*)")')   # quotes inside `${...}` would hide the end of a text, so each quote starts one
_THIS_FOLDER = re.compile(r'(?:[=\[]|\b(?:abspath|dirname|fileset|pathexpand)\s*\()\s*"\."')   # and not `split(".", name)`
_COMPUTED = re.compile(r"\$\{[^{}]*\}|%\{[^{}]*\}|%[-+ #0]*(?:\[\d+\])?\d*(?:\.\d+)?(?:\[\d+\])?[a-zA-Z]|[*?]")
_READS = re.compile(r"\b(?:templatefile|file(?:base64\w*|exists|set|list|md5|sha\w+)?)\s*(?=[(#/])")   # `filelist`: see `listed`
_NAMES_TERRAFORM = re.compile(r"\.(?:tf|tofu|tfvars|hcl)\b")
_READS_A_TEXT = re.compile(r'\b(?:templatefile|file(?:base64\w*|exists|md5|sha\w+)?)\s*\(\s*"')
_LISTS = re.compile(r'\bfileset\s*\(\s*("[^"\n]*"|[^(),"\n]*(?:\([^()\n]*\))?)\s*,\s*"([^"\n]*)"\s*\)')
_AN_ENDING = re.compile(r"[\w${}.*/-]*?\*?(\.\w+)")
_ASKS_A_PROGRAM = re.compile(r'(?:^|\*/)[ \t]*data[ \t]*(?:/\*.*?\*/[ \t]*)?"?external\b', re.MULTILINE)
_EXTERNAL = re.compile(r'^([ \t]*)data[ \t]*"?external"?[ \t]+"?[\w-]+"?[ \t]*\{[\s\S]*?(?:\}[ \t]*$|^\1\})', re.MULTILINE)
# Another folder than the one that is written: `dirname(path.module)`.
_FROM_A_FOLDER = re.compile(rf"\b(?:dirname|replace|trim\w*|substr|regex\w*|split)\s*\(\s*(?:\w+\s*\(\s*)*{_PLACE}")
_JOINS = re.compile(r'\bjoin\s*\(\s*""|%s%s')
# Names of files can be in a file, too.
_DECODES = re.compile(r"\b(?:yaml|json|csv)decode\s*\(\s*(?:\w+\s*\(\s*)*(?:file|templatefile)\s*\(")
# Settings in which a provider or a module gets a file or a folder, with a value that is not a text.
_GETS_A_FILE = re.compile(
    r"(?:^|[{,(])[ \t]*(?:\w+_)?(?:files?|filename|filepath|file_paths?|dir|directory|folder|source_paths?|config_path|zip_path|chart|context"
    r'|dockerfile|package|manifest|source)[ \t]*=(?!=)[ \t]*', re.MULTILINE)
_FROM_ELSEWHERE = re.compile(
    r"\b(?:(var|local)\s*\.\s*([\w-]+)|\w+\s*\.\s*(?:value|key)\b|module\s*\.|data\s*\.(?!\s*archive_file\b))")
# `file_path`, the name that `for file_path in ...` gives to something. Not a reference, a function or a word of the language.
_A_NAME = re.compile(r"(?<![\w.%-])(?!(?:true|false|null|for|in|if)\b)[a-zA-Z_][\w-]*(?!\s*\()(?![\w.-])(?!\s*=[^=])")
_TEXT = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
# A function that gives one of the texts that it gets. Any other can put a name together: `join("", ["policy.", "json"])`.
_MAKES_A_TEXT = re.compile(
    r"\b(?!(?:try|can|one|coalesce|coalescelist|element|lookup|concat|flatten|distinct|merge|tolist|toset|tomap|tostring|keys|values"
    r"|abspath|pathexpand|file(?:base64\w*|exists|md5|sha\w+)?|templatefile|a_list)\s*\()[a-z]\w*\s*\(")
_TEMPLATES = re.compile(r'\btemplatefile\s*\(\s*"([^"\n]*)"')
_TEXTS_AS_TEMPLATES = re.compile(r'"template_file"|\btemplate_file\b|\btemplatestring\s*\(')
_READ_AS_TEXT = re.compile(r'\bfile\s*\(\s*"([^"\n]*)"')
_REMOTE_MODULE = re.compile(r'\bsource"?\s*[=:]\s*"(?!\.{1,2}/|(?:[\w-]+(?:\.[\w-]+)+/)?[\w-]+/[\w-]+")')

# What a program can call or do to read files whose names are not in it.
_READS_MANY = re.compile(
    r"\bgit\b(?![\s\",]+(?:describe|rev-parse|rev-list|tag|remote|config|branch|symbolic-ref|ls-remote)\b)"   # these know commits
    r"|\b(?:find|tar|zip|rsync|glob|rglob|walk|listdir|iterdir|scandir|readdir\w*|terraform|tofu|terragrunt|make|docker"
    r"|podman|npm|npx|yarn|pnpm|pip|go|cargo|mvn|gradle|eval)\b"
    r"|\bsys\.path\b|\bPYTHONPATH\b|\bNODE_PATH\b|\bRUBYLIB\b|\bPERL5LIB\b|\bimportlib\b|\b__import__\b"   # code from another place
    r"|\*\*|/\*(?=[\s\"');|&]|$)|\bls\b[^\n|]*[ ]-\w*R|\bgrep\b[^\n|]*[ ]-\w*[rR]", re.MULTILINE)
_SCRIPT = re.compile(r"(?:\$\{\s*path\.(module|root|cwd)\s*\}/|(?<![\w./$}-]))((?:\.{1,2}/)*[\w][\w./-]*)")
_SCRIPT_ENDING = re.compile(r"\.(?:sh|bash|zsh|py|rb|pl|js|mjs|cjs|ts|ps1|php|lua|go)$", re.IGNORECASE)


def for_people(path: str) -> bool:
    """A text that no program reads for a value, by its usual name."""
    return posixpath.basename(path).lower() in _FOR_PEOPLE


Read = Callable[[Collection[str]], Mapping[str, str]]   # the texts of files by their path; one that is not known is left out


@dataclass
class _Uses:
    everything: str = ""                                        # why every file counts, or ""
    given: str = ""                                             # the same, but a person gives the name: never that of a Terraform file
    paths: set[str] = field(default_factory=set)                # a file, or a folder with all that is in it
    tails: set[str] = field(default_factory=set)                # `../policies`, from a folder that is not known here
    parts: set[tuple[Optional[str], str]] = field(default_factory=set)   # how a computed path begins and ends
    lists: bool = False                                         # `fileset` gives the names of files in a folder

    def path(self, path: str, whole: bool = False) -> bool:
        """Whether one of these uses leads to the file `path`. `whole`: a computed name is not that of a folder above it."""
        steps = path.split("/")
        holders = ["/".join(steps[:n]) for n in range(1, len(steps) + 1)]
        if "." in self.paths or not self.paths.isdisjoint(holders):
            return True
        if any(f"/{tail}/" in f"/{path}/" for tail in self.tails):
            return True
        return any(
            f"/{holder}".endswith(end) if start is None
            else holder.startswith(start) and holder.endswith(end) and len(holder) >= len(start) + len(end)
            for start, end in self.parts for holder in (holders[-1:] if whole else holders))


def _without_spaces(found: re.Match[str]) -> str:
    return re.sub(r"\s+", "", found[0])


def _joined(folder: str, name: str) -> str:
    return posixpath.normpath(posixpath.join(folder, name))


def _add(uses: _Uses, text: str, bases: Iterable[str], place: Optional[str]) -> None:
    """One text of the code, as the path that it can be. `place` is the folder of a `${path.module}/` that it began with."""
    pieces = _COMPUTED.split(text)
    if "}" in text and "${" not in text and "%{" not in text:   # the end of `"${lookup(var.m, "a")}-lambda"`
        pieces = ["", text.rpartition("}")[2]]
    elif "${" in pieces[-1] or "%{" in pieces[-1]:   # the beginning of `"src/${lookup("`, or a computed part in another one
        pieces = [pieces[0].partition("${")[0].partition("%{")[0], pieces[-1].rpartition("}")[2] if "}" in pieces[-1] else ""]
    first, last = pieces[0], pieces[-1]
    if place is None and first.startswith("/"):
        if "/../" in text and len(pieces) == 1:   # the end of a path that is put together
            uses.tails.add(re.sub(r"^/(?:\.{1,2}/)+", "", first).strip("/"))
        return   # not in the repository
    if len(pieces) == 1:
        if not first or place is None and first == ".":
            return
        for base in [place] if place is not None else bases:
            found = _joined(base, first)
            if not found.startswith(".."):
                uses.paths.add(found)
            elif place is not None or not re.search(r"\w", first):
                uses.paths.add(".")   # above the repository
        if first.startswith("."):
            if tail := re.sub(r"^(?:\.{1,2}/)+", "", first).rstrip("/"):
                if re.search(r"\w", tail):
                    uses.tails.add(posixpath.normpath(tail))
        return
    end = re.sub(r"^/(?:\.{1,2}/)+", "/", last).rstrip("/")
    if re.search(r"^\.\.$|/\.\.?$|/\.\./", end):
        uses.everything = f"a folder above a computed one: {text[:80]}"
        return
    if place is None and not re.search(r"\w", first):
        if first.startswith("."):   # `"../${var.name}"`
            uses.parts.update((_start(base, first), end) for base in bases)
        elif re.search(r"\w", end):
            uses.parts.add((None, end))
        return
    uses.parts.update((_start(base, first), end) for base in ([place] if place is not None else bases))


def _start(base: str, first: str) -> str:
    """How a path begins whose rest is computed."""
    folder, slash, name = first.rpartition("/")
    whole = _joined(base, folder) if slash else posixpath.normpath(base)
    return name if whole == "." else "" if whole.startswith("..") else f"{whole}/{name}"


def _by_name(uses: _Uses, name: str) -> None:
    """A name that is certainly read. Where Terraform runs is not known for a module that is analyzed on its own."""
    name = re.sub(r"^(?:\.{1,2}/)+", "", name)
    if "${" not in name and not _COMPUTED.search(name) and re.search(r"\w", name):
        uses.tails.add(posixpath.normpath(name).strip("/"))


def _value_at(text: str, start: int) -> str:
    """The value that begins here: the rest of the line, and what follows as long as a bracket is open."""
    depth, end = 0, start
    for end in range(start, min(len(text), start + 4000)):
        depth += (text[end] in "([{") - (text[end] in ")]}")
        if depth < 0 or depth == 0 and text[end] in ",\n":
            return text[start:end + 1]
    return text[start:end + 1] if end + 1 >= len(text) else "each.value"   # too long


def _list_at(text: str, start: int) -> Optional[str]:
    """What a loop goes through: `var.files` in `for f in var.files : f`. None when its end is not clear."""
    depth, position = 0, start
    while position < min(len(text), start + 4000):
        if quoted := _TEXT.match(text, position):
            position = quoted.end()
            continue
        if text[position] == ":" and not depth:
            return text[start:position].strip()
        depth += (text[position] in "([{") - (text[position] in ")]}")
        if depth < 0 or text[position] == "?":
            return None
        position += 1
    return None


@dataclass
class _Values:
    """Which values of the code are written in it, in whole or in parts. The variables of `root` get theirs from outside."""

    files: Mapping[str, str]
    root: str
    by_people: bool = False   # the variables of `root` count as known: only a person gives them a value
    seen: dict[tuple[str, str, str], bool] = field(default_factory=dict)
    ends: set[str] = field(default_factory=set)   # how paths end whose other parts are not known: with `../` they can be anywhere

    def known(self, expression: str, folder: str) -> bool:
        """Whether this value is one of the paths that `_add` finds in the texts of the code."""
        rest = _TEXT.sub("", expression)
        return all(self._looped(name[0], folder) for name in _A_NAME.finditer(rest)) and not _MAKES_A_TEXT.search(rest) and self._written(rest, folder) and all(
            self._clear(text, folder) for text in _TEXT.findall(expression))

    def _looped(self, name: str, folder: str) -> bool:
        """Whether a person gives every value of `f` in `[for f in var.files : file(f)]`. A list of files counts by its ending.

        Each loop with this name counts, because the text does not show which of them is meant.
        """
        if not self.by_people:
            return False
        key = "for", name, folder
        if key not in self.seen:
            self.seen[key] = False   # `for f in f`
            loops = [(found[1], _list_at(text, found.end())) for path, text in self.files.items() if (posixpath.dirname(path) or ".") == folder
                     for found in re.finditer(rf"\bfor\s+(?:\w+\s*,\s*)?{re.escape(name)}\s*(,\s*\w+\s*)?\bin\b", text)]
            self.seen[key] = bool(loops) and all(
                not first and loop is not None and (   # `for f, x in`: the number or the key
                    (listed := _LISTS.fullmatch(loop)) is not None and _AN_ENDING.fullmatch(listed[2]) is not None
                    or self.known(loop, folder)) for first, loop in loops)
        return self.seen[key]

    def _written(self, expression: str, folder: str) -> bool:
        return all(found[1] is not None and self._named(found[1], found[2], folder) for found in _FROM_ELSEWHERE.finditer(expression))

    def _clear(self, text: str, folder: str) -> bool:
        """Whether enough of a text with computed parts is written in the code."""
        place = _PLACE_IN_TEXT.match(text)
        text = text[place.end() + 1:] if place else text
        computed = _COMPUTED.findall(text)
        pieces = _COMPUTED.split(text)
        if not computed and "${" not in text:
            return True
        if "${" in "".join(pieces) or any(part[0] == "$" and ("(" in part or "?" in part) for part in computed):
            return False   # a quote or a function in `${...}`
        begins, ends = (bool(re.search(r"\w", piece)) for piece in (pieces[0], pieces[-1]))
        written = all(self._written(part, folder) for part in computed)
        if ends and not written:
            self.ends.add(re.sub(r"^/(?:\.{1,2}/)+", "/", pieces[-1]))
        return ends or written and (place is not None or begins or len(computed) == 1 and not "".join(pieces).strip("/."))

    def _named(self, kind: str, name: str, folder: str) -> bool:
        """Every value that a local value, or a variable of a module, gets."""
        if kind == "var" and folder == self.root:
            return self.by_people
        if len(self.seen) > MAX_NAMES:
            return False
        key = kind, name, folder if kind == "local" else ""
        if key not in self.seen:
            self.seen[key] = True   # a circle is an error in Terraform
            assigned = re.compile(rf"(?:^|[{{,(])[ \t]*{re.escape(name)}[ \t]*=(?!=)[ \t]*", re.MULTILINE)
            self.seen[key] = all(
                self.known(_value_at(text, value.end()), posixpath.dirname(path) or ".")
                for path, text in self.files.items() if kind == "var" or (posixpath.dirname(path) or ".") == folder
                for value in assigned.finditer(text))
        return self.seen[key]


def _uses(files: Mapping[str, str], root: str, values_only: bool) -> _Uses:
    """What the code in `files` (texts by their path in the repository) can use.

    `values_only` asks for files that Terraform reads for a value, and not for those that a program, a module or a
    provider can get. That is enough for texts for people and for Terraform files: nobody keeps values for them there.
    """
    uses = _Uses()
    root = posixpath.normpath(root)
    folders = sorted({posixpath.dirname(path) or "." for path in files} | {root})
    if not values_only and not all_modules_read(files):
        uses.everything = "a module that was not read"
    cleaned: dict[str, str] = {}
    for path, text in files.items():
        text = _COMMENT.sub("", text).replace("$${", "").replace("%%{", "")
        text = _DESCRIPTION.sub(r'\1""', _ONLY_A_NAME.sub("a_name", _SOURCE.sub("", text)))
        cleaned[path] = unescaped(text)
    values, from_people = _Values(cleaned, root), _Values(cleaned, root, by_people=True)
    joins = any(map(_JOINS.search, cleaned.values()))
    for path, text in cleaned.items():
        here = posixpath.dirname(path) or "."
        places = {"module": here, "root": root}
        if "provider::" in text:
            uses.everything = uses.everything or "a function of a provider"
        if "templatestring" in text:
            uses.everything = uses.everything or "a template in a text"   # it can call `file()`
        if not values_only:
            if re.search(r"^[ \t]*provisioner\b|\*/[ \t]*provisioner\b", text, re.MULTILINE):
                uses.everything = uses.everything or "a command"
            if _REMOTE_MODULE.search(files[path]):
                uses.paths.add(root)   # it can look into the folder where Terraform runs
            if _DECODES.search(text):
                uses.everything = uses.everything or "a file with names of files"
            if any(not values.known(_value_at(text, found.end()), here) for found in _GETS_A_FILE.finditer(text)):
                uses.everything = uses.everything or "a file or folder that a variable gives"

        def listed(found: re.Match[str], places: Mapping[str, str] = places) -> str:
            """`fileset(folder, "*.json")`: files with this ending. The folder counts only together with it."""
            ending = _AN_ENDING.fullmatch(found[2])
            if re.search(r"[\[{\\]", found[2].replace("${", "")):   # `{a,b}.json`
                uses.everything = uses.everything or "a file name that is computed"
            if ending is None:
                return found[0] if found[1].startswith('"') else found[0].replace("fileset", "filelist", 1)
            folder = found[1].strip('"')
            place = _PLACE_IN_TEXT.match(folder + "/")
            literal = folder[place.end():].lstrip("/") if place else folder
            if not found[1].startswith('"') or place is None or place[1] != "module" or _COMPUTED.search(literal) or "{" in literal:
                uses.parts.add((None, ending[1]))
            else:
                uses.parts.add((_start(places["module"], literal.rstrip("/") + "/" if literal.strip("/") else ""), ending[1]))
            return "a_list"

        text = _LISTS.sub(listed, text)
        for found in _READS.finditer(text):
            lists = found[0].startswith(("fileset", "filelist"))
            uses.lists |= lists
            name = _value_at(text, found.end() + 1) if text[found.end():found.end() + 1] == "(" else ""
            if not name or not values.known(name, here):
                if lists or not name or not from_people.known(name, here):   # all that is in a folder, or a name that the code puts together
                    uses.everything = uses.everything or "a file name that is computed"
                else:
                    uses.given = uses.given or "a file name that a variable gives"
        for found in _READS_A_TEXT.finditer(text):
            name = text[found.end():].partition('"')[0]
            if not _PLACE_IN_TEXT.match(name):
                _by_name(uses, name)
        if _THIS_FOLDER.search(text):
            uses.paths.update(folders)
        if _FROM_A_FOLDER.search(text):
            uses.everything = uses.everything or "a folder that is computed from another one"
        # `path.module` that is not the beginning of `"${path.module}/name"` stands for the whole folder.
        starts = {found.start(1) for found in _PLACE_IN_TEXT.finditer(text)}
        for found in _ANY_PLACE.finditer(text):
            if found.start(1) not in starts:
                if found[1] == "module":
                    uses.paths.add(here)
                else:   # the folder where Terraform runs is another one when this is a module of other code
                    uses.everything = uses.everything or f"path.{found[1]}"
        for quoted in set(_QUOTED.findall(text)):
            quoted = re.sub(r"\$\{[^{}]*\}", _without_spaces, quoted)   # `"${ var.env }.json"` is one word
            words = [quoted] if not re.search(r"\s", quoted) else [
                word for word in re.split(r"[\s'=;,|&<>()]+", quoted) if "/" in word or re.search(r"[\w}]\.\w", word)]
            for word in words:
                if joins and word.startswith("/"):
                    _by_name(uses, word)
                inner = [*_PLACE_IN_TEXT.finditer(word)]
                if not inner:
                    _add(uses, word, folders, None)
                    continue
                # Also after something else: `--file=${path.module}/x`
                name, place = word[inner[-1].end() + 1:].lstrip("/"), inner[-1][1]
                if place in places:
                    _add(uses, name, folders, places[place])
                if place != "module":
                    _add(uses, "${}/" + name, folders, None)
    uses.parts.update((None, end) for end in values.ends)
    if uses.given and any(map(_NAMES_TERRAFORM.search, cleaned.values())):
        uses.everything = uses.everything or uses.given
    return uses


def _templates(files: Mapping[str, str], root: str, known: Collection[str]) -> list[str]:
    """The files of the repository that Terraform can fill in as a template: such a text can read files itself."""
    names: set[str] = set()
    for text in files.values():
        text = _COMMENT.sub("", text)
        names.update(found := _TEMPLATES.findall(text))
        if len(found) != len(re.findall(r"\btemplatefile\s*\(", text)):   # a computed name
            return sorted(known)
        if _TEXTS_AS_TEMPLATES.search(text):
            names.update(_READ_AS_TEXT.findall(text))
    if not names:
        return []
    if any("${" in _COMPUTED.sub("", name) for name in names):   # quotes inside `${...}`: the rest of the name is not here
        return sorted(known)
    uses = _uses({path: "" for path in files} | {f"{folder}/_": "\n".join(f'file("{name}")' for name in names)
                                                 for folder in {posixpath.dirname(path) or "." for path in files}}, root, True)
    return sorted(known) if uses.everything or uses.given else sorted(path for path in known if uses.path(path))


def _templates_read_none(files: Mapping[str, str], root: str, known: Collection[str], read: Read) -> bool:
    found = _templates(files, root, [path for path in known if not terraform_like(path)])
    if len(found) > MAX_TEMPLATES:
        return False
    texts = read(found) if found else {}
    return all(path in texts and not re.search(r"[$%]\{[^{}]*\bfile\w*\s*\(", texts[path]) for path in found)


def _program_texts(files: Mapping[str, str], root: str, known: Collection[str], read: Read) -> tuple[list[str], bool]:
    """The programs of `data "external"`: what the code says about them and the text of each script, and whether that is all."""
    texts: list[str] = []
    certain = True
    scripts: set[str] = set()
    for path, text in files.items():
        here = posixpath.dirname(path) or "."
        text = _COMMENT.sub("", text)
        blocks = [found[0] for found in _EXTERNAL.finditer(text)]
        certain &= len(blocks) == len(_ASKS_A_PROGRAM.findall(text))
        for block in blocks:
            def script(found: re.Match[str], here: str = here) -> str:
                name = found[2].rstrip("/.")
                bases = [here] if found[1] == "module" else [root, "."] if found[1] else [root, here, "."]
                paths = [_joined(base, name) for base in bases]
                for place in paths:
                    if place in known:
                        scripts.add(place)
                        return " "
                if found[1] or name.startswith(".") or _SCRIPT_ENDING.search(name):
                    scripts.add("")   # it is not there
                return found[0]

            texts.append(_SCRIPT.sub(script, block))
    places = sorted(scripts - {""})[:MAX_PROGRAMS]
    certain &= len(places) == len(scripts)
    contents = read(places) if places else {}
    for place in places:
        content = contents.get(place)
        if content is None:
            certain = False
            continue
        content = "\n".join(line for line in content.split("\n") if not line.lstrip().startswith(("#", "//")) or line.startswith("#!"))
        content = content.replace(posixpath.basename(place), "")
        if any(_SCRIPT_ENDING.search(found[2]) for found in _SCRIPT.finditer(content)):
            certain = False   # it runs or loads another one
        folder = posixpath.dirname(place)
        beside = {posixpath.relpath(path, folder or ".").split("/")[0].partition(".")[0]
                  for path in known if path != place and _SCRIPT_ENDING.search(path) and path.startswith(folder + "/" if folder else "")}
        if any(re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", content) for name in beside if name):
            certain = False   # `import helper`, or a folder with scripts
        texts.append(content)
    return texts, certain


def programs_read_none(files: Mapping[str, str], root: str, changed: Iterable[str], known: Collection[str], read: Read) -> bool:
    """Whether the programs that Terraform asks for values (`data "external"`) certainly read none of the `changed` files.

    A program can read a file whose name is nowhere in the Terraform code. Here its own text counts: it must name no such
    file, no other script, no file with such an ending, and nothing that lists or packs a folder. `known` has the
    files of the repository, and `read` gives the text of one, or None.
    """
    if not any(map(_ASKS_A_PROGRAM.search, files.values())):
        return True
    texts, certain = _program_texts(files, posixpath.normpath(root), known, read)
    if not certain or any(map(_READS_MANY.search, texts)):
        return False
    names = {posixpath.basename(path) for path in changed}
    endings = {posixpath.splitext(name)[1] for name in names} - {""}
    ending = re.compile("(?:" + "|".join(sorted(map(re.escape, endings))) + r")(?![\w-])", re.IGNORECASE) if endings else None
    return not any(name in text for name in names for text in texts) and not (ending and any(map(ending.search, texts)))


_TERRAFORM = re.compile(r"\.(?:tf|tofu)(?:\.json)?$|\.(?:tfvars|hcl)(?:\.json)?$|\.tfbackend$", re.IGNORECASE)


def terraform_like(path: str) -> bool:
    """A file of Terraform or its tools. Whether one that was not read matters is the question of other rules."""
    return bool(_TERRAFORM.search(path))


@dataclass(frozen=True)
class Beside:
    """What is known of the changed files beside the Terraform code. The defaults say nothing."""

    unused: Container[str] = frozenset()   # these files are certainly not used
    link_used: bool = False                # the code can use a link, and what is behind it changed or is not known
    no_code_read: bool = False             # no Terraform file that differs is read for a value
    programs: bool = False                 # nor does a program that Terraform asks for values read one
    harmless_links: Container[str] = frozenset()   # links that lead to no Terraform file


def _matching(uses: _Uses, paths: Mapping[str, bool], terraform: bool = False) -> set[str]:
    """Those of the `paths` that these uses can lead to. True: a link or a submodule, with something else behind it."""
    if uses.everything or uses.given and not terraform:
        return set(paths)
    through = [path for path in uses.paths | uses.tails if "/" in path]
    return {path for path, link in paths.items() if uses.path(path, terraform and not uses.lists) or link and (
        # `config/x.json`, where `config` is a link to another folder.
        any(f"/{path}/" in f"/{name}/" for name in through)
        or any(start is None or start.startswith(path) for start, _ in uses.parts))}


def files_beside(code: Iterable[Mapping[str, str]], root: str, trees: Iterable[Mapping[str, tuple[str, str]]],
                 digests: Iterable[FileDigests], reads: Iterable[Read]) -> Beside:
    """Which of the files that a change touches the code can use, and which it certainly does not.

    Everything is given before and after the change: `code`, the Terraform files of the analyzed folder `root` and of its
    modules by their path in the repository; `trees`, the mode and the Git name of every file; `digests` (paths from `root`);
    and `reads`, which gives the texts of files.
    """
    code, trees, reads = list(code), list(trees), list(reads)
    followed = [{_joined(root, path): digest for path, digest in side.digests.items() if path in side.targets} for side in digests]
    targets = [{_joined(root, path): target for path, target in side.targets.items()} for side in digests]
    changed: dict[str, bool] = {}   # and whether it is a link or a submodule, with something else behind it
    for path in trees[0].keys() | trees[1].keys():
        links = any(side.get(path, ("",))[0] in ("120000", "160000") for side in trees)
        digest = [side.get(path) for side in followed]
        if not links:
            if trees[0].get(path) != trees[1].get(path):
                changed[path] = False
        elif all(digest[n] or path not in trees[n] for n in (0, 1)):   # each side leads to files that are known
            if digest[0] != digest[1]:
                changed[path] = True
        elif trees[0].get(path) != trees[1].get(path) or trees[0][path][0] == "120000":
            changed[path] = True
    if trees[0] == trees[1]:
        return Beside(no_code_read=True, programs=True)
    terraform = [path for path in changed if terraform_like(path)]
    others = {path: link for path, link in changed.items() if path not in terraform}
    values = {path for path in others if for_people(path) and not others[path]}
    rest = {path: link for path, link in others.items() if path not in values}
    if len(rest) > MAX_ONE_BY_ONE:
        return Beside(link_used=any(others.values()))
    used: set[str] = set()
    no_code_read = programs = True
    for files, tree, targeted, read in zip(code, trees, targets, reads):
        def texts(paths: Collection[str], tree: Mapping[str, tuple[str, str]] = tree, targeted: Mapping[str, str] = targeted,
                  read: Read = read) -> Mapping[str, str]:
            real = {path: targeted.get(path, path) for path in paths}
            found = read([path for path in real.values() if tree.get(path, ("",))[0].startswith("100")])
            return {path: found[name] for path, name in real.items() if name in found and len(found[name]) <= MAX_READ_BYTES}

        certain = _templates_read_none(files, root, tree, texts) if changed else True
        by_value = _uses(files, root, True)
        used |= _matching(by_value, dict.fromkeys(values, False)) if certain else values
        if values - used and any(map(_ASKS_A_PROGRAM.search, files.values())):   # a program that names a document reads it
            said, _ = _program_texts(files, posixpath.normpath(root), tree, texts)
            used |= {path for path in values if any(posixpath.basename(path).lower() in text.lower() for text in said)}
        no_code_read &= certain and not _matching(by_value, dict.fromkeys(terraform, False), terraform=True)
        programs &= programs_read_none(files, root, terraform, tree, texts)
        if rest.keys() - used:
            known = certain and programs_read_none(files, root, rest, tree, texts)
            used |= _matching(_uses(files, root, False), rest) if known else set(rest)
    return Beside(
        unused=others.keys() - used,
        link_used=any(others[path] for path in used),
        no_code_read=no_code_read and programs,
        programs=programs,
        harmless_links={path for side in targets for path in side if not any(terraform_like(found.get(path, "")) for found in targets)})
