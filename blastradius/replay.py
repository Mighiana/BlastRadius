"""Replay first-parent Terraform changes using the Git gate."""

from __future__ import annotations

import argparse
import json
import os
import posixpath
import re
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache, partial
from pathlib import Path

from blastradius import gitsource as git
from blastradius.brand import NAME
from blastradius.cli import git_report
from blastradius.graph.topics import FILES, ORDER
from blastradius.parser.limits import MAX_INPUT_BYTES, check_text_depth
from blastradius.parser.local_modules import local_folder
from blastradius.parser.terraform_parser import _load_hcl
from blastradius.policy import PolicyError, load_policy_file
from blastradius.report import _safe_markdown
from blastradius.security.decision import Decision

SHALLOW = "the history ends here: this is a shallow clone"
STILL, GONE, UNKNOWN = "still there", "no longer there", "not known"
BLOCK, REVIEW, SAFE = Decision.BLOCK.value, Decision.REVIEW.value, Decision.SAFE.value
UNCHECKED = "UNCHECKED"
OTHER = "Other changes to look at"
EMPTY = dict(new_findings=[], new_critical_path_details=[], analysis_complete=True)


def _worker():
    # Keep the offline environment and immutable object cache local to replay processes.
    os.environ.update(GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0")
    run = git._run
    cached = lru_cache(maxsize=96)(run)

    def read(repo, args, binary=False):
        if args[0] in ("ls-tree", "show", "diff-tree", "grep"):
            return cached(repo, tuple(args), binary)
        return run(repo, args, binary)

    git._run = read


def _plain(text):
    return "".join(c for c in text if c.isprintable())


def _cut(text, limit):
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _history(args):
    repo = git.require_repository(args.repo)
    tip = git.resolve_ref(repo, args.ref)
    shallow = git._run(repo, ["rev-parse", "--is-shallow-repository"]).strip() == "true"
    # NUL before each record and between fields. Consume fixed fields first
    # since the subject and the parent list can themselves be empty.
    output = git._run(
        repo,
        [
            "log",
            "--first-parent",
            "--diff-merges=first-parent",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--no-show-signature",
            "--name-only",
            "-z",
            "--format=%x00%H%x00%P%x00%cs%x00%s",
            f"--max-count={args.last}",
            tip,
            "--",
            "*.tf",
            "*.tfvars",
        ],
    )
    fields = iter(output.split("\0"))
    next(fields)
    changes = []
    for sha in fields:
        if not sha:
            break
        parents, date, subject = next(fields), next(fields), next(fields)
        paths = []
        for path in fields:
            if not path:
                break
            paths.append(path if paths else path.removeprefix("\n"))
        if parents and paths:
            changes.append(
                dict(
                    sha=sha,
                    base=parents.split()[0],
                    date=date,
                    subject=_cut(_plain(subject), 160),
                    files=paths,
                )
            )
    return tip, shallow, changes


def _folder(path):
    return posixpath.dirname(path) or "."


@lru_cache(maxsize=4096)
def _sources(repo, oid):
    text = git._run(repo, ["cat-file", "blob", oid])
    if "module" not in text:
        return ()
    try:
        check_text_depth(text)
        doc = _load_hcl(text.removeprefix("\ufeff"), oid)
        return tuple(
            source
            for block in doc.get("module", [])
            for body in block.values()
            if isinstance(body, dict) and isinstance(source := body.get("source"), str)
        )
    except Exception:
        # Whatever is wrong with this file, the check of its own folder reports it.
        return ()


def _roots(repo, change):
    # Each side on its own: the change can add or remove a folder, or turn around which module calls which.
    return sorted({root for sha in (change["base"], change["sha"]) for root in _roots_at(repo, sha, change["files"])})


def _roots_at(repo, sha, files):
    folders = set()
    callers = defaultdict(set)
    for entry in git._run(repo, ["ls-tree", "-rzl", sha]).split("\0"):
        meta, _, path = entry.partition("\t")
        if not path.endswith(".tf"):
            continue
        folder = _folder(path)
        folders.add(folder)
        mode, _, oid, size = meta.split()
        if not mode.startswith("100") or int(size) > MAX_INPUT_BYTES:
            continue
        for source in _sources(repo, oid):
            target = local_folder(source, folder)
            if target and target != folder:
                callers[target].add(folder)

    starts = set()
    for path in files:
        folder = _folder(path)
        # Variable files may live below the root, e.g. infra/env/prod.tfvars.
        if path.endswith(".tfvars"):
            while folder != "." and folder not in folders and folder not in callers:
                folder = _folder(folder)
        starts.add(folder)
    roots = set()
    for start in starts:
        pending, seen, found = {start}, set(), set()
        while pending:
            folder = pending.pop()
            seen.add(folder)
            if folder in callers:
                pending.update(callers[folder] - seen)
            elif folder in folders:
                found.add(folder)
        # Modules that call each other in a circle have no root. Then the changed folder itself is checked.
        roots |= found or {start} & folders
    return roots


def _items(report):
    return report["new_findings"] + report["new_critical_path_details"]


def _status(items):
    states = {item["status"] for item in items}
    if STILL in states:
        return STILL
    return GONE if states == {GONE} else UNKNOWN


def _check(repo, policy, change, root):
    report = git_report(repo, change["base"], change["sha"], root, policy)
    if report["nothing_to_analyze"]:   # for example a folder that holds only values for other folders
        raise git.GitAnalysisError("This folder has no resources or modules, so there is nothing to check in it. "
                                   "Which other folders use its files is not known.")
    result = {
        key: report[key]
        for key in (
            "decision",
            "headline",
            "analysis_complete",
            "places_to_look",
            "new_findings",
            "new_critical_path_details",
        )
    }
    return result


def _track(result, repo, tip, policy, change):
    current = result
    if tip != change["sha"]:
        try:
            current = git_report(repo, change["base"], tip, result["root"], policy)
        except Exception as exc:
            # No such folder before the change and none now: what the change added is gone.
            current = EMPTY if str(exc).startswith("No .tf files in ") else None
    ids = {item["id"] for item in _items(current)} if current else set()
    absent = GONE if current and current["analysis_complete"] else UNKNOWN
    for item in _items(result):
        item["status"] = STILL if item["id"] in ids else absent
    result["status"] = _status(_items(result))


def _error(exc):
    return _cut(_plain(str(exc)), 300) or type(exc).__name__


def _change(change, *, repo, tip, policy, only):
    results = []
    change.update(roots=results, decision=UNCHECKED, omitted_roots=0)
    try:
        roots = _roots(repo, change)
    except Exception as exc:
        change["error"] = _error(exc)
        return change
    if only:
        if only not in roots:
            return None
        roots = [only]
    if not roots:
        change["error"] = "No Terraform root found for this change."
        return change
    change["omitted_roots"] = len(roots[5:])
    for root in roots[:5]:
        try:
            result = _check(repo, policy, change, root)
        except Exception as exc:
            result = dict(decision=UNCHECKED, error=_error(exc))
        results.append(dict(root=root, **result))
    decisions = {r["decision"] for r in results}
    if change["omitted_roots"]:
        decisions.add(UNCHECKED)
    change["decision"] = next(d for d in (BLOCK, REVIEW, UNCHECKED, SAFE) if d in decisions)
    for result in results:
        if "error" not in result and (result["decision"] == BLOCK or _items(result)):
            _track(result, repo, tip, policy, change)
    if BLOCK in decisions:
        change["status"] = _status(r for r in results if r["decision"] == BLOCK)
    return change


def _named(root):
    return root["decision"] == REVIEW and (root["places_to_look"] or _items(root))


def _summary(changes):
    return dict(
        changes=len(changes),
        safe=sum(c["decision"] == SAFE for c in changes),
        named_reviews=sum(
            c["decision"] == REVIEW and any(map(_named, c["roots"])) for c in changes
        ),
        reviews=sum(c["decision"] == REVIEW for c in changes),
        blocked=sum(c["decision"] == BLOCK for c in changes),
        unchecked=sum(
            bool(c.get("error") or c["omitted_roots"] or any("error" in r for r in c["roots"]))
            for c in changes
        ),
    )


def _first(texts, limit=3):
    """The first few, each cut to a readable length. A text comes with what follows it uncut."""
    texts = list(dict.fromkeys(texts))
    shown = [_cut(text, 110) + end for text, end in texts[:limit]]
    return "; ".join(shown) + (f"; and {len(texts) - limit} more" if len(texts) > limit else "")


def _since(title, status):
    """What became of a risk. One that is an event, such as a removal, is not "still there"."""
    if re.search(r"\b(?:was|were) removed|is replaced|different startup script", title):
        return " (not found at the selected ref)" if status == GONE else ""
    return f" ({status})"


def _found(root):
    """What to say about one root: its findings, or else the places to look at."""
    items = _items(root)
    if items:
        return _first(
            (title, _since(title, item["status"]))
            for item in items
            for title in [item["title"] if "title" in item else " → ".join(item["nodes"])]
        )
    places = root["places_to_look"]
    if places and root["decision"] == REVIEW:
        topics = sorted({place.get("topic", FILES) for place in places}, key=ORDER.index)
        return f"{', '.join(topics)}: look at {len(places)} place{'s' * (len(places) != 1)}: " + _first(
            ((f"{place['address']}: {place['text']}", "") for place in places), 2
        )
    return root["headline"]


def _topic(change):
    """The most important thing that the places of a change are about. FILES when nothing is named."""
    topics = {p.get("topic", FILES) for r in change["roots"] if r["decision"] == REVIEW for p in r["places_to_look"]}
    return min(topics or {FILES}, key=ORDER.index)


def _by_topic(changes):
    """`3 permissions, 1 network`: one topic for each change."""
    found = Counter(map(_topic, changes))
    return ", ".join(f"{found[topic]} {topic}" for topic in ORDER if found[topic])


def _sections(changes):
    """The changes in the order in which a person wants to see them."""
    risky = [c for c in changes if c["decision"] == REVIEW and any("error" not in r and _items(r) for r in c["roots"])]
    return (
        ("Would have been blocked", [c for c in changes if c["decision"] == BLOCK]),
        ("New risks to look at", risky),
        (OTHER, sorted((c for c in changes if c["decision"] == REVIEW and c not in risky), key=lambda c: ORDER.index(_topic(c)))),
        ("Not checked", [c for c in changes if c["decision"] == UNCHECKED]),
    )


def _rows(change):
    """Pairs of a folder and what was found there."""
    rows = [("", change["error"])] if "error" in change else []
    # The strictest folders first; one without a question is left out.
    for wanted in (BLOCK, REVIEW, UNCHECKED):
        rows.extend(
            (r["root"], r["error"] if "error" in r else _found(r)) for r in change["roots"] if r["decision"] == wanted
        )
    if change["omitted_roots"]:
        rows.append(("", f"Only five roots checked, {change['omitted_roots']} more omitted."))
    return rows


def _render(data, md):
    counts = data["summary"]
    lines = [
        ("# " if md else "") + f"{NAME} replay",
        "",
        f"The last {counts['changes']} Terraform change{'s' * (counts['changes'] != 1)} up to {data['ref'][:10]}:",
        "",
        f"- {counts['blocked']} would have been blocked",
        f"- {counts['reviews']} would have asked for a look"
        + (f", {counts['named_reviews']} of them with the exact places" if counts["reviews"] else ""),
        f"- {counts['safe']} needed no review",
    ]
    if counts["unchecked"]:
        lines.append(f"- {counts['unchecked']} could not be checked in full")
    lines.extend(["", "A block means the rules would have stopped the change. It may have been intended."])
    if data["shallow"]:
        lines.extend(["", SHALLOW])

    def clean(value):
        if not md:
            return _plain(value)
        # No strikethrough and no link from a text that somebody else wrote.
        text = _safe_markdown(_plain(value)).replace("~", "\\~")
        return text.replace("://", ":\u200b//").replace("www.", "www\u200b.")

    for title, changes in _sections(data["changes"]):
        if not changes:
            continue
        lines.extend(["", ("## " if md else "") + f"{title} ({len(changes)})", ""])
        if title == OTHER:
            lines.extend([f"What they are about: {_by_topic(changes)}.", ""])
        if md:
            lines.extend(["Commit | Date | Change | Folder | What to look at", "--- | --- | --- | --- | ---"])
        for c in changes:
            about = [c["sha"][:10], c["date"], c["subject"]]
            if md:
                lines.extend(" | ".join(map(clean, [*about, *row])) for row in _rows(c))
            else:
                lines.append("  ".join(map(clean, about)))
                lines.extend("    " + clean(f"{folder}: {text}" if folder else text) for folder, text in _rows(c))
    return "\n".join(lines)


def run_replay(argv, out):
    parser = argparse.ArgumentParser(prog="blastradius replay")
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--ref", default="HEAD")
    parser.add_argument("--last", type=int, default=50)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--terraform-dir")
    parser.add_argument("--policy")
    parser.add_argument("--format", choices=("summary", "markdown", "json"), default="summary")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code
    try:
        if not 1 <= args.last <= 500 or not 1 <= args.jobs <= 4:
            raise ValueError("--last must be 1..500 and --jobs must be 1..4")
        only = (
            posixpath.normpath(args.terraform_dir.replace("\\", "/"))
            if args.terraform_dir
            else None
        )
        if only and (only.startswith(("/", "../")) or only == ".."):
            raise ValueError("--terraform-dir must be inside the repository")
        policy = load_policy_file(args.policy) if args.policy else None
        with ProcessPoolExecutor(args.jobs, initializer=_worker) as pool:
            tip, shallow, history = pool.submit(_history, args).result()
            check = partial(_change, repo=args.repo, tip=tip, policy=policy, only=only)
            changes = []
            for index, change in enumerate(pool.map(check, history), 1):
                if change:
                    changes.append(change)
                if len(history) > 1:
                    print(f"Processed {index} of {len(history)} changes", file=sys.stderr)
        if not changes:
            raise ValueError("No Terraform change to check." + (" " + SHALLOW if shallow else ""))
    except (ValueError, OSError, PolicyError, git.GitAnalysisError) as exc:
        print(f"error: {_error(exc)}", file=sys.stderr)
        return 2
    data = dict(
        schema_version=1, ref=tip, shallow=shallow, summary=_summary(changes), changes=changes
    )
    if shallow:
        data["notice"] = SHALLOW
    print(
        json.dumps(data) if args.format == "json" else _render(data, args.format == "markdown"),
        file=out,
    )
    return 0
