"""Replay first-parent Terraform changes using the Git gate."""

from __future__ import annotations

import argparse
import json
import os
import posixpath
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache, partial
from pathlib import Path

from lark.exceptions import UnexpectedInput

from blastradius import gitsource as git
from blastradius.cli import git_report
from blastradius.parser.limits import MAX_INPUT_BYTES, check_text_depth
from blastradius.parser.local_modules import local_folder
from blastradius.parser.terraform_parser import _load_hcl, TerraformSyntaxError
from blastradius.policy import PolicyError, load_policy_file
from blastradius.report import _safe_markdown
from blastradius.security.decision import Decision

SHALLOW = "the history ends here: this is a shallow clone"
STILL, GONE, UNKNOWN = "still there", "no longer there", "not known"
BLOCK, REVIEW, SAFE = Decision.BLOCK.value, Decision.REVIEW.value, Decision.SAFE.value
UNCHECKED = "UNCHECKED"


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
                    subject=_plain(subject)[:160],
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
    check_text_depth(text)
    try:
        doc = _load_hcl(text.removeprefix("\ufeff"), oid)
    except (UnexpectedInput, TerraformSyntaxError):
        # Let the gate report syntax errors in the selected configuration.
        return ()
    return tuple(
        body.get("source")
        for block in doc.get("module", [])
        for body in block.values()
        if isinstance(body, dict)
    )


def _roots(repo, change):
    folders = set()
    callers = defaultdict(set)
    # Both sides, because the change can add or remove a whole folder.
    entries = {
        entry
        for sha in (change["base"], change["sha"])
        for entry in git._run(repo, ["ls-tree", "-rzl", sha]).split("\0")
    }
    for entry in sorted(entries):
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

    pending = set()
    for path in change["files"]:
        folder = _folder(path)
        # Variable files may live below the root, e.g. infra/env/prod.tfvars.
        if path.endswith(".tfvars"):
            while folder != "." and folder not in folders and folder not in callers:
                folder = _folder(folder)
        pending.add(folder)
    seen = set()
    roots = set()
    while pending:
        folder = pending.pop()
        seen.add(folder)
        if folder in callers:
            pending.update(callers[folder] - seen)
        elif folder in folders:
            roots.add(folder)
    return sorted(roots)


def _items(report):
    return report["new_findings"] + report["new_critical_path_details"]


def _status(items):
    states = {item["status"] for item in items}
    if STILL in states:
        return STILL
    return GONE if states == {GONE} else UNKNOWN


def _check(repo, policy, change, root):
    report = git_report(repo, change["base"], change["sha"], root, policy)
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
        except Exception:
            current = None
    ids = {item["id"] for item in _items(current)} if current else set()
    absent = GONE if current and current["analysis_complete"] else UNKNOWN
    for item in _items(result):
        item["status"] = STILL if item["id"] in ids else absent
    result["status"] = _status(_items(result))


def _error(exc):
    return _plain(str(exc))[:300] or type(exc).__name__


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
    if BLOCK in decisions:
        for result in results:
            if result["decision"] == BLOCK or ("error" not in result and _items(result)):
                _track(result, repo, tip, policy, change)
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


def _render(data, md):
    counts = data["summary"]
    lines = [
        ("# " if md else "") + "BlastRadius replay",
        "",
        (
            "Changes: {changes}. No review needed: {safe}. Review needed: {reviews} "
            "({named_reviews} with named places to look at). Would have been blocked: {blocked}. "
            "Could not be checked in full: {unchecked}."
        ).format(**counts),
        "",
        "A block means the rules would have stopped the change. It may have been intended.",
    ]
    if data["shallow"]:
        lines.extend(["", SHALLOW])

    def clean(value):
        return _safe_markdown(_plain(value)) if md else _plain(value)

    for c in data["changes"]:
        errors = [c["error"]] if "error" in c else []
        errors.extend(f"{r['root']}: {r['error']}" for r in c["roots"] if "error" in r)
        if c["omitted_roots"]:
            errors.append(f"Only five roots checked, {c['omitted_roots']} more omitted.")
        for error in errors:
            lines.append(f"- {c['sha'][:10]} {clean(error)}")

    for decision, title in [
        (BLOCK, "Would have been blocked"),
        (REVIEW, "Reviews with named findings"),
    ]:
        rows = []
        for c in data["changes"]:
            if c["decision"] != decision:
                continue
            for r in c["roots"]:
                if decision == BLOCK and "status" not in r:
                    continue
                if decision == REVIEW and not _named(r):
                    continue
                notes = [r["headline"]]   # it names the first places
                for item in _items(r):
                    label = item["title"] if "title" in item else " → ".join(item["nodes"])
                    notes.append(label + (" (" + item["status"] + ")" if "status" in item else ""))
                row = [
                    c["sha"][:10],
                    c["date"],
                    c["subject"],
                    r["root"],
                    " ".join(notes),
                    r.get("status", ""),
                ]
                if not md and not row[-1]:
                    row.pop()
                rows.append(" | ".join(map(clean, row)))
        if rows:
            lines.extend(["", ("## " if md else "") + title, ""])
            if md:
                lines.extend(
                    [
                        "Commit | Date | Subject | Root | Findings | At the selected ref",
                        "--- | --- | --- | --- | --- | ---",
                    ]
                )
            lines.extend(rows)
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
