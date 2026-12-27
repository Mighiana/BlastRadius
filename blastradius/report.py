"""GitHub-style pull-request security report.

Renders a diff + decision as the comment BlastRadius would post on a pull
request. Pure text generation, so it is identical in the dashboard, in the CLI
and in any future CI integration.
"""

from __future__ import annotations

import difflib
import html
import re
from pathlib import Path
from typing import TYPE_CHECKING, List, Optional

from blastradius.security.remediation import guidance
from blastradius.brand import NAME
from blastradius.graph.places import IN_HEADLINE
from blastradius.security.decision import (
    INHERITED_NOTE, LIMITS_NOTE, STRICT_NOTE, Decision, DeploymentDecision, decide, named_findings,
)
from blastradius.policy import Policy
from blastradius.parser.limits import MAX_FILES, MAX_INPUT_BYTES, read_bounded, InputLimitError
from blastradius.parser.file_names import configuration_files
from blastradius.parser.local_modules import module_files, modules_not_read
from blastradius.parser.variable_files import variable_file_paths
from blastradius.github_pr import MARKER

if TYPE_CHECKING:  # pragma: no cover
    from blastradius.graph.diff_engine import GraphDiff

TITLE = f"{NAME} Security Check"


def responsible_change(before_dir: Optional[Path], after_dir: Optional[Path]) -> str:
    """Summarise the Terraform edit responsible, as `old -> new` where possible.

    Falls back to a file list when the change is not a simple one-line edit.
    """
    if not before_dir or not after_dir:
        return ""
    try:
        before = _terraform_text(Path(before_dir)).splitlines()
        after = _terraform_text(Path(after_dir)).splitlines()
    except (OSError, ValueError):  # pragma: no cover - unreadable directory
        return ""

    removed = [line.strip() for line in difflib.unified_diff(before, after, n=0) if line.startswith("-") and not line.startswith("---")]
    added = [line.strip() for line in difflib.unified_diff(before, after, n=0) if line.startswith("+") and not line.startswith("+++")]
    removed = [line[1:].strip() for line in removed]
    added = [line[1:].strip() for line in added]

    if len(removed) == 1 and len(added) == 1:
        return f"{removed[0]} -> {added[0]}"
    if removed or added:
        changed_files = _changed_tf_files(Path(before_dir), Path(after_dir))
        prefix = (", ".join(changed_files[:3]) + (" and more" if len(changed_files) > 3 else "") + ": ") if changed_files else ""
        parts = []
        if removed:
            parts.append(f"{len(removed)} line{'s' if len(removed) != 1 else ''} removed")
        if added:
            parts.append(f"{len(added)} line{'s' if len(added) != 1 else ''} added")
        return prefix + ", ".join(parts)
    try:
        names = _changed_variable_files(Path(before_dir), Path(after_dir))
    except (OSError, InputLimitError):
        return "Variable files could not be compared."
    if names:   # names only: the values can be secret
        return "Only variable files changed: " + ", ".join(names[:5]) + (" and more" if len(names) > 5 else "")
    return "Before and After files are identical."


def _changed_tf_files(before: Path, after: Path) -> list[str]:
    def snap(folder: Path) -> dict[str, bytes]:
        files = {path.name: path for path in sorted(folder.glob("*.tf"))} | module_files(folder)
        out: dict[str, bytes] = {}
        for name, path in list(files.items())[:MAX_FILES]:
            try:
                out[name] = path.read_bytes()
            except OSError:
                continue
        return out
    left, right = snap(before), snap(after)
    return sorted(name for name in {*left, *right} if left.get(name) != right.get(name))


def _changed_variable_files(before: Path, after: Path) -> list[str]:
    sides = []
    for folder in (before, after):
        remaining = MAX_INPUT_BYTES
        files = {}
        for path in variable_file_paths(folder):
            with path.open("rb") as handle:
                raw = handle.read(remaining + 1)
            remaining -= len(raw)
            if remaining < 0:
                raise InputLimitError("Variable files exceed byte budget")
            files[path.relative_to(folder).as_posix()] = raw
        sides.append(files)
    return sorted(name for name in {*sides[0], *sides[1]} if sides[0].get(name) != sides[1].get(name))


def _terraform_text(directory: Path) -> str:
    files = [*configuration_files(directory), *module_files(directory).values()]
    if len(files) > MAX_FILES:
        raise InputLimitError("Too many files for textual comparison")
    documents = []
    size = 0
    for path in files:
        text = read_bounded(path)
        size += len(text.encode("utf-8"))
        if size > MAX_INPUT_BYTES:
            raise InputLimitError("Textual comparison exceeds byte budget")
        documents.append(text)
    return "\n".join(documents)


MAX_COVERAGE_LINES = 25
MAX_EARLIER = 12
MAX_PLACE_LINES = 10


def _coverage(diff: "GraphDiff") -> tuple[str, list[str], list[str]]:
    """The state of the analysis, a line for every gap that asks for a review, and lines about the rest.

    A note that is on both sides is one line. The complete list is in the JSON and SARIF reports.
    """
    state = "Analysis coverage: " + (
        "complete within documented model" if diff.complete else
        "complete for this change only; parts that were already there, marked 'inherited', were not checked"
        if diff.change_complete else "INCOMPLETE")
    sides = [list(dict.fromkeys(result.diagnostics)) for result in (diff.before, diff.after)]
    gaps: list[str] = []
    notes: list[str] = []
    unchanged: dict[str, None] = {}
    earlier: dict[str, None] = {}
    edited = {place.address for place in diff.places}
    types: dict[tuple[str, str, bool], list[str]] = {}
    invalid_ingress_resources = {
        (item.resource, item in sides[0], item in sides[1])
        for item in [*sides[0], *sides[1]]
        if item.code == "INVALID_INGRESS" and item.resource
    }
    for item in dict.fromkeys([*sides[0], *sides[1]]):
        in_before, in_after = item in sides[0], item in sides[1]
        if (item.code == "UNRESOLVED_EXPRESSION" and item.attribute == "ingress"
                and (item.resource, in_before, in_after) in invalid_ingress_resources):
            continue
        side = "" if in_before and in_after else "In Before files, " if in_before else "In After files, "
        about, _, kind = item.message.rpartition(": ")
        by_type = item.code == "UNSUPPORTED_RESOURCE" and bool(about)
        if item.inherited:
            unchanged[_safe_markdown(kind if by_type else item.resource or next(iter(modules_not_read([item])), item.message))] = None
            continue
        if diff.places and in_before and in_after and item.blocks_analysis and item.resource not in edited:
            # What the change edits is named as a place to look at. This was not read before the change either.
            earlier[_safe_markdown(kind if by_type else item.resource or next(iter(modules_not_read([item])), item.message))] = None
            continue
        if by_type:
            types.setdefault((side, about, item.blocks_analysis), []).append(_safe_markdown(kind))
            continue
        resource = "" if item.resource and item.message.startswith(f"{item.resource} ") else item.resource   # said once
        location = ": ".join(part for part in (item.source_file, resource, item.attribute) if part)
        line = f"- {side}" + (f"{_safe_markdown(location)}: " if location else "") + _safe_markdown(item.message) + f" [{item.code}]"
        (gaps if item.blocks_analysis else notes).append(line)
    for (side, about, blocks), kinds in types.items():
        (gaps if blocks else notes).append(f"- {side}{_safe_markdown(about)}: {', '.join(kinds)} [UNSUPPORTED_RESOURCE]")
    if earlier:
        names = list(earlier)
        notes.insert(0, f"- There before this change and not read: {', '.join(names[:MAX_EARLIER])}"
                     + (f" and {len(names) - MAX_EARLIER} more" if len(names) > MAX_EARLIER else ""))
    if unchanged:
        notes.insert(0, "- (inherited) Already there and not checked: " + ", ".join(unchanged))
    return state, gaps, notes


def place_lines(diff: "GraphDiff") -> list[str]:
    """The places that the headline has no room for."""
    rest = diff.places[IN_HEADLINE:]
    more = len(rest) - MAX_PLACE_LINES
    return [*map(str, rest[:MAX_PLACE_LINES]), *([f"{more} more; see the JSON report"] if more > 0 else [])]


def _limited(lines: list[str]) -> list[str]:
    more = len(lines) - MAX_COVERAGE_LINES
    return lines[:MAX_COVERAGE_LINES] + ([f"- {more} additional diagnostics; see JSON/SARIF."] if more > 0 else [])


def coverage_lines(diff: "GraphDiff") -> list[str]:
    state, gaps, notes = _coverage(diff)
    return ["", state, *_limited(gaps + notes)]


def policy_lines(decision: DeploymentDecision) -> list[str]:
    """What the policy says. The unchanged parts are listed with the coverage; here is only why they need a review."""
    lines = []
    policy, usual = decision.policy, Policy()
    own_limits = policy is not None and (policy.network_limits() != usual.network_limits() or bool(policy.trusted_cidrs))
    for note in decision.policy_notes:
        if note.startswith(LIMITS_NOTE) and not own_limits:
            continue   # the usual limits; JSON has them
        if not note.startswith(INHERITED_NOTE):
            lines.append(note)
        elif note.endswith(STRICT_NOTE):
            lines.append("Parts that were already there were not checked. " + STRICT_NOTE)
    return lines


def _unsupported_coverage(diff: "GraphDiff") -> str:
    unsupported = sorted(set(diff.before.graph.graph.get("unsupported", [])) |
                         set(diff.after.graph.graph.get("unsupported", [])))
    return ", ".join(_safe_markdown(item) for item in unsupported)[:2000]


def _metric_lines(diff: "GraphDiff") -> List[str]:
    lines: List[str] = []
    counts = (
        (len(diff.new_critical_paths), "critical attack path"),
        (len(diff.newly_exposed), "internet-reachable resource"),
        (len(diff.newly_reachable_sensitive), "sensitive resource reachable"),
    )
    for count, noun in counts:
        if count:
            plural = "" if count == 1 else "s"
            suffix = "" if noun.endswith("reachable") else plural
            lines.append(f"+{count} {noun}{suffix}")

    removed = len(diff.removed_critical_paths)
    if removed:
        lines.append(f"-{removed} critical attack path" + ("" if removed == 1 else "s"))
    return lines


def _recommendation(diff: "GraphDiff", decision: DeploymentDecision) -> str:
    if decision.decision is Decision.SAFE:
        return "No issue found in the checked settings."
    findings = named_findings(diff)
    if findings and not diff.new_critical_paths:
        return " ".join(dict.fromkeys(guidance(f) for f in findings[:3]))
    unread = not (diff.complete or diff.change_complete)
    if unread and not (diff.new_attack_paths or diff.newly_exposed):
        return "Review the unchecked items below (or run with a Terraform plan JSON) before merging."
    return _path_advice(diff, decision) + (" Also review the unchecked items below." if unread else "")


def _path_advice(diff: "GraphDiff", decision: DeploymentDecision) -> str:
    changed = {(e.source, e.target) for e in diff.new_edges}
    for path in diff.new_critical_paths or diff.new_attack_paths:
        for edge in path.edges:
            if (edge.source, edge.target) not in changed:
                continue
            if edge.relationship.value == "PUBLIC_TRUST":
                return "Check trusted principals and conditions that allow them to assume the role before merging."
            if edge.relationship.value == "PUBLIC_ACCESS":
                return "Remove public bucket access before merging."
            if edge.relationship.value == "INGRESS_ALLOWS":
                return "Replace the wide public IP range with a smaller range before merging."
            if "s3:*" in edge.evidence or "all resources" in edge.reason:
                return "Scope the IAM policy to specific bucket ARNs before merging."
    if decision.decision is Decision.BLOCK:
        return "Resolve the blocking paths or repository policy violations before merging."
    if any(edge.relationship.value == "PUBLIC_ACCESS" and edge.target in diff.newly_exposed for edge in diff.new_edges):
        return "Remove public bucket access before merging."
    if not diff.newly_exposed and not diff.new_attack_paths:
        return "Check that this change is intended before merging."
    return "Review the new internet-facing exposure before merging."


def _score_caveat(diff: "GraphDiff", decision: Optional[DeploymentDecision] = None) -> str:
    """An empty configuration or unpenalized REVIEW scores 100; say that this is not praise."""
    if diff.nothing_to_analyze:
        return " (nothing was analyzed; the score says nothing about safety)"
    if diff.all_removed:
        return " (all resources were removed; the score says nothing about safety)"
    if decision is not None and decision.decision is Decision.REVIEW and diff.after.score == 100:
        return " (only for what could be checked)"
    return ""


def fix_summary(fix: dict) -> str:
    if fix["status"] == "verified":
        return "Tested patch passed. Review it before applying."
    if fix["decision"] == Decision.SAFE.value:
        message = f"Patch ({fix['status']}). {fix['summary']}"
    else:
        message = f"Patch ({fix['status']}). This patch does not solve the change."
    return message + " The owner must review the patch before using it."


def _patch_section(fix: dict) -> str:
    summary = fix_summary(fix)
    if fix["status"] == "unresolved":
        return summary

    clean = "".join(c for c in fix["diff"].expandtabs(4) if c == "\n" or c.isprintable())
    preview = "\n".join(clean[:6000].split("\n")[:60]).rstrip("\n")
    truncated = preview != clean.rstrip("\n")
    preview = "\n".join(line.rstrip() for line in preview.split("\n"))
    longest = max((len(match[0]) for match in re.finditer(r"`+", clean)), default=0)
    fence = "`" * max(3, longest + 1)
    note = "The full diff is in result.json."
    if len(fence) * 2 + len(preview) > 50000:
        return summary + " " + note
    lines = [summary, "", "<details>", "<summary>Proposed patch</summary>", "",
             fence + "diff", preview, fence, ""]
    if truncated:
        lines.extend(["Preview truncated. " + note, ""])
    return "\n".join([*lines, "</details>"])


def build_report(
    diff: "GraphDiff",
    decision: Optional[DeploymentDecision] = None,
    before_dir: Optional[Path] = None,
    after_dir: Optional[Path] = None,
    fix: Optional[dict] = None,
) -> str:
    """Render the full PR comment as markdown-ish plain text."""
    decision = decision or decide(diff)
    status = {
        Decision.SAFE: "PASSED",
        Decision.REVIEW: "REVIEW REQUIRED",
        Decision.BLOCK: "FAILED",
    }[decision.decision]
    mark = "\u26a0" if decision.decision is Decision.REVIEW else "\u2705" if decision.passed else "\u274c"

    lines = [TITLE, "", f"{mark} {status}", ""]

    if decision.decision is Decision.BLOCK:
        lines.append("This infrastructure change introduces a security regression."
                     if diff.is_regression else "Repository security policy blocks this change.")
    elif decision.decision is Decision.REVIEW or (diff.places and decision.decision is Decision.SAFE):
        lines.append(decision.headline)
    elif diff.removed_critical_paths:
        lines.append("This infrastructure change removes an existing attack path.")
    elif diff.inherited_only:
        lines.append(decision.headline)
    else:
        lines.append("No new critical attack paths detected.")
    lines.append("")

    lines.append(f"Decision: {decision.decision.value}")
    lines.extend(f"Policy: {note}" for note in policy_lines(decision))
    lines.append(
        f"Security score: {diff.before.score} -> {diff.after.score} "
        f"({diff.score_delta:+d})" + _score_caveat(diff, decision)
    )
    lines.append("")

    metrics = _metric_lines(diff)
    if metrics:
        lines.extend(metrics)
        lines.append("")

    findings = named_findings(diff)
    if findings:
        lines.append("New exposures:")
        for finding in findings:
            lines.append(f"  [{finding.severity.value}] {finding.title}")
            lines.append(f"      {finding.detail}")
        lines.append("")

    if places := place_lines(diff):
        lines.extend(["Also look at:", *(f"  {place}" for place in places), ""])

    paths = diff.new_critical_paths or diff.new_attack_paths
    if paths:
        lines.append("Attack path:")
        for path in paths:
            lines.append("  " + " -> ".join(diff.display_path(path)))
        lines.append("")
    elif diff.removed_critical_paths:
        lines.append("Eliminated attack path:")
        for path in diff.removed_critical_paths:
            lines.append("  " + " -> ".join(diff.display_path(path, "before")))
        lines.append("")

    change = responsible_change(before_dir, after_dir)
    if change:
        lines.append("Responsible Terraform change:")
        lines.append(f"  {change}")
        lines.append("")

    lines.append("Recommendation:")
    lines.append(f"  {_recommendation(diff, decision)}")
    unsupported = _unsupported_coverage(diff)
    if unsupported:
        lines.extend(["", "Outside current model coverage: " + unsupported])
    lines.extend(coverage_lines(diff))
    if fix:
        lines.extend(["", _patch_section(fix)])
    lines.append("")
    lines.append(
        f"-- {NAME} static attack-path analysis. Simplified AWS model; "
        "no infrastructure was deployed or accessed."
    )
    return "\n".join(lines)


def _safe_markdown(value):
    text = html.escape(str(value), quote=False).replace('@', '@\u200b')
    for character in ('\\', '`', '*', '_', '[', ']', '|', '#'):
        text = text.replace(character, '\\' + character)
    return text.replace('\r', ' ').replace('\n', ' ')


def build_pr_comment(diff, decision=None, before_dir=None, after_dir=None, fix=None):
    decision = decision or decide(diff)
    paths = diff.new_critical_paths or diff.new_attack_paths
    unsupported = _unsupported_coverage(diff)
    lines = [MARKER, f'## {TITLE}', '',
             f'**Decision: {decision.icon} {decision.decision.value}**', '',
             _safe_markdown(decision.headline), '',
             f'**Security score:** {diff.before.score} → {diff.after.score}' + _score_caveat(diff, decision),
             *(f'**{name}:** {len(found)}' for name, found in (
                 ('New critical attack paths', diff.new_critical_paths),
                 ('Newly reachable sensitive resources', diff.newly_reachable_sensitive),
                 ('Newly internet-reachable resources', diff.newly_exposed)) if found), '']
    findings = named_findings(diff)
    if findings:
        lines.append('**New exposures:**')
        lines.extend(f'- **{f.severity.value}** {_safe_markdown(f.title)}. {_safe_markdown(f.detail)}' for f in findings[:10])
        if len(findings) > 10:
            lines.append(f'- {len(findings) - 10} more; see artifacts.')
        lines.append('')
    if places := place_lines(diff):
        lines.extend(['**Also look at:**', *(f'- {_safe_markdown(place)}' for place in places), ''])
    if paths:
        lines.append('**Attack path:**')
        for path in paths[:3]:
            display = [
                'Sensitive tag' if i == len(path.nodes) - 1 and n == 'Sensitive Data' else n
                for i, n in enumerate(diff.display_path(path))
            ]
            lines.append('- ' + ' → '.join(_safe_markdown(n) for n in display))
        if len(paths) > 3:
            lines.append(f'- {len(paths) - 3} additional paths; see artifacts.')
    elif not findings:
        lines.append('No new path from the internet to sensitive data was found.')
    change = responsible_change(before_dir, after_dir)
    if change:
        lines.extend(['', '**Responsible infrastructure change:**', _safe_markdown(change)[:2000]])
    if policy_lines(decision):
        lines.extend(['', '**Policy:**'] + ['- ' + _safe_markdown(note) for note in policy_lines(decision)[:8]])
    lines.extend(['', '**Recommendation:**', _recommendation(diff, decision)])
    state, gaps, notes = _coverage(diff)
    lines.extend(['', state, *_limited(gaps)])
    if notes or unsupported:
        lines.extend(['', '<details><summary>What was not analyzed, and what was assumed</summary>', '', *_limited(notes)])
        if unsupported:
            lines.extend(['', '**Outside current model coverage:** ' + unsupported])
        lines.extend(['', '</details>'])
    lines.extend(['', '_Simplified static AWS model, not proof of infrastructure safety. '
                  'Unsupported relationships and unknown values can hide paths. No AWS access or deployment._'])
    report = "\n".join(lines)
    section = "\n\n" + _patch_section(fix) if fix else ""
    if len(report) + len(section) > 60000:
        note = "\n\nReport truncated. See artifacts."
        report = report[:60000 - len(section) - len(note) - 12]
        report += ("\n\n</details>" if report.count("<details>") > report.count("</details>") else "") + note
    return report + section
