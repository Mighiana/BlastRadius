"""Compare two gates on the same local changes."""

import argparse
import json
from collections.abc import Iterable, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

import yaml

from blastradius.graph import analyze, build_graph, compare
from blastradius.graph.diff_engine import GraphDiff
from blastradius.parser.inputs import parse_input
from blastradius.parser.limits import InputLimitError
from blastradius.parser.plan_parser import PlanParseError
from blastradius.parser.terraform_parser import TerraformSyntaxError
from blastradius.policy import DEFAULTS, Policy, PolicyError, load_policy_data
from blastradius.security.decision import Decision, DeploymentDecision, decide

ORDER = [Decision.SAFE, Decision.REVIEW, Decision.BLOCK]
COUNTS = {
    Decision.SAFE: "newly_approved",
    Decision.REVIEW: "newly_needing_review",
    Decision.BLOCK: "newly_blocked",
}


def _settings(policy: Policy) -> dict[str, Any]:
    settings: dict[str, Any] = {"terraform_dir": policy.terraform_dir}
    settings["reviewed_elsewhere.services"] = policy.reviewed_elsewhere
    for section, keys in DEFAULTS.items():
        for key in keys:
            attr = "allow_public_https" if key == "public_https" else key
            settings[f"{section}.{key}"] = getattr(policy, attr)
    for key in ("own_accounts", "trusted_accounts", "trusted_organizations"):
        settings[f"trust.{key}"] = getattr(policy, key)
    return settings


def _side(result: DeploymentDecision) -> dict[str, Any]:
    return {
        "decision": result.decision.value,
        "headline": result.headline,
        "policy_notes": result.policy_notes,
        "reasons": [asdict(reason) for reason in result.reasons],
    }


def preview(current: Policy, proposed: Policy,
            changes: Iterable[tuple[str, GraphDiff | str]]) -> dict[str, Any]:
    """Compare resolved policies on named diffs or input error messages, without I/O."""
    old, new = _settings(current), _settings(proposed)
    settings = {key: {"old": value, "new": new[key]}
                for key, value in old.items() if value != new[key]}
    summary = dict.fromkeys([*COUNTS.values(), "unchanged", "not_evaluated"], 0)
    approved: list[dict[str, Any]] = []
    relaxed: list[dict[str, Any]] = []
    others: list[dict[str, Any]] = []
    for name, diff in changes:
        if isinstance(diff, str) or diff.nothing_to_analyze:
            reason = diff if isinstance(diff, str) else "Neither side contains resources or module calls"
            others.append({"name": name, "status": "not evaluated", "reason": reason,
                           "analysis_complete": False})
            summary["not_evaluated"] += 1
            continue

        left, right = decide(diff, current), decide(diff, proposed)
        delta = ORDER.index(right.decision) - ORDER.index(left.decision)
        status = "stricter" if delta > 0 else "looser" if delta < 0 else "unchanged"
        summary[COUNTS[right.decision] if delta else "unchanged"] += 1
        row: dict[str, Any] = {
            "name": name, "status": status, "analysis_complete": diff.complete,
            "change_analysis_complete": diff.change_complete,
            "current": _side(left), "proposed": _side(right),
        }
        if delta < 0:
            row["critical_paths"] = [diff.display_path(path) for path in diff.after.critical_paths]
            # Removal findings exist only on the comparison.
            findings = dict.fromkeys([*diff.after.exposures, *diff.new_findings])
            row["findings"] = [
                {"kind": f.kind, "resource": f.resource, "severity": f.severity.value, "title": f.title}
                for f in findings
            ]
            if right.decision is Decision.SAFE:
                approved.append(row)
            else:
                relaxed.append(row)
        else:
            others.append(row)
    return {"settings": settings, "summary": summary, "changes": approved + relaxed + others}


def _read_policy(path: Path) -> Policy:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        # The shared loader treats false and empty lists in these sections as defaults.
        if isinstance(data, dict):
            for key in ("gate", "allowed", "thresholds"):
                if key in data and not isinstance(data[key], dict):
                    raise PolicyError(f"{key} must be a mapping")
        return load_policy_data(data, source=str(path))
    except (OSError, ValueError, TypeError, yaml.YAMLError) as error:
        raise PolicyError(f"{path}: {error}") from error


def _analyze(before: str, after: str) -> GraphDiff | str:
    try:
        left = analyze(build_graph(parse_input(before)), before)
        right = analyze(build_graph(parse_input(after)), after)
        return compare(left, right)
    except (OSError, TerraformSyntaxError, PlanParseError, InputLimitError, UnicodeError) as error:
        return str(error) or type(error).__name__


def _print_text(report: dict[str, Any]) -> None:
    for key, values in report["settings"].items():
        print(f"{key}  {json.dumps(values['old'])} -> {json.dumps(values['new'])}")
    for row in report["changes"]:
        print(f"\n{row['name']}  {row['status'].upper()}")
        if "reason" in row:
            print(f"  {row['reason']}")
            continue
        print("  Analysis", "complete" if row["analysis_complete"] else "incomplete")
        for label in ("current", "proposed"):
            side = row[label]
            print(f"  {label}  {side['decision']}  {side['headline']}")
            for note in side["policy_notes"]:
                print(f"    {note}")
            for reason in side["reasons"]:
                print(f"    {reason['label']}  {reason['detail']}")
        if "critical_paths" in row:
            print(f"  Remaining critical paths ({len(row['critical_paths'])})")
            for path in row["critical_paths"]:
                print("    " + " -> ".join(path))
            print(f"  Remaining findings ({len(row['findings'])})")
            for finding in row["findings"]:
                print(f"    {finding['severity']}  {finding['resource']}  {finding['title']}")
    print()
    for key, count in report["summary"].items():
        print(key.replace("_", " "), count)


def run(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Preview 1 to 50 local changes without activating a policy.",
        epilog="Policies do not support resource exclusions, custom severities or organisation rules. "
               "Exit 3 for a looser decision, 2 for input errors, otherwise 0.",
    )
    parser.add_argument("--current", type=Path, help="Defaults to the gate without a policy file")
    parser.add_argument("--proposed", type=Path, required=True)
    parser.add_argument("--change", action="append", nargs=3, required=True,
                        metavar=("NAME", "BEFORE", "AFTER"))
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    if len(args.change) > 50:
        parser.error("at most 50 changes are allowed")
    try:
        current = _read_policy(args.current) if args.current else Policy()
        proposed = _read_policy(args.proposed)
    except PolicyError as error:
        parser.error(str(error))
    report = preview(current, proposed, ((name, _analyze(before, after))
                                         for name, before, after in args.change))
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        _print_text(report)
    if report["summary"]["not_evaluated"]:
        return 2
    return 3 if any(row["status"] == "looser" for row in report["changes"]) else 0


if __name__ == "__main__":
    raise SystemExit(run())
