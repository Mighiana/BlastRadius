"""BlastRadius CI mode.

    python -m blastradius.cli --before examples/safe --after examples/vulnerable

Exit codes:
    0  no critical security regression (SAFE TO MERGE / REVIEW REQUIRED)
    1  critical security regression    (BLOCK CHANGE)
    2  usage or input error

This is what a CI pipeline would call on a pull request.
"""

from __future__ import annotations

import argparse
import os
import sys
import traceback
import tempfile
import json
from dataclasses import asdict
from pathlib import Path
from typing import List, Optional, Sequence, TextIO

from blastradius import gitsource
from blastradius.brand import NAME
from blastradius.policy import Policy, PolicyError, discover_policy, load_policy_file
from blastradius.graph import analyze, build_graph, compare
from blastradius.graph.diff_engine import GraphDiff
from blastradius.graph.places import place_payloads
from blastradius.parser.inputs import parse_input
from blastradius.parser.limits import InputLimitError
from blastradius.parser.coverage import safe_source
from blastradius.parser.plan_defaults import settled_by_files
from blastradius.parser.other_files import folder_lock
from blastradius.parser.script_files import changed_only, folder_digests
from blastradius.parser.plan_parser import PlanParseError, load_plan, parse_plan, parse_plan_pair
from blastradius.parser.terraform_parser import TerraformSyntaxError
from blastradius.report import build_report, build_pr_comment, coverage_lines, fix_summary, policy_lines
from blastradius.actions_output import deliver_error, deliver_success, step_outputs
from blastradius.github_context import GitHubContextError, PullRequestContext
from blastradius.plan_gate import PlanMismatchError, check_same_code, combine, without_plan
from blastradius.report_compare import finding_id, path_id
from blastradius.sarif import build_sarif
from blastradius.security.decision import Decision, DeploymentDecision, decide, ingress_payloads
from blastradius.security.remediation import generate_safer_config
from blastradius.security.verify_fix import disabled_safeguards, prefix_sources, verify_fix

EXIT_USAGE = 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m blastradius.cli",
        description=(
            "Compare two Terraform configurations and fail the build when the change "
            "opens a new path from the internet to sensitive data."
        ),
    )
    parser.add_argument("--github-action", action="store_true", help="Read PR base/head SHAs from the GitHub pull_request event")
    parser.add_argument("--report-dir", type=Path, help="Write Markdown, JSON, SARIF and summary artifacts together")
    parser.add_argument("--github-output", type=Path, help="Append safe scalar step outputs to this Actions output file")
    parser.add_argument("--github-summary", type=Path, help="Append the check summary and report to this file")
    parser.add_argument("--comment-file", type=Path, help="Write a marked, concise PR report for publication")
    parser.add_argument("--policy", help="Explicit trusted blastradius.yml policy file")
    parser.add_argument("--before", help="Terraform directory before the change")
    parser.add_argument("--after", help="Terraform directory after the change")
    parser.add_argument("--repo", help="Git repository to analyze instead of two directories")
    parser.add_argument("--base", help="Base ref/branch (with --repo), e.g. main")
    parser.add_argument("--head", help="Candidate ref/branch (with --repo), e.g. my-feature")
    parser.add_argument(
        "--terraform-dir",
        help="Repo-relative directory holding the .tf files (with --repo)",
    )
    parser.add_argument(
        "--plan",
        help="Terraform plan JSON (`terraform show -json plan.out`); supplies both sides. "
             "With --repo or --github-action it is checked together with the Terraform files",
    )
    parser.add_argument(
        "--format",
        choices=("summary", "pr", "json", "sarif"),
        default="summary",
        help="Output format (default: summary)",
    )
    parser.add_argument(
        "--fail-on-review",
        action="store_true",
        help="Also exit non-zero for REVIEW REQUIRED, not only BLOCK CHANGE",
    )
    return parser


def _summary_lines(diff: GraphDiff, decision: DeploymentDecision) -> List[str]:
    lines = [
        f"{NAME} change-impact analysis",
        "=" * 40,
        f"Decision : {decision.decision.value}",
        f"Verdict  : {diff.verdict.value}",
        f"Score    : {diff.before.score} -> {diff.after.score} ({diff.score_delta:+d})",
        f"Risk     : {diff.before.risk_level.value} -> {diff.after.risk_level.value}",
        "",
        decision.headline,
        "",
        "Reasons:",
    ]
    for reason in decision.reasons:
        marker = "!" if reason.delta and reason.severity.rank >= 3 else "-"
        lines.append(f"  {marker} {reason.label}: {reason.detail}")

    if diff.new_critical_paths:
        lines.append("")
        lines.append("New critical attack path(s):")
        for path in diff.new_critical_paths:
            lines.append("  " + " -> ".join(diff.display_path(path)))
            for edge in path.edges:
                lines.append(f"      {edge.source} -> {edge.target}: {edge.reason}")

    if diff.removed_critical_paths:
        lines.append("")
        lines.append("Eliminated attack path(s):")
        for path in diff.removed_critical_paths:
            lines.append("  " + " -> ".join(diff.display_path(path, "before")))

    lines.extend(f"Policy: {note}" for note in policy_lines(decision))
    lines.extend(coverage_lines(diff))
    return lines


def finding_payloads(diff: GraphDiff) -> list[dict]:
    """Named findings this change introduces, by stable kind."""
    items = []
    for f in diff.new_findings:
        item = {"kind": f.kind, "severity": f.severity.value, "resource": f.resource, "title": f.title,
                "subject": f.subject or None, "scope": f.scope or None,
                "parties": list(f.parties), "grants": list(f.grants)}
        items.append({**item, "id": finding_id(item)})
    return items


def json_payload(diff: GraphDiff, decision: DeploymentDecision) -> dict:
    return {
        "decision": decision.decision.value,
        "analysis_complete": diff.complete,
        "change_analysis_complete": diff.change_complete,
        "reviewed_elsewhere": decision.reviewed_elsewhere,
        "analysis": {
            phase: {"complete": result.complete, "paths_truncated": result.paths_truncated,
                    "path_work": result.path_work}
            for phase, result in (("before", diff.before), ("after", diff.after))
        },
        "coverage_diagnostics": [
            {"phase": phase, **asdict(diagnostic)}
            for phase, result in (("before", diff.before), ("after", diff.after))
            for diagnostic in result.diagnostics
        ],
        "edge_evidence": [asdict(edge) for edge in diff.new_edges],
        "passed": decision.passed,
        "policy_notes": decision.policy_notes,
        "verdict": diff.verdict.value,
        "score": {
            "before": diff.before.score,
            "after": diff.after.score,
            "delta": diff.score_delta,
        },
        "risk_level": {
            "before": diff.before.risk_level.value,
            "after": diff.after.risk_level.value,
        },
        "new_critical_path_details": [
            {"nodes": p.nodes, "id": path_id(p.nodes)} for p in diff.new_critical_paths
        ],
        "removed_critical_path_details": [
            {"nodes": p.nodes, "id": path_id(p.nodes)} for p in diff.removed_critical_paths
        ],
        "new_critical_paths": [diff.display_path(p) for p in diff.new_critical_paths],
        "removed_critical_paths": [
            diff.display_path(p, "before") for p in diff.removed_critical_paths
        ],
        "newly_exposed": diff.newly_exposed,
        "newly_reachable_sensitive": diff.newly_reachable_sensitive,
        "nothing_to_analyze": diff.nothing_to_analyze,
        "places_to_look": place_payloads(diff.places),
        "new_findings": finding_payloads(diff),
        "new_public_ingress": ingress_payloads(diff, decision.policy),
        "network_policy": (decision.policy or Policy()).network_limits(),
        "reasons": [
            {"label": r.label, "detail": r.detail, "delta": r.delta, "severity": r.severity.value}
            for r in decision.reasons
        ],
    }


_json_payload = json_payload


def run(argv: Optional[Sequence[str]] = None, stream: Optional[TextIO] = None) -> int:
    """Run the CLI and return the process exit code."""
    out = stream or sys.stdout
    # The PR report contains status emoji; a Windows console defaults to cp1252
    # and would raise UnicodeEncodeError mid-pipeline.
    if stream is None and hasattr(out, "reconfigure"):
        try:
            out.reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):  # pragma: no cover - exotic streams
            pass

    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "replay":
        from blastradius.replay import run_replay
        return run_replay(argv[1:], out)

    args = _build_parser().parse_args(argv)
    try:
        code = _run_analysis(args, out)
    except (OSError, InputLimitError, UnicodeError) as error:
        reason = str(error) if isinstance(error, InputLimitError) else type(error).__name__
        print(f"error: input/output failure ({reason})", file=sys.stderr)
        code = EXIT_USAGE
    except Exception as error:  # a fault of ours must not look like BLOCK, which is exit code 1
        place = traceback.extract_tb(error.__traceback__)[-1]
        print(f"error: the check stopped because of a fault in the analyzer ({type(error).__name__}, "
              f"{Path(place.filename).name}:{place.lineno}). There is no result; do not read this as SAFE.", file=sys.stderr)
        code = EXIT_USAGE
    if code == EXIT_USAGE:
        try:
            deliver_error(args)
        except OSError as error:
            print(f"error: cannot write failure artifacts ({type(error).__name__})", file=sys.stderr)
    return code


def git_report(repo, base, head, root, policy):
    """Collect the same JSON report as Git mode, plus its human headline."""
    from io import StringIO

    args = _build_parser().parse_args([
        f"--repo={repo}", f"--base={base}", f"--head={head}",
        f"--terraform-dir={root}", "--format=json",
    ])
    args.result = {}
    errors = StringIO()
    if _run_analysis(args, errors, policy) == EXIT_USAGE:
        raise gitsource.GitAnalysisError(errors.getvalue().strip().removeprefix("error: "))
    return args.result


def _run_analysis(args, out, policy=None):
    if args.github_action:
        args.github_output = args.github_output or os.environ.get("GITHUB_OUTPUT")
        args.github_summary = args.github_summary or os.environ.get("GITHUB_STEP_SUMMARY")
        if args.base or args.head or args.before or args.after:
            print("error: --github-action obtains base/head from the event; do not mix input modes", file=out)
            return EXIT_USAGE
        try:
            context = PullRequestContext.from_environment()
        except GitHubContextError as error:
            print(f"error: {error}", file=out)
            return EXIT_USAGE
        args.repo = args.repo or str(context.workspace)
        args.base, args.head = context.base_sha, context.head_sha
    args.diagnostics = []
    args.resolved_policy = policy
    if args.policy:
        try:
            args.resolved_policy = load_policy_file(args.policy)
        except PolicyError as error:
            print(f"error: {error}", file=out)
            return EXIT_USAGE

    git_mode = bool(args.repo or args.base or args.head)
    if git_mode and not (args.repo and args.base and args.head):
        print("error: --repo, --base and --head must be used together", file=out)
        return EXIT_USAGE
    if git_mode and (args.before or args.after):
        print("error: --repo cannot be combined with --before/--after", file=out)
        return EXIT_USAGE
    if args.plan and (args.before or args.after):
        print("error: --plan cannot be combined with --before/--after", file=out)
        return EXIT_USAGE
    if not git_mode and not args.plan and not (args.before and args.after):
        print("error: provide --before/--after, --repo/--base/--head, or --plan", file=out)
        return EXIT_USAGE

    if args.plan and not git_mode:
        try:
            before_config, after_config = parse_plan_pair(args.plan)
        except PlanParseError as error:
            print(f"error: {_plan_error_message(error)}", file=out)
            return EXIT_USAGE
        if after_config.unsupported:
            args.diagnostics.append(
                "outside current model coverage, ignored: " + ", ".join(after_config.unsupported)
            )
        before = analyze(build_graph(before_config), f"{safe_source(args.plan)} (prior state)")
        after = analyze(build_graph(after_config), f"{safe_source(args.plan)} (planned)")
        return _report(args, before, after, None, None, out)

    with tempfile.TemporaryDirectory(prefix="blastradius-") as workdir:
        if git_mode:
            try:
                comparison = gitsource.prepare_comparison(
                    args.repo, args.base, args.head, workdir,
                    args.terraform_dir or (args.resolved_policy.terraform_dir if args.resolved_policy else None)
                )
                args.resolved_policy = args.resolved_policy or gitsource.base_policy(comparison)
            except (gitsource.GitAnalysisError, PolicyError) as error:
                print(f"error: {error}", file=out)
                return EXIT_USAGE
            before_dir, after_dir = comparison.before_dir, comparison.after_dir
            args.diagnostics.append(comparison.summary)
        else:
            before_dir, after_dir = Path(args.before), Path(args.after)
            for candidate_path in (before_dir, after_dir):
                wrong = _wrong_input_file_message(candidate_path)
                if wrong:
                    print(f"error: {wrong}", file=out)
                    return EXIT_USAGE

        try:
            before_config = parse_input(before_dir)
            after_config = parse_input(after_dir)
            prefix = Path(comparison.terraform_dir) if git_mode else None
            if prefix is not None:
                prefix_sources(before_config, prefix)
                prefix_sources(after_config, prefix)
            if git_mode:
                before_config.diagnostics.extend(comparison.base_diagnostics)
                after_config.diagnostics.extend(comparison.head_diagnostics)
            before = analyze(build_graph(before_config), str(before_dir))
            after = analyze(build_graph(after_config), str(after_dir))
            saved = _read_plan(args, comparison, after_config) if git_mode and args.plan else None
        except (PlanMismatchError, PlanParseError, gitsource.GitAnalysisError) as error:
            print(f"error: {_plan_error_message(error)}", file=out)
            return EXIT_USAGE
        except (OSError, TerraformSyntaxError, InputLimitError, UnicodeError) as error:
            reason = str(error) if isinstance(error, (TerraformSyntaxError, InputLimitError)) else type(error).__name__
            print(f"error: could not read Terraform: {reason}", file=out)
            return EXIT_USAGE

        # In Git mode a changed file beside the Terraform files means no gap counts as untouched.
        inherit = not (git_mode and comparison.other_files_changed)
        same_values = not (git_mode and comparison.values_can_differ)
        old_files, new_files = ((comparison.base_digests, comparison.head_digests) if git_mode
                                else (folder_digests(side) if side.is_dir() else None for side in (before_dir, after_dir)))
        files = changed_only(old_files, new_files) if old_files and new_files else None
        locks = ((comparison.base_lock, comparison.head_lock) if git_mode
                 else (folder_lock(before_dir), folder_lock(after_dir)) if before_dir.is_dir() and after_dir.is_dir() else None)
        return _report(args, before, after, before_dir, after_dir, out,
                       patched_dir=Path(workdir) / "patched", inherit=inherit, same_values=same_values,
                       same_files=comparison.same_files if git_mode else None, prefix=prefix, saved=saved,
                       files=files, locks=locks, values_file=comparison.values_file if git_mode else "",
                       before_config=before_config, after_config=after_config)


def _wrong_input_file_message(path: Path) -> str | None:
    suffix = path.suffix.lower()
    if suffix == ".zip":
        return "ZIP files are not supported. Unzip the folder and pass the folder with .tf files."
    if suffix == ".tfvars":
        return "Pass the Terraform folder containing the .tfvars file to --before/--after, or use --plan with terraform show -json output."
    if suffix == ".tfstate":
        return ".tfstate files are not supported. Pass a folder of .tf files, or use --plan with terraform show -json output."
    if suffix == ".tfplan":
        return "Binary plan files are not supported. Run terraform show -json plan.out > plan.json and pass --plan plan.json."
    return None


def _plan_error_message(error: Exception) -> str:
    message = str(error)
    if message == "Plan file is not valid JSON":
        return "Plan file is not valid JSON. Run terraform show -json plan.out > plan.json and pass that JSON file."
    return message


def _read_plan(args, comparison, head_config):
    """Both sides of the saved plan. None when a pull request has none, for example from a fork."""
    if args.github_action and not Path(args.plan).exists():
        args.diagnostics.append("no saved plan was available; only the Terraform files were checked")
        return None
    data = load_plan(args.plan)
    source = safe_source(args.plan)
    sides = [(parse_plan(data, phase, source), f"{source} ({label})")
             for phase, label in (("before", "prior state"), ("after", "planned"))]
    in_json = gitsource.json_declarations(comparison.repo, comparison.head_sha, comparison.terraform_dir)
    check_same_code(data, set(head_config.inventory or {}) | in_json)
    (before, was), (after, planned) = sides
    after = settled_by_files(after, head_config, in_json)
    return [analyze(build_graph(before), was), analyze(build_graph(after), planned)]


def _report(
    args,
    before,
    after,
    before_dir: Optional[Path],
    after_dir: Optional[Path],
    out: TextIO,
    *,
    patched_dir: Optional[Path] = None,
    inherit: bool = True,
    same_values: bool = True,
    same_files: Optional[bool] = None,
    prefix: Optional[Path] = None,
    saved: Optional[list] = None,
    files: Optional[tuple] = None,
    before_config=None,
    after_config=None,
    locks: Optional[tuple] = None,
    values_file: str = "",
) -> int:
    diff = compare(before, after, inherit=inherit, same_values=same_values, same_files=same_files, files=files,
                   locks=locks, values_file=values_file)
    try:
        policy = args.resolved_policy or discover_policy(
            before_dir or Path(args.plan).parent, Path.cwd()
        )
    except PolicyError as error:
        print(f"error: {error}", file=out)
        return EXIT_USAGE
    decision = decide(diff, policy)
    combined = combine(diff, compare(*saved), policy) if saved else None
    if combined:
        diff, decision = combined.diff, combined.decision
        if combined.uses_plan:
            patched_dir = None  # A plan has no text to patch.
    elif before_dir and args.plan:
        decision = without_plan(decision)
    fix = None
    if (patched_dir and after_dir and after_dir.is_dir()
            and (decision.decision is not Decision.SAFE or disabled_safeguards(before, after))):
        try:
            plan = generate_safer_config(
                after_dir, prefix or Path("."), before_dir,
                config=after_config, baseline_config=before_config,
            )
            if plan.can_autofix:
                check = verify_fix(before, after, plan, after_dir, patched_dir, policy,
                                   inherit=inherit, same_values=same_values, same_files=same_files, prefix=prefix,
                                   files=files)
                if check:
                    fix = {**check.payload(), "diff": plan.diff}
        except (OSError, TerraformSyntaxError, InputLimitError, UnicodeError) as error:
            print(f"warning: patch verification failed ({type(error).__name__})", file=sys.stderr)

    if args.comment_file:
        try:
            args.comment_file.write_text(build_pr_comment(diff, decision, before_dir, after_dir, fix=fix), encoding="utf-8")
        except OSError as error:
            print(f"error: cannot write PR report: {error}", file=sys.stderr)
            return EXIT_USAGE
    if args.format not in ("json", "sarif"):
        for message in args.diagnostics:
            print(f"# {message}", file=out)

    exit_code = (0 if decision.decision.value == "SAFE TO MERGE" else 1) if args.fail_on_review else decision.exit_code
    payload = json_payload(diff, decision)
    payload["fix"] = fix
    if combined:
        payload["checked"] = {"terraform_files": combined.by_files.value, "saved_plan": combined.by_plan.value,
                              "reported": "saved_plan" if combined.uses_plan else "terraform_files"}
    payload.update(step_outputs(diff, decision, exit_code))
    payload["diagnostics"] = args.diagnostics
    payload["unsupported_resource_types"] = sorted(set(diff.before.graph.graph.get("unsupported", [])) | set(diff.after.graph.graph.get("unsupported", [])))
    if args.report_dir or args.github_output or args.github_summary:
        deliver_success(args, diff, decision, payload, before_dir, after_dir, exit_code)

    if hasattr(args, "result"):
        args.result.update(payload, headline=decision.headline)
    elif args.format == "pr":
        print(build_report(diff, decision, before_dir, after_dir, fix=fix), file=out)
    elif args.format == "json":
        print(json.dumps(payload, indent=2), file=out)
    elif args.format == "sarif":
        print(json.dumps(build_sarif(diff, decision), indent=2), file=out)
    else:
        print("\n".join(_summary_lines(diff, decision)), file=out)
        if fix:
            print(fix_summary(fix), file=out)

    return exit_code


def main() -> None:  # pragma: no cover - thin wrapper
    sys.exit(run())


if __name__ == "__main__":  # pragma: no cover
    main()
