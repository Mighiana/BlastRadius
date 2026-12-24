"""Prove a generated patch: apply it to a copy, analyse again and compare.

A patch is called verified only when the patched project would be SAFE against the
original baseline, everything was analysed and no critical path is left. Anything
else says what the patch did not solve. The user's files are never changed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from enum import Enum
from pathlib import Path
from typing import Optional

from blastradius.graph import analyze, build_graph, compare
from blastradius.graph.attack_paths import AnalysisResult
from blastradius.parser import parse_directory
from blastradius.parser.models import ParsedConfig
from blastradius.parser.terraform_parser import TerraformSyntaxError
from blastradius.policy import Policy
from blastradius.security.decision import Decision, decide
from blastradius.security.exposures import new_findings
from blastradius.security.remediation import RemediationPlan, write_plan


class FixStatus(str, Enum):
    VERIFIED = "verified"  # SAFE, complete, no critical path left
    PARTIAL = "partial"  # better than the change, but not solved
    UNRESOLVED = "unresolved"  # no measurable improvement, or not valid Terraform


@dataclass(frozen=True)
class FixVerification:
    status: FixStatus
    decision: Optional[str]
    analysis_complete: bool
    critical_paths_before: int
    critical_paths_after: int
    summary: str

    def payload(self) -> dict:
        return {**asdict(self), "status": self.status.value}


def prefix_sources(config: ParsedConfig, prefix: Path) -> None:
    """Give all Git snapshots the same repository-relative source paths."""
    for resource in [*config.resources, *config.exposure_resources]:
        if resource.source_file:
            resource.source_file = (prefix / Path(resource.source_file).name).as_posix()
    config.diagnostics = [
        replace(note, source_file=(prefix / Path(note.source_file).name).as_posix())
        if note.source_file else note
        for note in config.diagnostics
    ]


def verify_fix(
    baseline: AnalysisResult,
    candidate: AnalysisResult,
    plan: RemediationPlan,
    source_dir: Path,
    target_dir: Path,
    policy: Optional[Policy] = None,
    inherit: bool = True,
    prefix: Optional[Path] = None,
) -> Optional[FixVerification]:
    """Analyse ``source_dir`` with the plan applied; ``None`` when there is no patch."""
    if not plan.can_autofix:
        return None
    paths_before = len(candidate.critical_paths)
    try:
        config = parse_directory(write_plan(plan, target_dir, source_dir))
    except TerraformSyntaxError:
        return FixVerification(
            FixStatus.UNRESOLVED, None, False, paths_before, paths_before,
            "The patched files could not be read as Terraform. Do not use this patch.",
        )
    if prefix is not None:
        prefix_sources(config, prefix)
    patched = analyze(build_graph(config), "patched")
    against_baseline = compare(baseline, patched, inherit=inherit)
    decision = decide(against_baseline, policy)
    paths_after = len(against_baseline.after.critical_paths)
    complete = against_baseline.complete

    if decision.decision is Decision.SAFE and complete and not paths_after:
        status = FixStatus.VERIFIED
        summary = "BlastRadius applied this patch to a copy and checked it again: SAFE TO MERGE."
    else:
        change = compare(candidate, patched, inherit=inherit)
        closed = new_findings(patched.exposures, candidate.exposures)
        better = not change.new_findings and not change.new_attack_paths and (
            change.removed_attack_paths or closed or patched.score > candidate.score
        )
        status = FixStatus.PARTIAL if better else FixStatus.UNRESOLVED
        if decision.decision is Decision.SAFE:
            left = "an older critical attack path remains" if paths_after else "older parts of the project were not analysed"
            summary = f"With this patch the change itself is SAFE TO MERGE, but {left}."
        else:
            summary = f"With this patch the result is still {decision.decision.value}. {decision.headline}"
    return FixVerification(status, decision.decision.value, complete, paths_before, paths_after, summary)
