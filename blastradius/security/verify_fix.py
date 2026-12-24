"""Prove a generated patch: apply it to a copy, analyse again and compare.

A patch is called verified only when the patched project would be SAFE against the
original baseline, everything was analysed and no critical path is left. Anything
else says what the patch did not solve. The user's files are never changed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Optional

from blastradius.graph import analyze, build_graph, compare
from blastradius.graph.attack_paths import AnalysisResult
from blastradius.parser import parse_directory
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


def verify_fix(
    baseline: AnalysisResult,
    candidate: AnalysisResult,
    plan: RemediationPlan,
    source_dir: Path,
    target_dir: Path,
    policy: Optional[Policy] = None,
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
    patched = analyze(build_graph(config), "patched")
    against_baseline = compare(baseline, patched)
    decision = decide(against_baseline, policy)
    paths_after = len(against_baseline.after.critical_paths)
    complete = against_baseline.complete

    if decision.decision is Decision.SAFE and complete and not paths_after:
        status = FixStatus.VERIFIED
        summary = "BlastRadius applied this patch to a copy and checked it again: SAFE TO MERGE."
    else:
        change = compare(candidate, patched)
        closed = new_findings(patched.exposures, candidate.exposures)
        better = not change.new_findings and not change.new_attack_paths and (
            change.removed_attack_paths or closed or patched.score > candidate.score
        )
        status = FixStatus.PARTIAL if better else FixStatus.UNRESOLVED
        summary = f"With this patch the result is still {decision.decision.value}. {decision.headline}"
    return FixVerification(status, decision.decision.value, complete, paths_before, paths_after, summary)
