"""Prove a generated patch: apply it to a copy, analyse again and compare.

A patch is called verified only when the patched project would be SAFE against the
original baseline, everything was analysed and no critical path is left. Anything
else says what the patch did not solve. The user's files are never changed.
"""

from __future__ import annotations

import posixpath
from dataclasses import asdict, dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Optional

from blastradius.brand import NAME
from blastradius.graph import analyze, build_graph, compare
from blastradius.graph.attack_paths import AnalysisResult
from blastradius.parser import parse_directory
from blastradius.parser.models import ParsedConfig, Relationship
from blastradius.parser.terraform_parser import TerraformSyntaxError
from blastradius.policy import Policy
from blastradius.security.decision import Decision, decide
from blastradius.security.exposures import new_findings
from blastradius.security.hcl_edit import ACCESS_BLOCK, ACCESS_FLAGS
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
    removed_findings: list[dict[str, str]] = field(default_factory=list)
    remaining_findings: list[dict[str, str]] = field(default_factory=list)
    introduced_findings: list[dict[str, str]] = field(default_factory=list)
    coverage_regressed: bool = False

    def payload(self) -> dict:
        return {**asdict(self), "status": self.status.value}


def prefix_sources(config: ParsedConfig, prefix: Path) -> None:
    """Give all Git snapshots the same repository-relative source paths."""
    for resource in [*config.resources, *config.exposure_resources]:
        if resource.source_file:
            resource.source_file = posixpath.normpath((prefix / resource.source_file).as_posix())
    config.diagnostics = [
        replace(note, source_file=posixpath.normpath((prefix / note.source_file).as_posix()))
        if note.source_file else note
        for note in config.diagnostics
    ]


def _flags(result: AnalysisResult, enabled: bool) -> set[tuple[str, str]]:
    # The gate models public bucket access, not individual disabled safeguards.
    blocks = result.graph.graph.get("blocks") or {}
    aliases = result.graph.graph.get("aliases") or {}
    return {(name, aliases.get(address, address)) for address, block in blocks.items()
            if block.type == ACCESS_BLOCK and block.body
            for name in ACCESS_FLAGS if block.body.get(name) is enabled}


def disabled_safeguards(before: AnalysisResult, after: AnalysisResult) -> set[tuple[str, str]]:
    return _flags(before, True) & _flags(after, False)


def _bucket_findings(result: AnalysisResult) -> set[tuple[str, str]]:
    return {("public_bucket", target) for _, target, data in result.graph.edges(data=True)
            if data["edge"].relationship == Relationship.PUBLIC_ACCESS}


def _details(items: set[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"kind": kind, "resource": resource} for kind, resource in sorted(items)]


def verify_fix(
    baseline: AnalysisResult,
    candidate: AnalysisResult,
    plan: RemediationPlan,
    source_dir: Path,
    target_dir: Path,
    policy: Optional[Policy] = None,
    inherit: bool = True,
    same_values: bool = True,
    same_files: Optional[bool] = None,
    prefix: Optional[Path] = None,
    files: Optional[tuple] = None,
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
    # A patch changes Terraform files only: the other files are those of the candidate.
    against_baseline = compare(baseline, patched, inherit=inherit, same_values=same_values, same_files=same_files,
                               files=files)
    decision = decide(against_baseline, policy)
    paths_after = len(against_baseline.after.critical_paths)
    complete = against_baseline.complete

    change = compare(candidate, patched, inherit=inherit, same_values=same_values, same_files=same_files,
                     files=files and (files[1], files[1]))
    closed = new_findings(patched.exposures, candidate.exposures)
    submitted = _bucket_findings(candidate) | disabled_safeguards(baseline, candidate)
    now = _bucket_findings(patched) | disabled_safeguards(baseline, patched)
    removed = {(f.kind, f.resource) for f in closed} | (submitted - now)
    introduced = {(f.kind, f.resource) for f in change.new_findings} | (now - submitted)
    introduced.update(disabled_safeguards(candidate, patched))
    remaining = ({(f.kind, f.resource) for f in against_baseline.new_findings}
                 | (now - _bucket_findings(baseline))) - introduced
    gaps = {(d.code, d.resource, d.attribute, d.message) for d in candidate.diagnostics if d.blocks_analysis}
    regressed = any(d.blocks_analysis and (d.code, d.resource, d.attribute, d.message) not in gaps
                    for d in patched.diagnostics)

    if (decision.decision is Decision.SAFE and complete and not paths_after
            and not remaining and not introduced and not regressed):
        status = FixStatus.VERIFIED
        summary = f"{NAME} applied this patch to a copy and checked it again: SAFE TO MERGE."
    else:
        better = not introduced and not change.new_attack_paths and (
            change.removed_attack_paths or removed or patched.score > candidate.score
        )
        status = FixStatus.PARTIAL if better else FixStatus.UNRESOLVED
        if introduced:
            summary = "The patch introduces a new finding. Review it before use."
        elif regressed:
            summary = "The patch introduces a new gap in analysis coverage."
        elif remaining and decision.decision is Decision.SAFE:
            summary = "The patch leaves findings from the submitted change unresolved."
        elif decision.decision is Decision.SAFE:
            left = "an older critical attack path remains" if paths_after else "older parts of the project were not analysed"
            summary = f"With this patch the change itself is SAFE TO MERGE, but {left}."
        else:
            summary = f"With this patch the result is still {decision.decision.value}. {decision.headline}"
    return FixVerification(status, decision.decision.value, complete, paths_before, paths_after, summary,
                           _details(removed), _details(remaining), _details(introduced), regressed)
