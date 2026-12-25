"""Combine the check of the Terraform files with the check of a saved plan.

The files come from Git at the exact commits of the pull request. The plan is made by
running the candidate's own code, so it is weaker evidence. It may answer what the files
leave open (modules, variables, `count`), but it never removes a finding:

* files say BLOCK: BLOCK, whatever the plan says
* plan says BLOCK: BLOCK
* files need review for a reason other than coverage: REVIEW stays
* otherwise the plan decides
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Collection, Mapping, Optional

from blastradius.graph.diff_engine import GraphDiff
from blastradius.policy import Policy
from blastradius.security.decision import Decision, DeploymentDecision, decide


class PlanMismatchError(ValueError):
    """The plan was not made from the Terraform files of this change."""


@dataclass(frozen=True)
class Combined:
    diff: GraphDiff
    decision: DeploymentDecision
    uses_plan: bool
    by_files: Decision
    by_plan: Decision


def check_same_code(plan: Mapping[str, Any], declared: Collection[str]) -> None:
    """Raise unless the plan configures exactly the resources and modules in `declared`."""
    planned: set[str] = set()

    def visit(module: Mapping[str, Any], prefix: str) -> None:
        planned.update(f"{prefix}{r.get('address')}" for r in module.get("resources") or []
                       if r.get("mode", "managed") == "managed")
        for name, call in (module.get("module_calls") or {}).items():
            address = f"{prefix}module.{name}"
            if address in declared:   # the files do not show what is in it
                planned.add(address)
            else:
                visit(call.get("module") or {}, f"{address}.")

    visit((plan.get("configuration") or {}).get("root_module") or {}, "")
    missing, extra = set(declared) - planned, planned - set(declared)
    if missing or extra:
        listed = sorted(missing or extra)
        raise PlanMismatchError(
            "The plan does not belong to this change: "
            + ("it lacks " if missing else "the Terraform files do not declare ")
            + ", ".join(listed[:3]) + (f" and {len(listed) - 3} more" if len(listed) > 3 else "")
            + ". Make the plan from the head commit of the pull request and the same directory.")


def combine(source: GraphDiff, plan: GraphDiff, policy: Optional[Policy] = None) -> Combined:
    by_source, by_plan = decide(source, policy), decide(plan, policy)
    # What each side found, apart from what it could not read.
    in_files, in_plan = decide(_without_gaps(source), policy), decide(_without_gaps(plan), policy)

    def result(diff: GraphDiff, decision: DeploymentDecision, note: str) -> Combined:
        other, name = (in_files, "Terraform files") if diff is plan else (in_plan, "saved plan")
        if other.decision is not Decision.SAFE:
            note += f" The {name} also show: {other.headline}" if diff is plan else f" The {name} also shows: {other.headline}"
        return Combined(diff, _noted(decision, note), diff is plan, by_source.decision, by_plan.decision)

    if by_source.decision is Decision.BLOCK:
        note = ("The saved plan needs a block too." if by_plan.decision is Decision.BLOCK
                else f"The saved plan alone would give {by_plan.decision.value}. A plan never removes a block.")
        return result(source, by_source, "Decided from the Terraform files. " + note)
    if by_plan.decision is not Decision.SAFE:
        return result(plan, by_plan, "Decided from the saved plan.")
    if by_source.decision is Decision.REVIEW and in_files.decision is not Decision.SAFE:
        return result(source, by_source, "Decided from the Terraform files. "
                                         "The saved plan has no finding, but it never removes one.")
    note = ("Decided from the saved plan, which answers what the Terraform files leave open."
            if by_source.decision is Decision.REVIEW else "The Terraform files and the saved plan agree.")
    return result(plan, by_plan, note)


def _noted(decision: DeploymentDecision, note: str) -> DeploymentDecision:
    return replace(decision, policy_notes=[note, *decision.policy_notes])


def _without_gaps(diff: GraphDiff) -> GraphDiff:
    """The same findings, as if everything had been readable."""
    before, after = (
        replace(result, diagnostics=[replace(d, blocks_analysis=False) for d in result.diagnostics])
        for result in (diff.before, diff.after))
    return replace(diff, before=before, after=after)


def without_plan(decision: DeploymentDecision) -> DeploymentDecision:
    return _noted(decision, "No saved plan was available, so this result comes from the Terraform files alone.")
