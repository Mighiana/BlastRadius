from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from blastradius.security.decision import Decision
from blastradius.server.failures import FailureCode


class Score(BaseModel):
    model_config = ConfigDict(strict=True)
    before: int = Field(ge=0, le=100)
    after: int = Field(ge=0, le=100)
    delta: int


class Snapshot(BaseModel):
    model_config = ConfigDict(strict=True)
    label: str
    complete: bool
    paths_truncated: bool
    score: int = Field(ge=0, le=100)
    risk_level: str
    attack_paths: list[dict]
    score_breakdown: list[dict]
    exposed_resources: list[str]
    reachable_sensitive: list[str]
    graph: dict


class Finding(BaseModel):
    model_config = ConfigDict(strict=True)
    label: str
    detail: str
    delta: int
    severity: str


class Verification(BaseModel):
    model_config = ConfigDict(strict=True)
    status: Literal["verified", "partial", "unresolved"]
    decision: str | None
    analysis_complete: bool
    critical_paths_before: int = Field(ge=0)
    critical_paths_after: int = Field(ge=0)
    summary: str


class Remediation(BaseModel):
    model_config = ConfigDict(strict=True)
    recommendations: list[dict]
    patched_files: dict[str, str]
    diff: str
    can_autofix: bool
    verification: Verification | None = None


class Result(BaseModel):
    model_config = ConfigDict(strict=True)
    schema_version: int
    analysis_complete: bool
    change_analysis_complete: bool = False
    reviewed_elsewhere: list[str] = Field(default_factory=list)
    decision: str
    passed: bool
    headline: str
    policy_notes: list[str] = Field(default_factory=list)
    verdict: str
    score: Score
    before: Snapshot
    after: Snapshot
    findings: list[Finding]
    new_attack_paths: list[dict]
    removed_attack_paths: list[dict]
    new_critical_paths: list[dict]
    removed_critical_paths: list[dict]
    places_to_look: list[dict] = Field(default_factory=list)
    newly_exposed: list[str]
    newly_reachable_sensitive: list[str]
    new_nodes: list[str]
    removed_nodes: list[str]
    new_edges: list[dict]
    removed_edges: list[dict]
    responsible_change: str
    responsible_changes: list[dict]
    diagnostics: list[dict]
    limitations: list[str]
    remediation: Remediation
    reports: dict


def only_reviewed_elsewhere(result: dict) -> bool:
    """Whether a SAFE answer rests on the policy: everything open is an edit of a service that it names, and nothing else is new."""
    services, places = result.get("reviewed_elsewhere"), result.get("places_to_look")
    if not isinstance(services, list) or not services or not isinstance(places, list) or not places:
        return False
    score, ingress = result.get("score"), result.get("new_public_ingress") or []
    phases = (result.get("before"), result.get("after"))
    return (result.get("decision") == Decision.SAFE.value
            and result.get("analysis_complete") is False and not result.get("change_analysis_complete")
            and all(isinstance(phase, dict) and not phase.get("paths_truncated") for phase in phases)
            and result.get("nothing_to_analyze") is not True
            and isinstance(score, dict) and isinstance(score.get("delta"), int) and score["delta"] >= 0
            and all(isinstance(item, dict) and item.get("outcome") == "note" for item in ingress)
            and all(isinstance(place, dict) and place.get("provider") and place["provider"] in services for place in places)
            and not any(result.get(name) for name in (
                "new_findings", "new_attack_paths", "new_critical_paths", "newly_exposed", "newly_reachable_sensitive")))


def validate_result(result: dict) -> None:
    parsed = Result.model_validate(result)
    decision = Decision(parsed.decision)
    complete = parsed.before.complete and parsed.after.complete
    if (
        parsed.schema_version != 1
        or parsed.analysis_complete != complete
        or (complete and (parsed.before.paths_truncated or parsed.after.paths_truncated))
        or (decision is Decision.SAFE and not (complete or parsed.change_analysis_complete or only_reviewed_elsewhere(result)))
        or (parsed.reviewed_elsewhere and not only_reviewed_elsewhere(result))
        or (parsed.change_analysis_complete and (
            parsed.before.paths_truncated or parsed.after.paths_truncated
            or any(d.get("blocks_analysis") is True and d.get("inherited") is not True for d in parsed.diagnostics)))
        or parsed.passed != decision.passed
        or parsed.score.before != parsed.before.score
        or parsed.score.after != parsed.after.score
        or parsed.score.delta != parsed.score.after - parsed.score.before
    ):
        raise ValueError("inconsistent_result")
    fix = parsed.remediation.verification
    if fix and fix.status == "verified" and (
        not parsed.remediation.can_autofix
        or fix.decision != Decision.SAFE.value
        or not fix.analysis_complete
        or fix.critical_paths_after
    ):
        raise ValueError("inconsistent_fix_verification")
    markdown = parsed.reports["markdown"]
    if not isinstance(markdown, str) or [
        line for line in markdown.splitlines() if line.startswith("Decision: ")
    ] != [f"Decision: {decision.value}"]:
        raise ValueError("inconsistent_markdown")
    runs = parsed.reports["sarif"]["runs"]
    if not isinstance(runs, list) or len(runs) != 1:
        raise ValueError("invalid_sarif")
    properties = runs[0]["properties"]
    if (
        properties["decision"] != decision.value
        or properties["analysisComplete"] is not complete
        or properties["pathsTruncated"]
        is not (parsed.before.paths_truncated or parsed.after.paths_truncated)
    ):
        raise ValueError("inconsistent_sarif")


def worker_response(response: object) -> dict:
    if not isinstance(response, dict):
        return {"error": FailureCode.INVALID_WORKER_RESULT}
    if set(response) == {"error"} and isinstance(response["error"], str) and response["error"]:
        return response
    try:
        if set(response) != {"result"} or not isinstance(response["result"], dict):
            raise ValueError("invalid_envelope")
        validate_result(response["result"])
    except (ValueError, ValidationError, KeyError, TypeError, IndexError):
        return {"error": FailureCode.INVALID_WORKER_RESULT}
    return response
