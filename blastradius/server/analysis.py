from __future__ import annotations

import difflib
import json
from dataclasses import asdict
from pathlib import Path

from blastradius.graph import analyze, build_graph, compare
from blastradius.graph.attack_paths import AnalysisResult
from blastradius.graph.places import place_payloads
from blastradius.parser import parse_directory
from blastradius.parser.local_modules import stored_path
from blastradius.parser.models import AttackPath, GraphEdge
from blastradius.parser.plan_parser import parse_plan_pair
from blastradius.parser.script_files import FileDigests
from blastradius.parser.terraform_parser import TerraformSyntaxError
from blastradius.policy import Policy, load_policy_data
from blastradius.report import build_report, responsible_change
from blastradius.sarif import build_sarif
from blastradius.security.decision import decide, ingress_payloads
from blastradius.security.remediation import generate_safer_config, recommend
from blastradius.security.verify_fix import verify_fix
from blastradius.server.failures import FailureCode, syntax_failure
from blastradius.server.schemas import AnalysisInput

LIMITATION = "Simplified static AWS model; a path is not proof of exploitability and no path is not proof of safety."


class ResourceLimitError(ValueError):
    pass


class BrokenFileError(ValueError):
    """Carries the failure to store: the code plus the file and line."""


def edge_payload(edge: GraphEdge) -> dict:
    return {
        "source": edge.source,
        "target": edge.target,
        "relationship": edge.relationship.value,
        "reason": edge.reason,
        "evidence": edge.evidence,
        "severity": edge.risk.value,
        "terraform_resource": edge.terraform_resource,
        "metadata": edge.metadata,
        "confidence": edge.confidence,
        "category": edge.category,
        "source_file": edge.source_file,
        "remediation": edge.remediation,
    }


def path_payload(path: AttackPath, result: AnalysisResult) -> dict:
    return {
        "id": path.key,
        "nodes": path.nodes,
        "labels": result.display_path(path),
        "edges": [edge_payload(edge) for edge in path.edges],
        "severity": path.severity.value,
        "explanation": path.explanation,
        "reaches_sensitive": path.reaches_sensitive,
    }


def snapshot(result: AnalysisResult) -> dict:
    nodes = [result.node(node_id) for node_id in sorted(result.graph.nodes)]
    return {
        "label": result.label,
        "complete": result.complete,
        "paths_truncated": result.paths_truncated,
        "path_work": result.path_work,
        "score": result.score,
        "risk_level": result.risk_level.value,
        "score_breakdown": result.score_breakdown,
        "exposed_resources": result.exposed_resources,
        "reachable_sensitive": result.reachable_sensitive,
        "attack_paths": [path_payload(path, result) for path in result.attack_paths],
        "graph": {
            "nodes": [
                {
                    "id": n.id,
                    "name": n.name,
                    "type": n.type.value,
                    "sensitive": n.sensitive,
                    "risk": n.risk.value,
                }
                for n in nodes
            ],
            "edges": [
                edge_payload(result.graph.edges[a, b]["edge"])
                for a, b in sorted(result.graph.edges)
            ],
        },
    }


def file_diff(name: str, old: str, new: str) -> str:
    """A unified diff in which every line ends, also when the file has no final line end."""
    before, after = (text.removesuffix("\n").split("\n") if text else [] for text in (old, new))
    lines = difflib.unified_diff(before, after, fromfile=f"a/{name}", tofile=f"b/{name}", lineterm="")
    return "".join(f"{line}\n" for line in lines)


def analyze_input(
    payload: AnalysisInput,
    workdir: Path,
    max_resources: int,
    policy_snapshot: dict | None = None,
) -> dict:
    before_dir = after_dir = None
    if payload.plan is not None:
        plan_file = workdir / "plan.json"
        plan_file.write_text(json.dumps(payload.plan), encoding="utf-8")
        before_config, after_config = parse_plan_pair(plan_file)
    else:
        before_dir, after_dir = workdir / "before", workdir / "after"
        for directory, files in (
            (before_dir, payload.before_files),
            (after_dir, payload.after_files),
        ):
            directory.mkdir()
            for name, content in sorted((files or {}).items()):
                path = directory / stored_path(name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
        try:
            before_config = parse_directory(before_dir)
        except TerraformSyntaxError as error:
            raise BrokenFileError(syntax_failure("baseline", error.filename, error.line, error.reason)) from error
        try:
            after_config = parse_directory(after_dir)
        except TerraformSyntaxError as error:
            raise BrokenFileError(syntax_failure("candidate", error.filename, error.line, error.reason)) from error
        from blastradius.parser.models import Diagnostic
        for config, extra in ((before_config, payload.before_diagnostics), (after_config, payload.after_diagnostics)):
            for item in extra:
                config.diagnostics.append(Diagnostic(
                    code=item.get("code", "UNFOLLOWED_LINK"),
                    message=item.get("message", "Symbolic link was not followed."),
                    source_file=item.get("source_file", ""),
                    blocks_analysis=True,
                ))
        if payload.before_file_digests is None:   # an upload: nothing beside the files was seen
            after_config.diagnostics.append(Diagnostic(
                "ONLY_TF_FILES_READ", "Only the .tf files that you gave were read.", severity="info", blocks_analysis=False))
    for config in (before_config, after_config):
        if len(config.resources) > max_resources:
            raise ResourceLimitError(FailureCode.RESOURCE_LIMIT_EXCEEDED)
        addresses = [r.address for r in config.resources]
        if len(addresses) != len(set(addresses)):
            raise ValueError("duplicate_resource_address")
        for resource in [*config.resources, *config.exposure_resources]:
            if resource.source_file and payload.plan is not None:
                resource.source_file = Path(resource.source_file).name
    before = analyze(build_graph(before_config), payload.base_label)
    after = analyze(build_graph(after_config), payload.candidate_label)
    scripts = None
    if payload.before_file_digests is not None and payload.after_file_digests is not None:
        old_files, new_files = (
            FileDigests(digests, outside=True, complete=payload.file_digests_complete, cut=payload.file_digests_cut)
            for digests in (payload.before_file_digests, payload.after_file_digests))
        scripts = (old_files, new_files)
    diff = compare(before, after, same_values=not payload.values_can_differ, same_files=payload.same_files,
                   files=scripts, locks=(payload.before_lock, payload.after_lock) if payload.locks_read else None,
                   values_file=payload.values_file)
    before, after = diff.before, diff.after
    policy = Policy()
    if policy_snapshot and policy_snapshot["rules"] is not None:
        rules = dict(policy_snapshot["rules"])
        if isinstance(rules.get("gate"), dict):   # this rule is for the check on GitHub, not for the decision
            rules["gate"] = {name: value for name, value in rules["gate"].items() if name != "review_passes_check"}
        policy = load_policy_data(
            rules,
            source=f"{policy_snapshot['source']} policy v{policy_snapshot['version']}",
        )
    decision = decide(diff, policy)
    remediation = (
        generate_safer_config(
            after_dir, baseline_dir=before_dir, config=after_config, baseline_config=before_config
        )
        if after_dir else None
    )
    verification = (
        verify_fix(before, after, remediation, after_dir, workdir / "patched", policy,
                   same_values=not payload.values_can_differ, same_files=payload.same_files, files=scripts)
        if remediation and after_dir else None
    )
    advice = recommend(after_config, after.graph)
    unsupported = sorted(set(before_config.unsupported + after_config.unsupported))
    diagnostics = [
        {"code": "unsupported", "severity": "warning", "message": item} for item in unsupported
    ]
    diagnostics.extend(
        {"phase": phase, **asdict(diagnostic)}
        for phase, result in (("before", before), ("after", after))
        for diagnostic in result.diagnostics
    )
    diagnostics.append({"code": "model_limitations", "severity": "info", "message": LIMITATION})
    changes = []
    for name in sorted(set(payload.before_files or {}) | set(payload.after_files or {})):
        old, new = (
            (payload.before_files or {}).get(name, ""),
            (payload.after_files or {}).get(name, ""),
        )
        if text := file_diff(name, old, new):
            changes.append({"file": name, "diff": text})
    return {
        "schema_version": 1,
        "analysis_complete": diff.complete,
        "change_analysis_complete": diff.change_complete,
        "reviewed_elsewhere": decision.reviewed_elsewhere,
        "decision": decision.decision.value,
        "passed": decision.passed,
        "headline": decision.headline,
        **({"policy_notes": decision.policy_notes} if policy.reviewed_elsewhere else {}),
        "verdict": diff.verdict.value,
        "score": {
            "before": before.score,
            "after": after.score,
            "delta": diff.score_delta,
        },
        "before": snapshot(before),
        "after": snapshot(after),
        "new_attack_paths": [path_payload(p, after) for p in diff.new_attack_paths],
        "removed_attack_paths": [path_payload(p, before) for p in diff.removed_attack_paths],
        "new_critical_paths": [path_payload(p, after) for p in diff.new_critical_paths],
        "removed_critical_paths": [path_payload(p, before) for p in diff.removed_critical_paths],
        "nothing_to_analyze": diff.nothing_to_analyze,
        "places_to_look": place_payloads(diff.places),
        "new_findings": [
            {"kind": f.kind, "severity": f.severity.value, "resource": f.resource, "title": f.title}
            for f in diff.new_findings
        ],
        "new_public_ingress": ingress_payloads(diff, policy),
        "network_policy": policy.network_limits(),
        "newly_exposed": diff.newly_exposed,
        "newly_reachable_sensitive": diff.newly_reachable_sensitive,
        "new_nodes": diff.new_nodes,
        "removed_nodes": diff.removed_nodes,
        "new_edges": [edge_payload(e) for e in diff.new_edges],
        "removed_edges": [edge_payload(e) for e in diff.removed_edges],
        "findings": [
            {
                "label": r.label,
                "detail": r.detail,
                "delta": r.delta,
                "severity": r.severity.value,
            }
            for r in decision.reasons
        ],
        "responsible_change": responsible_change(before_dir, after_dir),
        "responsible_changes": changes,
        "diagnostics": diagnostics,
        "limitations": [LIMITATION],
        "remediation": {
            "recommendations": [
                {
                    "title": r.title,
                    "detail": r.detail,
                    "current": r.current,
                    "recommended": r.recommended,
                    "severity": r.severity.value,
                    "resource": r.resource,
                }
                for r in advice
            ],
            "patched_files": remediation.patched_files if remediation else {},
            "diff": remediation.diff if remediation else "",
            "can_autofix": remediation.can_autofix if remediation else False,
            "verification": verification.payload() if verification else None,
        },
        "reports": {
            "markdown": build_report(diff, decision, before_dir, after_dir),
            "sarif": build_sarif(diff, decision),
        },
    }
