"""Compare the changes recorded in two saved CLI reports."""

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Callable

from blastradius.brand import NAME
from blastradius.parser.limits import read_bounded
from blastradius.security.decision import Decision


def _digest(*parts: object) -> str:
    data = json.dumps(parts, separators=(",", ":")).encode()
    return "br1-" + hashlib.sha256(data).hexdigest()[:24]


def finding_id(item: dict) -> str:
    scope = item["scope"]
    if scope and item["kind"].startswith("restricted_"):
        # Restricted scopes end in comma-separated parties and a policy detail hash.
        target, _, audience = scope.rpartition(" ")
        *parties, detail = audience.split(",")
        scope = (target, sorted(parties), detail)
    return _digest("finding", item["kind"], item["resource"], item["subject"], scope,
                   sorted(item["parties"]), sorted(item["grants"]))


def path_id(nodes: list[str]) -> str:
    return _digest("path", nodes)


def _strings(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _require(ok: object, field: str) -> None:
    if not ok:
        raise ValueError(f"missing or invalid {field}")


def _validate(report: dict) -> None:
    _require(isinstance(report, dict), "report object")
    if "decision" in report and "new_critical_path_details" not in report:
        raise ValueError("report lacks stable IDs. Regenerate it with the updated CLI")
    Decision(report["decision"])
    _require(isinstance(report["verdict"], str), "verdict")
    _require(type(report["score"]["delta"]) is int, "score.delta")
    for field in ("analysis_complete", "change_analysis_complete", "passed"):
        _require(type(report[field]) is bool, field)
    for phase in ("before", "after"):
        score = report["score"][phase]
        _require(type(score) is int and 0 <= score <= 100, "score")
        _require(isinstance(report["risk_level"][phase], str), "risk_level")
        analysis = report["analysis"][phase]
        _require(type(analysis["complete"]) is bool and type(analysis["paths_truncated"]) is bool
                 and type(analysis["path_work"]) is int, "analysis")
    for field in ("new_findings", "coverage_diagnostics", "new_public_ingress"):
        _require(isinstance(report[field], list), field)
    for item in report["new_findings"]:
        _require(all(isinstance(item[k], str) for k in ("kind", "resource", "severity", "title")),
                 "finding")
        for key in ("scope", "subject"):
            _require(item[key] is None or isinstance(item[key], str), key)
        _require(_strings(item["parties"]) and _strings(item["grants"]), "parties or grants")
        _require(item["id"] == finding_id(item), "finding id")
    for field in ("new_critical_path", "removed_critical_path"):
        labels, details = report[field + "s"], report[field + "_details"]
        _require(isinstance(labels, list) and isinstance(details, list)
                 and len(labels) == len(details), field)
        for display, item in zip(labels, details):
            nodes = item["nodes"]
            _require(_strings(display) and _strings(nodes) and nodes and len(display) == len(nodes),
                     "path nodes")
            _require(item["id"] == path_id(nodes), "path id")
    for gap in report["coverage_diagnostics"]:
        _require(gap["phase"] in ("before", "after") and all(
            isinstance(gap[k], str) for k in ("code", "resource", "attribute", "message", "severity", "source_file"))
            and type(gap["blocks_analysis"]) is bool and type(gap["inherited"]) is bool,
            "coverage diagnostic")


def _read(path: Path) -> dict:
    try:
        report = json.loads(read_bounded(path))
        _validate(report)
        return report
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        raise ValueError(f"{path}: invalid {NAME} JSON report ({exc})") from exc


def _changes(old: list, new: list, key: Callable) -> dict:
    remaining = Counter(map(key, old))
    added, kept = [], []
    for item in new:
        identity = key(item)
        if remaining[identity]:
            remaining[identity] -= 1
            kept.append(item)
        else:
            added.append(item)
    resolved = []
    for item in old:
        identity = key(item)
        if remaining[identity]:
            remaining[identity] -= 1
            resolved.append(item)
    return {"new": added, "resolved": resolved, "still_present": kept}


def compare(old: dict, new: dict) -> dict:
    result: dict = {
        phase: {"decision": r["decision"], "score": r["score"]["after"]}
        for phase, r in (("before", old), ("after", new))
    }
    for name, field in (("findings", "new_findings"), ("critical_paths", "new_critical_path_details")):
        result[name] = _changes(old[field], new[field], lambda item: item["id"])
    gaps = _changes(old["coverage_diagnostics"], new["coverage_diagnostics"],
                    lambda g: (g["phase"], g["code"], g["resource"], g["attribute"]))
    del gaps["still_present"]
    result["coverage_gaps"] = gaps
    if any(not r["analysis_complete"] or not r["change_analysis_complete"]
           or any(not r["analysis"][phase]["complete"] for phase in ("before", "after"))
           for r in (old, new)):
        result["warning"] = 'Incomplete analysis. "resolved" may only mean "no longer visible".'
    return result


def _text(result: dict) -> str:
    lines = []
    for phase in ("before", "after"):
        r = result[phase]
        lines.append(f'{phase} report: "{r["decision"]}", score {r["score"]}')
    if "warning" in result:
        lines.append(result["warning"])
    for section in ("findings", "critical_paths", "coverage_gaps"):
        for status, items in result[section].items():
            lines.append(f"{status} {section} ({len(items)})".replace("_", " "))
            for item in items:
                if section == "critical_paths":
                    label = " -> ".join(item["nodes"])
                elif section == "findings":
                    label = item["title"]
                else:
                    label = " ".join(item[k] for k in ("phase", "code", "resource", "attribute", "message"))
                lines.append(f"  {item.get('id', '')} {label}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    try:
        result = compare(_read(args.old), _read(args.new))
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(json.dumps(result) if args.format == "json" else _text(result))
    return int(bool(result["findings"]["new"] or result["critical_paths"]["new"]))


if __name__ == "__main__":
    sys.exit(main())
