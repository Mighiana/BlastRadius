"""Explain a CLI result using only its recorded fields."""

import argparse
import json
import sys
import unicodedata
from pathlib import Path
from typing import Any, NoReturn, TypedDict

from blastradius.security.decision import Decision


class Statement(TypedDict):
    kind: str
    sentence: str
    pointers: list[str]


def _clean(value: object, limit: int = 100) -> str:
    if not isinstance(value, str):
        return ""
    clean = "".join(
        c for c in value if not unicodedata.category(c).startswith("C") and c not in "\u2028\u2029"
    ).strip()
    return clean if len(clean) <= limit else clean[: limit - 1] + "…"


def _coverage_gaps(entries: list[Any]) -> list[Statement]:
    gaps: dict[tuple[Any, Any], Statement] = {}
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict) or entry.get("blocks_analysis") is not True:
            continue
        raw_resource = entry.get("resource") or entry.get("resource_type")
        raw_message = entry.get("message")
        resource = _clean(raw_resource)
        message = _clean(raw_message, 500)
        if not resource and not message:
            continue
        subject = resource or "part of the configuration"
        reason = f" The report says “{message}”." if message else ""
        key = (raw_resource if resource else "", raw_message if message else "")
        if key not in gaps:
            gaps[key] = Statement(
                kind="coverage",
                sentence=f"BlastRadius could not analyze {subject}.{reason}",
                pointers=[],
            )
        gaps[key]["pointers"].append(f"/coverage_diagnostics/{i}")

    shown = list(gaps.values())[:10]
    if len(gaps) > 10:
        shown.append(
            Statement(
                kind="coverage",
                sentence=f"This list omits {len(gaps) - 10} more coverage gaps.",
                pointers=["/coverage_diagnostics"],
            )
        )
    return shown


def _ports(meta: dict[str, Any]) -> str:
    protocol = str(meta.get("protocol", "tcp")).lower()
    if protocol in ("-1", "all"):
        return " on all ports"
    # ICMP uses these fields for type and code.
    if protocol not in ("tcp", "udp", "6", "17"):
        return ""
    low, high = meta.get("from_port"), meta.get("to_port")
    if type(low) is not int or type(high) is not int or not 0 <= low <= high <= 65535:
        return ""
    if low == 0 and high == 65535:
        return " on all ports"
    if low == high:
        return f" on port {low}" if low else ""
    return f" on ports {low} to {high}"


def explain(payload: dict[str, Any]) -> list[Statement]:
    """Return statements in reading order, with JSON pointers into payload."""
    decision = Decision(payload["decision"])
    complete = payload["analysis_complete"]
    if not isinstance(complete, bool):
        raise ValueError("expected a boolean analysis_complete")
    result: list[Statement] = []

    def items(field: str) -> list[Any]:
        values = payload.get(field)
        if values is None:
            return []
        if not isinstance(values, list):
            raise ValueError(field)
        return values

    def add(kind: str, sentence: str, *refs: str) -> None:
        result.append(Statement(kind=kind, sentence=sentence, pointers=list(refs)))

    if complete:
        add(
            "coverage",
            "The analysis finished within its documented coverage.",
            "/analysis_complete",
        )
    else:
        add("coverage", "The analysis is incomplete.", "/analysis_complete")
    if decision == Decision.SAFE:
        if complete:
            add(
                "decision",
                "SAFE TO MERGE applies only within the documented coverage.",
                "/decision",
                "/analysis_complete",
            )
        else:
            add(
                "decision",
                "SAFE TO MERGE applies to this change only. Other parts were not analyzed.",
                "/decision",
                "/analysis_complete",
            )
    elif decision == Decision.REVIEW:
        add("decision", "REVIEW REQUIRED means someone must check the change.", "/decision")
    else:
        add("decision", "The decision is BLOCK CHANGE.", "/decision")

    result.extend(_coverage_gaps(items("coverage_diagnostics")))

    score = payload.get("score")
    if isinstance(score, dict) and all(type(score.get(k)) is int for k in ("before", "after")):
        add(
            "decision",
            f"The score was {score['before']} before and {score['after']} after.",
            "/score/before",
            "/score/after",
        )

    for field, kind, action in (
        ("new_critical_paths", "new path", "found a new"),
        ("removed_critical_paths", "removed path", "no longer finds this"),
    ):
        for i, path in enumerate(items(field)):
            if isinstance(path, list) and len(path) >= 2:
                names = [_clean(node) for node in path]
                if all(names):
                    add(
                        kind,
                        f"The analysis {action} critical route through {' → '.join(names)}.",
                        f"/{field}/{i}",
                    )

    for i, edge in enumerate(items("edge_evidence")):
        if not isinstance(edge, dict) or edge.get("relationship") != "INGRESS_ALLOWS":
            continue
        target = _clean(edge.get("target"))
        meta = edge.get("metadata")
        if not target or not isinstance(meta, dict):
            continue
        cidr = _clean(meta.get("cidr"))
        if not cidr:
            continue
        if cidr in ("0.0.0.0/0", "::/0"):
            cidr += " (any address on the internet)"
        ref = f"/edge_evidence/{i}"
        add(
            "exposure",
            f"{target} allows connections from {cidr}{_ports(meta)}.",
            ref + "/relationship",
            ref + "/target",
            *(
                ref + "/metadata/" + key
                for key in ("cidr", "protocol", "from_port", "to_port")
                if key in meta
            ),
        )

    for field, sentence in (
        ("newly_exposed", "The analysis now shows a route from the internet to {}."),
        ("newly_reachable_sensitive", "The analysis now shows a route to sensitive resource {}."),
    ):
        for i, value in enumerate(items(field)):
            name = _clean(value)
            if name:
                add("exposure", sentence.format(name), f"/{field}/{i}")

    for i, note in enumerate(items("policy_notes")):
        if cleaned := _clean(note, 500):
            add("policy", f"The policy report says “{cleaned}”.", f"/policy_notes/{i}")
    return result


def markdown(statements: list[Statement]) -> str:
    # Keep even bare URLs inside code spans. Input cannot close the span.
    escapes = str.maketrans({"`": "ˋ", "@": "＠", "<": "＜", ">": "＞"})
    return "\n".join(f"- `{s['sentence'].translate(escapes)}`" for s in statements)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.exit(2, "Expected a result file or - and optional --format text, markdown or json.\n")


def main() -> int:
    parser = _Parser(description=__doc__)
    parser.add_argument("result", help="JSON file or - for stdin")
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    args = parser.parse_args()
    try:
        raw = sys.stdin.read() if args.result == "-" else Path(args.result).read_text("utf-8")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError
        statements = explain(payload)
    except OSError as error:
        print(f"Cannot read result ({error.strerror}).", file=sys.stderr)
        return 2
    except (ValueError, KeyError, TypeError, RecursionError):
        print(
            "Expected a JSON result with a valid decision and analysis_complete flag.",
            file=sys.stderr,
        )
        return 2

    if args.format == "json":
        print(json.dumps(statements, indent=2))
    elif args.format == "markdown":
        print(markdown(statements))
    else:
        for statement in statements:
            print(statement["sentence"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
