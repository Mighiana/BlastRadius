"""Explain a CLI result using only its recorded fields."""

import argparse
import json
import sys
import unicodedata
from pathlib import Path
from typing import Any, NoReturn, NotRequired, TypedDict

from blastradius.brand import NAME
from blastradius.security.decision import Decision


class Statement(TypedDict):
    kind: str
    sentence: str
    pointers: list[str]
    role: str
    finding: NotRequired[int]


_FINDINGS = {
    "public_role_trust": ("The role has a public trust rule.", "Check who can use the role."),
    "external_role_trust": ("The role trusts an external account.", "Check the named account."),
    "restricted_role_trust": (
        "A condition limits who can use the role.",
        "Check the trust condition.",
    ),
    "public_admin_port": (
        "An administration port is open to the internet.",
        "Check which addresses need access to the port.",
    ),
    "public_database": (
        "A database is configured for public access.",
        "Check the database network settings.",
    ),
    "public_function": (
        "A function address does not require sign-in.",
        "Check whether the function should require sign-in.",
    ),
    "public_api_route": (
        "An API route does not require sign-in.",
        "Check whether the program behind the route checks who is calling.",
    ),
    "admin_permissions": (
        "The change grants administrator permissions.",
        "Check whether full administrator access is needed.",
    ),
    "identity_permissions": (
        "The change grants permissions that the analysis does not follow.",
        "Check each permission and who receives it.",
    ),
    "runs_command": (
        "Terraform runs a command or program that the analysis does not read.",
        "Read the command before you apply the change.",
    ),
    "bucket_guard_removed": (
        "A bucket lost settings that block public access.",
        "Check whether the public access block should stay.",
    ),
    "provider_target_changed": (
        "Terraform would use a different account, role or login.",
        "Check which account this configuration should change.",
    ),
    "server_tokens_optional": (
        "A server no longer requires session tokens for its login keys.",
        "Check why the protection was switched off.",
    ),
    "bucket_encryption_changed": (
        "The encryption key of a storage bucket changed.",
        "Check who controls the key that protects new objects.",
    ),
    "startup_script_changed": (
        "The script that a server runs at startup changed.",
        "Read the script before you apply the change.",
    ),
    "weaker_protection": (
        "A data-protection setting was weakened or removed.",
        "Confirm that this change is intended before merging.",
    ),
    "deny_removed": (
        "A rule that refused access was removed or changed.",
        "Check what the rule refused before the change.",
    ),
    "protected_resource_removed": (
        "A protected resource left the configuration.",
        "Check whether the removal was intended.",
    ),
    "sensitive_data_read": (
        "More access to data that is marked as sensitive.",
        "Check that this access is needed.",
    ),
    "sensitive_marker_removed": (
        "A bucket lost its sensitive data label.",
        "Check whether the label should be restored.",
    ),
    "all_resources_removed": (
        "The configuration no longer lists any managed resources or module calls.",
        "Check the directory and the intended removals.",
    ),
}
for service, subject in {
    "kms": "encryption key",
    "sns": "notification topic",
    "secret": "secret",
    "sqs": "message queue",
    "ecr": "container image repository",
    "s3": "storage bucket",
}.items():
    for audience, (description, check) in {
        "public": ("grants public access", "who needs access"),
        "open": ("allows some actions publicly", "which actions need public access"),
        "external": ("names an external account", "the named account"),
        "restricted": ("limits access through a condition", "the access condition"),
    }.items():
        _FINDINGS[f"{audience}_{service}_policy"] = (
            f"The {subject} policy {description}.",
            f"Check {check} in the {subject} policy.",
        )

_INPUTS = {
    "VARIABLE_VALUES_CAN_DIFFER": "Another file in this change can give the variables other values or choose the Terraform version.",
    "OPENTOFU_FILE": f"OpenTofu reads a file beside the Terraform files that {NAME} does not read.",
    "TERRAGRUNT_FILE": f"Terragrunt reads a file beside the Terraform files that {NAME} does not read.",
    "TERRAFORM_MAY_HAVE_MOVED": "Parts may have moved here from another folder, and what they lost on the way is not shown.",
    "PROVIDER_LOCK_CHANGED": "The provider lock file installs other provider versions.",
    "PROVIDER_SOURCE_CHANGED": "The provider lock file installs a new provider or one from another source, or could not be compared.",
    "ONLY_TF_FILES_READ": "Only the .tf files that you gave were read.",
    "SCRIPT_FILE_NOT_SEEN": "A startup script or a command reads a file that is not part of what you gave; if it changed, look at it yourself.",
    "VARIABLE_VALUES_TAKEN_AS_UNCHANGED": "Values of variables that are set outside the files were taken to be unchanged.",
    "PROGRAM_NOT_CHECKED": "A program has a new version or setting. What it does is not checked.",
    "MODULE_VERSION_NOT_FIXED": "Terraform may load a newer version of a module, with or without this change.",
    "INVALID_VARIABLE_FILE": "A variable file could not be read, so the values of variables are not known.",
    "VARIABLE_DEFAULT_ASSUMED": "The analysis assumed a variable value from a default or automatic variable file.",
    "UNKNOWN_PLAN_VALUE": "The plan leaves a setting’s value unknown.",
    "UNKNOWN_VALUE": "A setting has an unknown or missing value.",
    "UNRESOLVED_EXPRESSION": "The analysis could not determine a setting’s value.",
    "IAM_POLICY_EXPRESSION_UNRESOLVED": "The analysis could not determine the full access policy.",
}
SUMMARY_LIMIT = 8
_SEVERITIES = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
_FIX_ACTIONS = {
    "verified": "Review the checked patch before using it.",
    "partial": "Check what remains after the partial fix.",
    "unresolved": "Revise the proposed fix and check it again.",
}


def _clean(value: object, limit: int = 100) -> str:
    if not isinstance(value, str):
        return ""
    clean = "".join(
        c for c in value if not unicodedata.category(c).startswith("C") and c not in "\u2028\u2029"
    ).strip()
    return clean if len(clean) <= limit else clean[: limit - 1] + "…"


def _coverage_gaps(entries: list[Any], field: str, summary: bool) -> list[Statement]:
    gaps: dict[tuple[Any, Any], Statement] = {}
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        code = _clean(entry.get("code"))
        explanation = _INPUTS.get(code)
        if (
            not explanation
            and entry.get("blocks_analysis") is not True
            and code not in ("unsupported", "model_limitations")
        ):
            continue
        raw_resource = entry.get("resource") or entry.get("resource_type")
        raw_message = entry.get("message")
        resource = _clean(raw_resource)
        message = _clean(raw_message, 500)
        if not resource and not message and not explanation:
            continue
        subject = resource or "part of the configuration"
        reason = f" The report says “{message}”." if message else ""
        sentence = explanation or "Some settings were outside the analysis."
        key = (
            (explanation or "", "")
            if summary
            else ((explanation, raw_resource if resource else ""), raw_message if message else "")
        )
        if not summary:
            if explanation:
                sentence = explanation + (f" Resource: {resource}." if resource else "")
            elif code in ("unsupported", "model_limitations"):
                sentence = "The report notes a coverage limit."
            else:
                sentence = f"{NAME} could not analyze {subject}."
            sentence += reason
        elif code in ("model_limitations", "unsupported"):
            sentence = "The report lists limits on what the analysis covers."
        if key not in gaps:
            gaps[key] = Statement(
                kind="coverage",
                sentence=sentence,
                role="uncertain",
                pointers=[],
            )
        gaps[key]["pointers"].append(f"/{field}/{i}")

    shown = list(gaps.values())[:10]
    if len(gaps) > 10:
        shown.append(
            Statement(
                kind="coverage",
                sentence=f"This list omits {len(gaps) - 10} more coverage gaps.",
                pointers=[f"/{field}"],
                role="uncertain",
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


def _short(rows: list[Statement], findings: list[Any]) -> list[Statement]:
    """At most eight statements. The most serious ones come first and nothing is left out silently."""

    def severity(row: Statement) -> int:
        finding = findings[row["finding"]]
        return _SEVERITIES.get(_clean(finding.get("severity")).upper(), 0)

    head = rows[:3]
    routes = [row for row in rows if row["kind"] in ("new path", "removed path", "network")]
    fixes = [row for row in rows if row["kind"] == "fix"]
    gaps = [row for row in rows[3:] if row["kind"] == "coverage"]
    reasons = sorted(
        (row for row in rows if row["role"] != "action" and "finding" in row),
        key=severity,
        reverse=True,
    )
    distinct = list({row["sentence"]: row for row in reversed(reasons)}.values())[::-1]
    room = SUMMARY_LIMIT - len(head) - len(routes) - len(fixes) - len(gaps[:1])
    shown = distinct
    if len(distinct) > room or len(reasons) > len(distinct):
        total = Statement(
            kind="exposure",
            role="evidence",
            sentence=f"The report lists {len(reasons)} new findings in all.",
            pointers=["/new_findings"],
        )
        shown = [*distinct[: max(room - 1, 0)], total]
    result = [*head, *routes, *shown, *fixes, *gaps[:1]]
    # Advice about a finding is only useful next to the finding.
    named = {row["finding"] for row in shown if "finding" in row}
    others = [row for row in rows if row["kind"] == "policy" and row.get("finding") in named]
    others = [*gaps[1:], *others]
    others += [row for row in rows[3:] if "finding" not in row and row["kind"] in ("decision", "exposure")]
    return [*result, *others][:SUMMARY_LIMIT]


def explain(payload: dict[str, Any], style: str = "technical") -> list[Statement]:
    """Return statements in reading order, with JSON pointers into payload."""
    if style not in ("technical", "summary"):
        raise ValueError("Unknown explanation style")
    summary = style == "summary"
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

    def add(
        kind: str, sentence: str, *refs: str, role: str = "evidence", finding: int | None = None
    ) -> None:
        row = Statement(kind=kind, sentence=sentence, pointers=list(refs), role=role)
        if finding is not None:
            row["finding"] = finding
        result.append(row)

    if complete:
        add(
            "coverage",
            "The analysis finished within its documented coverage.",
            "/analysis_complete",
            role="result",
        )
    else:
        add("coverage", "The analysis is incomplete.", "/analysis_complete", role="uncertain")
    elsewhere = ", ".join(_clean(name, 40) for name in items("reviewed_elsewhere")[:20])
    if decision == Decision.SAFE:
        if elsewhere:
            add(
                "decision",
                f"SAFE TO MERGE does not cover the changes of {elsewhere} in this change: "
                "the policy says that they are reviewed elsewhere. Other parts were not analyzed.",
                "/decision",
                "/reviewed_elsewhere",
                role="result",
            )
        elif complete:
            add(
                "decision",
                "SAFE TO MERGE applies only within the documented coverage.",
                "/decision",
                "/analysis_complete",
                role="result",
            )
        else:
            add(
                "decision",
                "SAFE TO MERGE applies to this change only. Other parts were not analyzed.",
                "/decision",
                "/analysis_complete",
                role="result",
            )
    elif decision == Decision.REVIEW:
        add(
            "decision",
            "REVIEW REQUIRED means someone must check the change.",
            "/decision",
            role="result",
        )
    else:
        add("decision", "The decision is BLOCK CHANGE.", "/decision", role="result")

    findings = items("new_findings")
    fix = payload.get("fix")
    fix_ref = "/fix"
    remediation = payload.get("remediation")
    if fix is None and isinstance(remediation, dict):
        fix = remediation.get("verification")
        fix_ref = "/remediation/verification"
    status = fix.get("status") if isinstance(fix, dict) else None
    if not isinstance(status, str) or status not in _FIX_ACTIONS:
        status = None

    advice = {
        Decision.BLOCK: "Keep the change on hold and check the reported issues.",
        Decision.REVIEW: "Have a reviewer check the change.",
        Decision.SAFE: "Check any areas outside the analysis before merging.",
    }[decision]
    refs = ["/decision"]
    if status:
        advice += " " + _FIX_ACTIONS[status]
        refs.append(fix_ref + "/status")
    if summary or status or "new_findings" in payload:
        add("policy", advice, *refs, role="action")

    if status and isinstance(fix, dict):
        message = _clean(fix.get("summary"), 500)
        sentence = f"The reported fix status is {status}."
        if message:
            sentence += f" The report says “{message}”"
            if "SAFE" in message:
                sentence += " That decision covers only the checks performed on the patch."
        add("fix", sentence, fix_ref, role="result" if status == "verified" else "uncertain")

    field = "coverage_diagnostics" if "coverage_diagnostics" in payload else "diagnostics"
    diagnostics = items(field)
    gaps = _coverage_gaps(diagnostics, field, summary)
    if not any(isinstance(d, dict) and d.get("code") == "model_limitations" for d in diagnostics):
        for i, limit in enumerate(items("limitations")):
            if message := _clean(limit, 500):
                gaps.append(
                    Statement(
                        kind="coverage",
                        role="uncertain",
                        pointers=[f"/limitations/{i}"],
                        sentence="The report lists limits on what the analysis covers."
                        if summary
                        else f"The report notes a coverage limit: “{message}”",
                    )
                )
                if summary:
                    break
    result.extend(gaps[:1] if summary else gaps)

    for i, item in enumerate(findings):
        if not isinstance(item, dict):
            continue
        ref = f"/new_findings/{i}"
        known = _FINDINGS.get(_clean(item.get("kind")))
        title = _clean(item.get("title"), 500)
        detail = _clean(item.get("detail"), 500)
        if known:
            description, check = known
            add("exposure", description, ref + "/kind", role="reason", finding=i)
            if summary:
                add("policy", check, ref + "/kind", role="action", finding=i)
                continue
            resource = _clean(item.get("resource"))
            if resource and resource not in title:
                add("exposure", f"The finding names {resource}.", ref + "/resource", finding=i)
        if title or detail:
            add("exposure", " ".join(filter(None, (title, detail))), ref, finding=i)
        if known:
            add("policy", known[1], ref + "/kind", role="action", finding=i)
    if summary:
        result.extend(gaps[1:])

    score = payload.get("score")
    if isinstance(score, dict) and all(type(score.get(k)) is int for k in ("before", "after")):
        add(
            "decision",
            f"The score was {score['before']} before and {score['after']} after.",
            "/score/before",
            "/score/after",
            role="changed",
        )

    for field, kind, action in (
        ("new_critical_paths", "new path", "found a new"),
        ("removed_critical_paths", "removed path", "no longer finds this"),
    ):
        for i, path in enumerate(items(field)):
            if isinstance(path, dict):
                path = path.get("labels") or path.get("nodes")
            if isinstance(path, list) and len(path) >= 2:
                names = [_clean(node) for node in path]
                if all(names):
                    sentence = f"The analysis {action} critical route through {' → '.join(names)}."
                    if summary:
                        sentence = (
                            "The analysis found a new critical route."
                            if kind == "new path"
                            else "A previous critical route no longer appears in the analysis."
                        )
                    add(kind, sentence, f"/{field}/{i}", role="changed")
                    if summary:
                        break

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
        if summary:
            source = "the internet" if cidr in ("0.0.0.0/0", "::/0") else cidr
            add(
                "exposure",
                f"A rule allows connections from {source}{_ports(meta)}.",
                f"/edge_evidence/{i}",
            )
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
                if summary:
                    target = (
                        "a resource from the internet"
                        if field == "newly_exposed"
                        else "a sensitive resource"
                    )
                    add("exposure", f"The analysis now shows a route to {target}.", f"/{field}/{i}")
                    break
                add("exposure", sentence.format(name), f"/{field}/{i}")

    if summary:
        # The technical style quotes these openings from the policy notes below.
        named = {item.get("resource") for item in findings if isinstance(item, dict)}
        opened = [
            (i, _clean(item.get("summary"), 300)) for i, item in enumerate(items("new_public_ingress"))
            if isinstance(item, dict) and item.get("outcome") in ("block", "review")
            and item.get("group") not in named
        ]
        if opened:
            i, sentence = opened[0]
            more = f" The report lists {len(opened)} such openings." if len(opened) > 1 else ""
            add("network", f"{sentence}.{more}", f"/new_public_ingress/{i}")
        return _short(result, findings)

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
        self.exit(2, "Expected a result file or - and optional --format and --style.\n")


def main() -> int:
    parser = _Parser(description=__doc__)
    parser.add_argument("result", help="JSON file or - for stdin")
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    parser.add_argument("--style", choices=("technical", "summary"), default="technical")
    args = parser.parse_args()
    try:
        raw = sys.stdin.read() if args.result == "-" else Path(args.result).read_text("utf-8")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError
        statements = explain(payload, args.style)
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
