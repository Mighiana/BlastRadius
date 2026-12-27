"""Merge/deployment gate decision.

BlastRadius is meant to sit in front of a pull request, so the analysis has to
end in an unambiguous answer: can this change be merged?

The rules are deliberately simple, ordered, and fully explainable - every
decision is accompanied by the four counts that produced it.

    BLOCK CHANGE    a new critical path (internet -> sensitive data) appeared,
                    or a sensitive resource became internet-reachable,
                    or a database was opened to the internet
    REVIEW REQUIRED no new critical path, but the change increased exposure
                    (new internet-reachable resources, new non-critical paths,
                    or a lower security score)
    SAFE TO MERGE   the change added no new exposure (it may have removed some)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, List, Optional

from blastradius.brand import NAME
from blastradius.parser.file_names import is_document
from blastradius.parser.local_modules import NOT_READ, modules_not_read
from blastradius.parser.models import Diagnostic, Risk, NodeType, TerraformResource
from blastradius.parser.other_files import LOCK
from blastradius.graph.places import summary as places_summary
from blastradius.policy import Policy
from blastradius.security.exposures import (
    WEAKER_PROTECTION,
    PARTY_KINDS, PUBLIC_ADMIN_PORT, PUBLIC_DATABASE, PUBLIC_KMS_POLICY, PUBLIC_ROLE_TRUST,
    PUBLIC_S3_POLICY, PUBLIC_SECRET_POLICY, ExposureFinding,
)
from blastradius.parser.values import cidr_intervals, interval_size, subtract_intervals
from blastradius.security.ingress_facts import WHOLE, NewPublicIngress
from blastradius.security.permissions import ACTIONS_NOT_MODELED
from blastradius.security.rules import public_ingress_findings

if TYPE_CHECKING:  # pragma: no cover
    from blastradius.graph.diff_engine import GraphDiff


class Decision(str, Enum):
    BLOCK = "BLOCK CHANGE"
    REVIEW = "REVIEW REQUIRED"
    SAFE = "SAFE TO MERGE"

    @property
    def icon(self) -> str:
        return {"BLOCK CHANGE": "\U0001f6ab", "REVIEW REQUIRED": "\u26a0", "SAFE TO MERGE": "\u2705"}[
            self.value
        ]

    @property
    def color(self) -> str:
        return {
            "BLOCK CHANGE": "#ef4444",
            "REVIEW REQUIRED": "#f59e0b",
            "SAFE TO MERGE": "#10b981",
        }[self.value]

    @property
    def passed(self) -> bool:
        """True when the change does not introduce a critical regression."""
        return self is not Decision.BLOCK

    @property
    def exit_code(self) -> int:
        """Process exit code for CI use: 1 only for a blocking regression."""
        return 1 if self is Decision.BLOCK else 0


@dataclass
class DecisionReason:
    """One explainable input to the decision."""

    label: str
    detail: str
    severity: Risk = Risk.NONE
    delta: int = 0

    @property
    def is_negative(self) -> bool:
        return self.delta > 0 and self.severity.rank >= Risk.MEDIUM.rank


@dataclass
class DeploymentDecision:
    decision: Decision
    headline: str
    reasons: List[DecisionReason] = field(default_factory=list)
    # Policy-specific notes (threshold breaches, gates that were disabled).
    # Kept separate from `reasons` so the four core counts are always the same.
    policy_notes: List[str] = field(default_factory=list)
    policy: Optional["Policy"] = None
    # The services outside AWS that the policy sends elsewhere, when the answer is SAFE only because of that.
    reviewed_elsewhere: List[str] = field(default_factory=list)

    @property
    def icon(self) -> str:
        return self.decision.icon

    @property
    def color(self) -> str:
        return self.decision.color

    @property
    def passed(self) -> bool:
        return self.decision.passed

    @property
    def exit_code(self) -> int:
        return self.decision.exit_code

    @property
    def blocking_reasons(self) -> List[DecisionReason]:
        return [r for r in self.reasons if r.delta > 0 and r.severity is Risk.CRITICAL]


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" + ("" if count == 1 else "s")


def _newly_reachable(diff: "GraphDiff") -> List[str]:
    if diff.newly_exposed:
        return [f"{_some(sorted(diff.newly_exposed))} can now be reached from the internet"]
    return [f"{_plural(len(diff.new_attack_paths), 'new attack path')} found"] if diff.new_attack_paths else []


def _what_got_worse(diff: "GraphDiff") -> str:
    """The facts behind a review that no single finding names."""
    facts = _newly_reachable(diff)
    before = {str(row["finding"]): row["count"] for row in diff.before.score_breakdown}
    worse = [str(row["finding"]) for row in diff.after.score_breakdown
             if int(str(row["count"])) > int(str(before.get(str(row["finding"]), 0)))]
    if not facts and worse:
        facts.append(f"New in this change: {'; '.join(worse)}")
    return (". ".join(facts) or "The security score is lower than before") + ". Review this before merging."


def _score_reason(delta: int) -> DecisionReason:
    if delta < 0:
        return DecisionReason(
            label="Security score delta",
            detail=f"Score dropped by {abs(delta)} points",
            severity=Risk.MEDIUM,
            delta=abs(delta),
        )
    if delta > 0:
        return DecisionReason(
            label="Security score delta",
            detail=f"Score improved by {delta} points",
            severity=Risk.NONE,
        )
    return DecisionReason(label="Security score delta", detail="Score unchanged", severity=Risk.NONE)


def named_findings(diff: "GraphDiff") -> List[ExposureFinding]:
    """New exposures to name separately, without repeating a critical path's entry point."""
    explained = {edge.terraform_resource for path in diff.new_critical_paths for edge in path.edges}
    return [f for f in diff.new_findings if f.resource not in explained or f.kind == WEAKER_PROTECTION]


def _join_titles(findings: List[ExposureFinding], limit: int = 3) -> str:
    text = "; ".join(f.title for f in findings[:limit])
    extra = len(findings) - limit
    return text + (f"; and {extra} more" if extra > 0 else "")


def _limits(policy: Policy, family: str) -> tuple[int, Optional[int]]:
    """How many new public addresses block, and how many need review (None: review is off)."""
    width = 32 if family == "ipv4" else 128
    block = getattr(policy, f"block_public_{family}_prefix")
    review = getattr(policy, f"review_public_{family}_prefix")
    return 2 ** (width - block), None if review is None else 2 ** (width - review)


def ingress_outcome(item: NewPublicIngress, policy: Policy) -> Decision:
    """What the policy says about one new public range (specification 3.2)."""
    fact = item.fact
    block_at, review_at = _limits(policy, fact.family)
    if item.addresses >= block_at:
        if fact.reaches_sensitive and policy.block_new_sensitive_exposure:
            return Decision.BLOCK
        if fact.admin_port:
            return Decision.BLOCK if policy.block_public_admin_ports else Decision.REVIEW
    if review_at is not None and (fact.admin_port or fact.reaches_sensitive):
        # Trusted ranges are taken out of the review count only, never the block count.
        untrusted = subtract_intervals(item.new, cidr_intervals(policy.trusted_cidrs, fact.family))
        if interval_size(untrusted) >= review_at:
            return Decision.REVIEW
    return Decision.SAFE


def describe_ingress(item: NewPublicIngress) -> str:
    if item.whole_internet:
        return f"{item.fact.group} opens {item.fact.ports} to the whole internet ({WHOLE[item.fact.family]})"
    ranges = ", ".join(r for r in item.ranges if r != "more") + (" and more" if "more" in item.ranges else "")
    return f"{item.fact.group} opens {item.fact.ports} to {item.addresses:,} new public addresses ({ranges})"


def ingress_payloads(diff: "GraphDiff", policy: Optional[Policy] = None) -> list[dict]:
    """New public ingress for JSON output, with what the policy made of each range."""
    policy = policy or Policy()
    return [{
        "group": item.fact.group, "family": item.fact.family, "protocol": item.fact.protocol,
        "from_port": item.fact.from_port, "to_port": item.fact.to_port,
        "ranges": list(item.fact.ranges), "addresses": item.fact.addresses,
        "new_ranges": list(item.ranges), "new_addresses": item.addresses,
        "admin_port": item.fact.admin_port, "reaches_sensitive": item.fact.reaches_sensitive,
        "sources": list(item.fact.sources),
        "outcome": {Decision.BLOCK: "block", Decision.REVIEW: "review"}.get(ingress_outcome(item, policy), "note"),
        "summary": describe_ingress(item),
    } for item in diff.new_ingress_facts]


def _some(texts: list[str]) -> str:
    return "; ".join(texts[:3]) + (f"; and {len(texts) - 3} more" if len(texts) > 3 else "")


INHERITED_HEADLINE = "Nothing in your change needs a review. Parts that were already there were not checked"
LIMITS_NOTE = "Network limits in effect: "
INHERITED_NOTE = "Already there and not checked:"
STRICT_NOTE = "The policy sets strict_coverage, so this still needs review."


def _inherited_names(diff: GraphDiff) -> str:
    """`: a, b and 3 more.`, or a full stop when nothing has a name."""
    modules = modules_not_read(diff.inherited_diagnostics)
    names = [d.resource or d.message.rsplit(": ", 1)[-1].rstrip(".") for d in diff.inherited_diagnostics if d.code != NOT_READ]
    parts = list(dict.fromkeys(name for name in [*names, *modules] if " " not in name))   # a sentence is no name
    if len(modules) < sum(d.code == NOT_READ for d in diff.inherited_diagnostics):
        parts.append("other modules" if modules else "modules")
    shown = ", ".join(parts[:4]) + (f" and {len(parts) - 4} more" if len(parts) > 4 else "")
    return f": {shown}." if shown else "."


def _inherited_parts(gaps: list[Diagnostic]) -> str:
    parts = list(dict.fromkeys(
        (d.resource or d.message.rsplit(": ", 1)[-1] if d.code != "UNEXPANDED_MODULE" else "module calls")
        + f" [{d.code}]" for d in gaps))
    return ", ".join(parts[:10]) + (f" and {len(parts) - 10} more." if len(parts) > 10 else ".")


def _rest_of_the_change(diff: GraphDiff) -> str:
    """The other edits follow the list of harmless edits. A gap that belongs to no resource can concern any of them."""
    before = set(diff.before.diagnostics)
    unplaced = any(d.blocks_analysis and not d.inherited and not d.resource and d not in before
                   and d.code not in ("UNSUPPORTED_RESOURCE", "UNEXPANDED_MODULE") for d in diff.after.diagnostics)
    beside = [path for path in diff.files_not_read if path not in {place.address for place in diff.places}
              and not path.endswith((".tf", LOCK)) and not is_document(path, "100644")]
    if beside:
        shown = ", ".join(beside[:3]) + (f" and {len(beside) - 3} more" if len(beside) > 3 else "")
        return f" The code may also use a changed file that was not read: {shown}."
    if unplaced:
        return " More is listed below."
    # A program or a file name from a variable could also use a document, a lock file or code of another folder.
    return f" The other edits {'in the files that were read' if diff.files_not_read else 'in this change'} need no review."


def decide(diff: "GraphDiff", policy: Optional[Policy] = None) -> DeploymentDecision:
    """Turn a graph diff into a merge decision plus its justification."""
    new_critical = len(diff.new_critical_paths)
    new_sensitive = len(diff.newly_reachable_sensitive)
    new_exposed = len(diff.newly_exposed)
    new_paths = len(diff.new_attack_paths)

    reasons = [
        DecisionReason(
            label="New critical attack paths",
            detail=(
                f"{_plural(new_critical, 'new path')} from the internet to data marked sensitive"
                if new_critical
                else "The bucket below was marked sensitive before this change, so it counts as sensitive"
                if new_sensitive
                else "No new internet-to-sensitive-data path"
            ),
            severity=Risk.CRITICAL if new_critical else Risk.NONE,
            delta=new_critical,
        ),
        DecisionReason(
            label="Newly reachable sensitive resources",
            detail=(
                ", ".join(diff.newly_reachable_sensitive)
                if new_sensitive
                else "No sensitive resource became reachable"
            ),
            severity=Risk.CRITICAL if new_sensitive else Risk.NONE,
            delta=new_sensitive,
        ),
        DecisionReason(
            label="Newly internet-reachable resources",
            detail=(
                ", ".join(diff.newly_exposed)
                if new_exposed
                else "No resource became internet-reachable"
            ),
            severity=Risk.HIGH if new_exposed else Risk.NONE,
            delta=new_exposed,
        ),
        _score_reason(diff.score_delta),
    ]
    findings = named_findings(diff)
    reasons.extend(
        DecisionReason(label=f.title, detail=f"{f.detail} Fix: {f.fix}", severity=f.severity, delta=1)
        for f in findings
    )

    policy = policy or Policy()
    notes = list(policy.warnings)
    # Parties the policy lists as trusted: the finding stays, only the gate changes.
    trusted = {*policy.own_accounts, *policy.trusted_accounts, *policy.trusted_organizations}
    accepted = [f for f in findings if f.kind in PARTY_KINDS and f.parties and set(f.parties) <= trusted]
    notes.extend(f"Trusted by policy, not gated: {f.title}" for f in accepted)
    findings = [f for f in findings if f not in accepted]
    violations = []
    if new_critical and policy.block_new_critical_paths:
        violations.append("New critical attack paths are prohibited")
    if new_sensitive and policy.block_new_sensitive_exposure:
        violations.append("New sensitive resource exposure is prohibited")
    critical = [f for f in diff.new_findings if f.severity is Risk.CRITICAL]
    open_databases = bool(critical)
    if critical and policy.block_new_sensitive_exposure:
        if any(f.kind == PUBLIC_DATABASE for f in critical):
            violations.append("Opening a database to the internet is prohibited")
        if any(f.kind == PUBLIC_ROLE_TRUST for f in critical):
            violations.append("Letting anyone assume an IAM role is prohibited")
        if any(f.kind == PUBLIC_KMS_POLICY for f in critical):
            violations.append("Opening a KMS key to anyone is prohibited")
        if any(f.kind == PUBLIC_SECRET_POLICY for f in critical):
            violations.append("Opening a Secrets Manager secret to anyone is prohibited")
        if any(f.kind == PUBLIC_S3_POLICY for f in critical):
            violations.append("Letting anyone change or list a bucket marked sensitive is prohibited")
        if any(f.kind not in (PUBLIC_DATABASE, PUBLIC_ROLE_TRUST, PUBLIC_KMS_POLICY, PUBLIC_SECRET_POLICY,
                              PUBLIC_S3_POLICY) for f in critical):
            violations.append("New critical exposure is prohibited")

    blocked_ranges, review_ranges, small_ranges = [], [], []
    for item in diff.new_ingress_facts:
        outcome = ingress_outcome(item, policy)
        text = describe_ingress(item)
        if outcome is Decision.BLOCK:
            blocked_ranges.append(text)
        elif outcome is Decision.REVIEW:
            review_ranges.append(text)
        else:
            small_ranges.append(text)
    if blocked_ranges:
        violations.append("New public ingress at or above the block limit is prohibited: " + _some(blocked_ranges))
    if review_ranges:
        notes.append("New public ingress at or above the review limit: " + _some(review_ranges))
    if small_ranges:
        notes.append("New public access that the policy allows, for information: " + _some(small_ranges))
    if diff.new_ingress_facts:
        limits = policy.network_limits()
        notes.append(LIMITS_NOTE + "; ".join(
            f"{name} block /{limits[f'block_public_{family}_prefix']}, review "
            + ("off" if limits[f"review_public_{family}_prefix"] is None else f"/{limits[f'review_public_{family}_prefix']}")
            for family, name in (("ipv4", "IPv4"), ("ipv6", "IPv6")))
            + f"; {len(policy.trusted_cidrs)} trusted range(s)")

    def ingress_facts(result):
        facts = set()
        for _, data in result.graph.nodes(data=True):
            node = data["node"]
            if node.type != NodeType.SECURITY_GROUP:
                continue
            resource = TerraformResource("aws_security_group", node.id, node.attributes)
            for finding in public_ingress_findings(resource):
                facts.add((node.id, finding.cidr, finding.from_port, finding.to_port,
                           finding.protocol, finding.is_admin_port))
        return facts

    new_ingress = ingress_facts(diff.after) - ingress_facts(diff.before)
    if policy.block_public_admin_ports and (
        any(fact[-1] for fact in new_ingress) or any(f.kind == PUBLIC_ADMIN_PORT for f in diff.new_findings)
    ):
        violations.append("New public administrative ingress (SSH/RDP/all ports) is prohibited")
    if not policy.allow_public_https and any(
        fact[2:5] in ((443, 443, "tcp"), (443, 443, "6")) for fact in new_ingress
    ):
        violations.append("New public HTTPS ingress is prohibited by policy")
    if policy.minimum_security_score is not None and diff.after.score < policy.minimum_security_score:
        violations.append(
            f"Security score {diff.after.score} is below minimum {policy.minimum_security_score}"
        )
    if new_critical and not policy.block_new_critical_paths:
        notes.append("Critical-path blocking disabled by explicit policy; findings remain visible")
    if (new_sensitive or open_databases) and not policy.block_new_sensitive_exposure:
        notes.append("Sensitive-exposure blocking disabled by explicit policy; findings remain visible")
    notes.extend(violations)
    covered = diff.complete or (diff.change_complete and not policy.strict_coverage)
    inherited = None
    if (not covered and bool(policy.reviewed_elsewhere) and not policy.strict_coverage
            and not (violations or findings or diff.new_findings or review_ranges or new_paths
                     or new_sensitive or new_exposed or diff.score_delta < 0 or diff.nothing_to_analyze)):
        inherited = diff.inherited_after_delegation(policy.reviewed_elsewhere)
    delegated = inherited is not None
    elsewhere: List[str] = []
    if delegated:
        elsewhere = sorted({p.provider for p in diff.places})
        services = ", ".join(elsewhere)
        notes.append(f"Policy reviewed_elsewhere.services assigns review of {services} elsewhere."
                     + (" " + INHERITED_NOTE + " " + _inherited_parts(inherited) if inherited else ""))
    elif diff.inherited_only:
        notes.append(INHERITED_NOTE + " " + _inherited_parts(diff.inherited_diagnostics) + (
            " " + STRICT_NOTE if policy.strict_coverage else ""))
    elif not diff.complete:
        notes.append("Some parts were not checked; review them before merging.")

    named = _join_titles(findings)
    if violations:
        decision = Decision.BLOCK
        headline = (
            "This change opens a new path from the public internet to data marked sensitive."
            if new_critical or new_sensitive else (f"{named}. " if named else "") + "; ".join(violations) + "."
        )
    elif diff.nothing_to_analyze and not findings:
        decision = Decision.REVIEW
        headline = ("Nothing to analyze: neither side contains a Terraform resource or module call. "
                    "Check that the right files were supplied.")
    elif delegated:
        decision = Decision.SAFE
        parts = ", ".join(p.address for p in diff.places[:3])
        if len(diff.places) > 3:
            parts += f" and {len(diff.places) - 3} more"
        headline = (f"{NAME} found no AWS change requiring review within its coverage. "
                    f"The policy says {services} changes are reviewed elsewhere ({parts}).")
    elif not covered:
        decision = Decision.REVIEW
        named = named or "; ".join(_newly_reachable(diff)) or _some(
            [describe_ingress(i) for i in diff.new_ingress_facts if (i.fact.from_port, i.fact.to_port) not in ((80, 80), (443, 443))])
        headline = (
            f"{named}. " + (places_summary(diff.places) if diff.places else
                             "Other parts could not be fully analyzed; manual review is required.") if named
            else "Your policy asks for a review, because parts that were already there were not checked" + _inherited_names(diff)
            if diff.inherited_only
            else places_summary(diff.places) + _rest_of_the_change(diff) if diff.places
            else "Parts of this change could not be checked automatically. Review the items below."
        )
    elif findings:
        decision = Decision.REVIEW
        headline = f"{named}. Review this before merging."
    elif review_ranges:
        decision = Decision.REVIEW
        headline = f"New public ingress: {_some(review_ranges)}. Review this before merging."
    elif new_paths or new_sensitive or new_exposed or diff.score_delta < 0:
        decision = Decision.REVIEW
        headline = _what_got_worse(diff)
    else:
        decision = Decision.SAFE
        headline = "This change introduces no new internet-reachable resources or attack paths."
        if diff.removed_critical_paths:
            headline = (
                f"{_plural(len(diff.removed_critical_paths), 'critical attack path')} removed and "
                "no new exposure introduced."
            )
        if diff.inherited_only:
            headline = INHERITED_HEADLINE + _inherited_names(diff)
            if any(d.code == "PROGRAM_NOT_CHECKED" for d in diff.after.diagnostics):
                headline += " What the new program does is not checked."
            if any(d.code == "MODULE_VERSION_NOT_FIXED" for d in diff.after.diagnostics):
                headline += " A module without an exact version can change by itself."
        known = {(d.resource, d.message) for d in diff.before.diagnostics if d.code == ACTIONS_NOT_MODELED}
        unjudged = [d for d in diff.after.diagnostics
                    if d.code == ACTIONS_NOT_MODELED and (d.resource, d.message) not in known]
        if unjudged:
            headline += " Some new permissions were not judged; see the notes."
            notes.extend(f"{d.resource}: {d.message}" for d in unjudged)

    return DeploymentDecision(
        decision=decision, headline=headline, reasons=reasons, policy=policy, policy_notes=notes,
        reviewed_elsewhere=elsewhere if decision is Decision.SAFE else [],
    )
