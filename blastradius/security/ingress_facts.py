"""Public ingress as facts: which public addresses a security group lets in, per port.

The attack graph and the score only know very wide rules (`broad_public_ranges`).
These facts list every public range, so the gate can apply the limits in the
policy file. They never change the graph or the score.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Iterable, Literal, Mapping

from blastradius.parser.ingress_rules import RULE_SOURCE
from blastradius.parser.models import Diagnostic
from blastradius.parser.values import (
    Intervals, as_list, interval_cidrs, interval_size, merge_intervals, public_intervals, subtract_intervals,
)
from blastradius.security.rules import ADMIN_PORTS

INGRESS_FACT_LIMIT = "INGRESS_FACT_LIMIT"
MAX_GROUP_RULES = 200      # rules read per security group
MAX_FACTS = 5000           # facts per configuration
FAMILIES: tuple[Literal["ipv4", "ipv6"], ...] = ("ipv4", "ipv6")
_PROTOCOLS = {"-1": "all", "all": "all", "6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}
_ALL_PORTS = (0, 65535)
WHOLE = {"ipv4": "0.0.0.0/0", "ipv6": "::/0"}
_EVERYWHERE = {family: public_intervals([cidr], family) for family, cidr in WHOLE.items()}


@dataclass(frozen=True)
class PublicIngressFact:
    group: str
    family: Literal["ipv4", "ipv6"]
    protocol: str
    from_port: int
    to_port: int
    ranges: tuple[str, ...]    # merged public ranges
    addresses: int             # public addresses only
    admin_port: bool
    reaches_sensitive: bool    # the group can reach a sensitive node in the graph
    sources: tuple[str, ...]
    intervals: Intervals = field(default=(), compare=False, repr=False)

    @property
    def ports(self) -> str:
        if self.protocol == "all":
            return "all protocols and ports"
        if self.protocol not in ("tcp", "udp"):
            return f"protocol {self.protocol}"
        if self.from_port == self.to_port:
            named = ADMIN_PORTS.get(self.from_port)
            return f"port {self.from_port}/{self.protocol}" + (f" ({named})" if named else "")
        return f"ports {self.from_port}-{self.to_port}/{self.protocol}"


@dataclass(frozen=True)
class NewPublicIngress:
    """A fact of the changed side, with the public addresses the earlier side did not allow."""
    fact: PublicIngressFact
    new: Intervals

    @property
    def addresses(self) -> int:
        return interval_size(self.new)

    @property
    def ranges(self) -> tuple[str, ...]:
        return interval_cidrs(self.new, self.fact.family)

    @property
    def whole_internet(self) -> bool:
        """Every public address is new."""
        return self.new == _EVERYWHERE[self.fact.family]


@dataclass(frozen=True)
class _Rule:
    protocol: str
    low: int
    high: int
    public: Mapping[str, Intervals]
    source: str


def _rules(group: str, ingress: object) -> list[_Rule]:
    found = []
    for rule in as_list(ingress):
        if not isinstance(rule, dict):
            continue
        protocol = str(rule.get("protocol", "tcp")).lower()
        protocol = _PROTOCOLS.get(protocol, protocol)
        try:
            low = int(rule.get("from_port", 0) or 0)
            high = int(rule.get("to_port", low) or low)
        except (ValueError, TypeError, OverflowError):
            continue
        if protocol not in ("tcp", "udp"):
            low, high = _ALL_PORTS  # ICMP carries a type and code here, not ports; other protocols have none
        if low > high:
            continue
        cidrs = as_list(rule.get("cidr_blocks")) + as_list(rule.get("ipv6_cidr_blocks"))
        public: dict[str, Intervals] = {family: public_intervals(cidrs, family) for family in FAMILIES}
        if any(public.values()):
            found.append(_Rule(protocol, low, high, public, str(rule.get(RULE_SOURCE) or group)))
    return found


def _covering(rules: Iterable[_Rule], protocol: str) -> list[_Rule]:
    """Rules that apply to `protocol`: its own and the all-protocol rules."""
    return [r for r in rules if r.protocol in (protocol, "all")]


def _is_admin(protocol: str, low: int, high: int) -> bool:
    return protocol == "all" or (protocol in ("tcp", "udp") and any(low <= port <= high for port in ADMIN_PORTS))


def _group_facts(group: str, rules: list[_Rule], reaches: bool) -> list[PublicIngressFact]:
    facts = []
    for family in FAMILIES:
        for protocol in sorted({r.protocol for r in rules}):
            applicable = [r for r in _covering(rules, protocol) if r.public[family]]
            if not any(r.protocol == protocol for r in applicable):
                continue
            # Port intervals in which the same set of rules applies.
            edges = sorted({edge for r in applicable for edge in (r.low, r.high + 1)})
            for low, after in zip(edges, edges[1:]):
                high = after - 1
                inside = [r for r in applicable if r.low <= low and r.high >= high]
                if not inside:
                    continue
                opened = merge_intervals(span for r in inside for span in r.public[family])
                facts.append(PublicIngressFact(
                    group=group, family=family, protocol=protocol, from_port=low, to_port=high,
                    ranges=interval_cidrs(opened, family), addresses=interval_size(opened),
                    admin_port=_is_admin(protocol, low, high), reaches_sensitive=reaches,
                    sources=tuple(sorted({r.source for r in inside})), intervals=opened))
    return facts


def public_ingress_facts(groups: Mapping[str, object], reaches_sensitive: Iterable[str] = ()
                         ) -> tuple[list[PublicIngressFact], list[Diagnostic]]:
    """Facts for `{group address: ingress rules}`, and a blocking note when the work limit is reached."""
    reaching = set(reaches_sensitive)
    facts: list[PublicIngressFact] = []
    notes: list[Diagnostic] = []
    for group in sorted(groups):
        rules = _rules(group, groups[group])
        if len(rules) > MAX_GROUP_RULES or len(facts) >= MAX_FACTS:
            notes.append(Diagnostic(
                INGRESS_FACT_LIMIT, "Too many public ingress rules to list every public range; review them by hand.",
                resource=group, attribute="ingress", blocks_analysis=True))
            continue
        facts.extend(_group_facts(group, rules, group in reaching))
    return facts, notes


def _opened(rules: list[_Rule], family: str, protocol: str, port: int) -> Intervals:
    return merge_intervals(
        span for r in _covering(rules, protocol) if r.low <= port <= r.high for span in r.public[family])


def new_public_ingress(before: Mapping[str, object], after: Iterable[PublicIngressFact],
                       renamed: Mapping[str, str] | None = None,
                       unreaching: Iterable[str] = ()) -> list[NewPublicIngress]:
    """Facts that let in public addresses the `before` groups did not, compared port by port.

    `renamed` maps an old group address to its new one (`moved` blocks). `unreaching`
    names the `before` groups that could not reach sensitive data: when such a group
    can reach it now, every address of its facts is new for that data.
    """
    apart = set(unreaching)
    was = {new: old for old, new in (renamed or {}).items()}
    parsed: dict[str, list[_Rule]] = {}
    found = []
    for fact in after:
        old = was.get(fact.group, fact.group)
        if fact.reaches_sensitive and old in apart:
            found.append(NewPublicIngress(fact, fact.intervals))
            continue
        if old not in parsed:
            parsed[old] = _rules(old, before.get(old))  # all of them: a rule left out would look new
        rules = _covering(parsed[old], fact.protocol)
        # The earlier side can split this port interval differently: compare each part on its own.
        starts = sorted({fact.from_port, *(edge for r in rules for edge in (r.low, r.high + 1)
                                           if fact.from_port < edge <= fact.to_port)})
        parts: list[tuple[int, int, Intervals]] = []
        for low, high in zip(starts, [edge - 1 for edge in starts[1:]] + [fact.to_port]):
            new = subtract_intervals(fact.intervals, _opened(parsed[old], fact.family, fact.protocol, low))
            if parts and parts[-1][2] == new and parts[-1][1] == low - 1:
                parts[-1] = (parts[-1][0], high, new)
            else:
                parts.append((low, high, new))
        for low, high, new in parts:
            if new:
                part = fact if (low, high) == (fact.from_port, fact.to_port) else replace(
                    fact, from_port=low, to_port=high, admin_port=_is_admin(fact.protocol, low, high))
                found.append(NewPublicIngress(part, new))
    return found
