"""Public ingress facts and the `network:` limits (accuracy specification, section 3)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blastradius.cli import json_payload
from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.terraform_parser import parse_directory
from blastradius.parser.values import (
    broad_public_ranges, interval_cidrs, interval_size, public_intervals, subtract_intervals,
)
from blastradius.policy import Policy, PolicyError, load_policy_data
from blastradius.sarif import build_sarif
from blastradius.security import ingress_facts
from blastradius.security.decision import Decision, decide
from blastradius.security.ingress_facts import public_ingress_facts
from blastradius.server.schemas import PolicyInput

SAFE = (Path(__file__).parent.parent / "examples" / "safe" / "main.tf").read_text(encoding="utf-8")
SSH_LINE = 'from_port   = 22\n    to_port     = 22\n    protocol    = "tcp"\n    cidr_blocks = ["10.0.0.0/24"]'
HTTPS_LINE = 'from_port   = 443\n    to_port     = 443\n    protocol    = "tcp"\n    cidr_blocks = ["10.0.0.0/24"]'
assert SSH_LINE in SAFE and HTTPS_LINE in SAFE


def rule(low: int, high: int, *cidrs: str, protocol: str = "tcp", v6: tuple[str, ...] = ()) -> str:
    extra = f"    ipv6_cidr_blocks = {json.dumps(list(v6))}\n" if v6 else ""
    return (f'  ingress {{\n    from_port = {low}\n    to_port = {high}\n    protocol = "{protocol}"\n'
            f'    cidr_blocks = {json.dumps(list(cidrs))}\n{extra}  }}\n')


def group(*rules: str, name: str = "g") -> str:
    """A security group nothing is attached to: it reaches no sensitive data."""
    return f'resource "aws_security_group" "{name}" {{\n  name = "{name}"\n{"".join(rules)}}}\n'


def web(ssh: tuple[str, ...] = ("10.0.0.0/24",), https: tuple[str, ...] = ("10.0.0.0/24",)) -> str:
    """The demo configuration, whose security group reaches customer data."""
    return (SAFE.replace(SSH_LINE, SSH_LINE.replace('["10.0.0.0/24"]', json.dumps(list(ssh))))
            .replace(HTTPS_LINE, HTTPS_LINE.replace('["10.0.0.0/24"]', json.dumps(list(https)))))


def _result(tmp_path, text: str, name: str):
    directory = tmp_path / name
    directory.mkdir(exist_ok=True)
    (directory / "main.tf").write_text(text, encoding="utf-8")
    return analyze(build_graph(parse_directory(directory)))


def _diff(tmp_path, before: str, after: str):
    return compare(_result(tmp_path, before, "before"), _result(tmp_path, after, "after"))


def policy(gate: dict | None = None, **network) -> Policy:
    return load_policy_data({"version": 1, "gate": gate or {}, "network": network})


def _facts(tmp_path, text: str):
    return {(f.family, f.protocol, f.from_port, f.to_port): f for f in _result(tmp_path, text, "facts").ingress_facts}


# --- address arithmetic
def test_public_addresses_leave_out_reserved_space():
    assert interval_size(public_intervals(["8.0.0.0/8"], "ipv4")) == 2 ** 24
    assert public_intervals(["10.0.0.0/8", "192.168.1.0/24", "100.64.0.0/10", "not a cidr", 7], "ipv4") == ()
    assert interval_size(public_intervals(["8.8.8.0/24", "8.8.8.128/25", "8.8.9.0/24"], "ipv4")) == 512
    assert interval_size(public_intervals(["::/0"], "ipv6")) == 2 ** 125
    assert public_intervals(["fd00::/8"], "ipv6") == ()
    assert interval_cidrs(public_intervals(["8.8.8.0/24", "8.8.9.0/24"], "ipv4"), "ipv4") == ("8.8.8.0/23",)
    assert interval_cidrs(public_intervals(["2001:db8::/32"], "ipv6"), "ipv6") == ("2001:db8::/32",)
    assert interval_cidrs(public_intervals(["0.0.0.0/0"], "ipv4"), "ipv4", limit=2)[-1] == "more"


def test_the_public_count_agrees_with_the_graph_threshold():
    for cidrs in (["8.0.0.0/8"], ["8.0.0.0/9"], ["0.0.0.0/1", "128.0.0.0/1"], ["10.0.0.0/7"], ["9.0.0.0/8", "10.0.0.0/8"]):
        assert bool(broad_public_ranges(cidrs)) == (interval_size(public_intervals(cidrs, "ipv4")) >= 2 ** 24)


def test_subtracting_ranges():
    assert subtract_intervals(((0, 10), (20, 30)), ((5, 22), (25, 26))) == ((0, 4), (23, 24), (27, 30))
    assert subtract_intervals(((0, 10),), ()) == ((0, 10),)
    assert subtract_intervals(((5, 6),), ((0, 10),)) == ()


# --- facts
def test_facts_are_split_by_port_and_merged_across_rules(tmp_path):
    facts = _facts(tmp_path, group(
        rule(22, 22, "8.8.8.0/24"), rule(0, 1024, "8.8.9.0/24"), rule(443, 443, "10.0.0.0/8"),
        rule(53, 53, "1.1.1.0/24", protocol="udp")))
    assert sorted(facts) == [("ipv4", "tcp", 0, 21), ("ipv4", "tcp", 22, 22), ("ipv4", "tcp", 23, 1024),
                             ("ipv4", "udp", 53, 53)]
    ssh = facts["ipv4", "tcp", 22, 22]
    assert (ssh.ranges, ssh.addresses, ssh.admin_port, ssh.reaches_sensitive) == (("8.8.8.0/23",), 512, True, False)
    assert ssh.sources == ("aws_security_group.g",)
    assert not facts["ipv4", "tcp", 0, 21].admin_port and facts["ipv4", "tcp", 0, 21].addresses == 256
    assert not facts["ipv4", "udp", 53, 53].admin_port


def test_all_protocol_rules_count_for_every_port(tmp_path):
    facts = _facts(tmp_path, group(rule(0, 0, "8.8.8.0/24", protocol="-1"), rule(3389, 3389, "8.8.9.0/24")))
    assert facts["ipv4", "all", 0, 65535].admin_port
    assert facts["ipv4", "tcp", 3389, 3389].addresses == 512


def test_ipv6_and_standalone_rules_are_facts(tmp_path):
    text = group(rule(22, 22, v6=("2001:db8::/32", "2600::/16"))) + (
        'resource "aws_security_group_rule" "extra" {\n  type = "ingress"\n  security_group_id = aws_security_group.g.id\n'
        '  from_port = 22\n  to_port = 22\n  protocol = "tcp"\n  cidr_blocks = ["8.8.8.0/24"]\n}\n')
    facts = _facts(tmp_path, text)
    assert facts["ipv6", "tcp", 22, 22].addresses == 2 ** 96 + 2 ** 112
    assert facts["ipv4", "tcp", 22, 22].sources == ("aws_security_group_rule.extra",)


def test_whether_a_group_reaches_sensitive_data(tmp_path):
    facts = _facts(tmp_path, web(https=("8.8.8.0/24",)) + group(rule(443, 443, "8.8.8.0/24")))
    reach = {f.group: f.reaches_sensitive for f in facts.values()} | {
        f.group: f.reaches_sensitive for f in _result(tmp_path, web(https=("8.8.8.0/24",)) + group(
            rule(443, 443, "8.8.8.0/24")), "facts").ingress_facts}
    assert reach == {"aws_security_group.web": True, "aws_security_group.g": False}


def test_the_work_limit_gives_a_blocking_note(tmp_path, monkeypatch):
    monkeypatch.setattr(ingress_facts, "MAX_GROUP_RULES", 3)
    text = group(*(rule(port, port, "8.8.8.0/24") for port in range(100, 104)))
    diff = _diff(tmp_path, group(), text)
    assert [d.code for d in diff.after.diagnostics if d.blocks_analysis] == ["INGRESS_FACT_LIMIT"]
    assert decide(diff).decision is Decision.REVIEW
    facts, notes = public_ingress_facts({"g": [{"from_port": 1, "to_port": 1, "cidr_blocks": ["8.8.8.8/32"]}] * 4})
    assert facts == [] and notes[0].resource == "g"


def test_facts_do_not_change_the_graph_or_the_score(tmp_path):
    result = _result(tmp_path, web(ssh=("8.0.0.0/9",)), "a")
    base = _result(tmp_path, web(), "b")
    assert (result.score, result.attack_paths, result.risk_level) == (base.score, base.attack_paths, base.risk_level)
    assert sorted(result.graph.edges) == sorted(base.graph.edges)


# --- comparing two versions by address set
@pytest.mark.parametrize("before, after, new", [
    (("8.0.0.0/8",), ("8.0.0.0/9",), 0),
    (("8.8.8.0/24",), ("8.8.0.0/16",), 2 ** 16 - 256),
    (("8.8.8.0/24",), ("8.8.8.0/25", "8.8.8.128/25"), 0),
    (("8.8.8.0/24",), ("8.8.9.0/24",), 256),
    (("10.0.0.0/8",), ("10.0.0.0/7",), 2 ** 24),
    ((), ("8.8.8.8/32",), 1),
])
def test_new_means_addresses_the_earlier_side_did_not_allow(tmp_path, before, after, new):
    diff = _diff(tmp_path, group(rule(22, 22, *before)), group(rule(22, 22, *after)))
    assert sum(item.addresses for item in diff.new_ingress_facts) == new


def test_rules_split_differently_are_the_same_set(tmp_path):
    before = group(rule(20, 30, "8.8.0.0/16"))
    after = group(rule(20, 22, "8.8.0.0/17", "8.8.128.0/17"), rule(23, 30, "8.8.0.0/16"))
    assert _diff(tmp_path, before, after).new_ingress_facts == []
    widened = _diff(tmp_path, group(rule(22, 22, "8.8.0.0/16")), group(rule(20, 30, "8.8.0.0/16")))
    assert sorted((i.fact.from_port, i.fact.to_port, i.addresses) for i in widened.new_ingress_facts) == [
        (20, 21, 2 ** 16), (23, 30, 2 ** 16)]
    partly = _diff(tmp_path, group(rule(22, 22, "8.8.0.0/16")), group(rule(22, 23, "8.8.0.0/16")))
    assert [(i.fact.from_port, i.addresses) for i in partly.new_ingress_facts] == [(23, 2 ** 16)]


def test_an_interval_that_was_only_partly_open_before_is_new(tmp_path):
    diff = _diff(tmp_path, group(rule(20, 21, "8.8.0.0/16")), group(rule(20, 22, "8.8.0.0/16")))
    assert [(i.fact.from_port, i.fact.to_port, i.addresses) for i in diff.new_ingress_facts] == [(22, 22, 2 ** 16)]
    one = _diff(tmp_path, group(rule(20, 21, "8.8.0.0/16")), group(rule(20, 30, "8.8.0.0/16")))
    assert [(i.fact.from_port, i.fact.to_port) for i in one.new_ingress_facts] == [(22, 30)]
    # Port 22 was already open: the wider rule is new on other ports only, so it is not an admin change.
    around = _diff(tmp_path, group(rule(22, 22, "8.8.0.0/16")), group(rule(20, 30, "8.8.0.0/16")))
    assert not any(i.fact.admin_port for i in around.new_ingress_facts)
    assert decide(around, policy(STRICT)).decision is Decision.SAFE


def test_a_renamed_group_keeps_its_ranges(tmp_path):
    before = group(rule(22, 22, "8.8.0.0/16"), name="old")
    moved = 'moved {\n  from = aws_security_group.old\n  to = aws_security_group.new\n}\n'
    assert _diff(tmp_path, before, group(rule(22, 22, "8.8.0.0/16"), name="new") + moved).new_ingress_facts == []
    assert len(_diff(tmp_path, before, group(rule(22, 22, "8.8.0.0/16"), name="new")).new_ingress_facts) == 1


# --- the decision table
STRICT = {"block_public_admin_ports": True}
LOOSE = {"block_public_admin_ports": False}
NO_SENSITIVE = {"block_new_sensitive_exposure": False, "block_new_critical_paths": False}


@pytest.mark.parametrize("label, before, after, rules, expected", [
    ("admin, one /24", group(), group(rule(22, 22, "8.8.8.0/24")), policy(STRICT), Decision.SAFE),
    ("admin, single address", group(), group(rule(22, 22, "8.8.8.8/32")), policy(STRICT), Decision.SAFE),
    ("admin, two /24", group(), group(rule(22, 22, "8.8.8.0/24", "8.8.9.0/24")), policy(STRICT), Decision.REVIEW),
    ("admin, two rules", group(), group(rule(22, 22, "8.8.8.0/24"), rule(0, 100, "8.8.9.0/24")), policy(STRICT), Decision.REVIEW),
    ("admin, /16", group(), group(rule(3389, 3389, "8.8.0.0/16")), policy(STRICT), Decision.REVIEW),
    ("admin, /9", group(), group(rule(22, 22, "8.0.0.0/9")), policy(STRICT), Decision.REVIEW),
    ("admin, /9, block at /9", group(), group(rule(22, 22, "8.0.0.0/9")),
     policy(STRICT, block_public_ipv4_prefix=9), Decision.BLOCK),
    ("admin, /9, block at /9, gate off", group(), group(rule(22, 22, "8.0.0.0/9")),
     policy(LOOSE, block_public_ipv4_prefix=9), Decision.REVIEW),
    ("admin, /16, block at /16", group(), group(rule(22, 22, "8.8.0.0/16")),
     policy(STRICT, block_public_ipv4_prefix=16), Decision.BLOCK),
    ("admin, /9, review off", group(), group(rule(22, 22, "8.0.0.0/9")),
     policy(STRICT, review_public_ipv4_prefix=None), Decision.SAFE),
    ("admin, /24, review at /24", group(), group(rule(22, 22, "8.8.8.0/24")),
     policy(STRICT, review_public_ipv4_prefix=24), Decision.REVIEW),
    ("admin, /32, review at /32", group(), group(rule(22, 22, "8.8.8.8/32")),
     policy(STRICT, review_public_ipv4_prefix=32), Decision.REVIEW),
    ("other port, /9, no sensitive data", group(), group(rule(443, 443, "8.0.0.0/9")), policy(STRICT), Decision.SAFE),
    ("other port, /9, sensitive", web(), web(https=("8.0.0.0/9",)), policy(STRICT), Decision.REVIEW),
    ("other port, /24, sensitive", web(), web(https=("8.8.8.0/24",)), policy(STRICT), Decision.SAFE),
    ("other port, /9, sensitive, block at /9", web(), web(https=("8.0.0.0/9",)),
     policy(STRICT, block_public_ipv4_prefix=9), Decision.BLOCK),
    ("other port, /9, sensitive, block at /9, gate off", web(), web(https=("8.0.0.0/9",)),
     policy(NO_SENSITIVE, block_public_ipv4_prefix=9), Decision.REVIEW),
    ("admin, /9, sensitive, block at /9, both gates off", web(), web(ssh=("8.0.0.0/9",)),
     policy({**NO_SENSITIVE, **LOOSE}, block_public_ipv4_prefix=9), Decision.REVIEW),
    ("narrowed", group(rule(22, 22, "8.0.0.0/8")), group(rule(22, 22, "8.0.0.0/9")), policy(STRICT), Decision.SAFE),
    ("unchanged", group(rule(22, 22, "8.8.0.0/16")), group(rule(22, 22, "8.8.0.0/16")) + group(name="h"),
     policy(STRICT), Decision.SAFE),
    ("ipv6 /48", group(), group(rule(22, 22, v6=("2001:db8::/48",))), policy(STRICT), Decision.SAFE),
    ("ipv6 /47", group(), group(rule(22, 22, v6=("2001:db8::/47",))), policy(STRICT), Decision.REVIEW),
    ("ipv6 /32, block at /32", group(), group(rule(22, 22, v6=("2001:db8::/32",))),
     policy(STRICT, block_public_ipv6_prefix=32), Decision.BLOCK),
    ("ipv6 /32, review off", group(), group(rule(22, 22, v6=("2001:db8::/32",))),
     policy(STRICT, review_public_ipv6_prefix=None), Decision.SAFE),
    ("private only", group(), group(rule(22, 22, "10.0.0.0/8", "192.168.0.0/16")), policy(STRICT), Decision.SAFE),
], ids=lambda value: value if isinstance(value, str) and len(value) < 60 else "")
def test_decision_table(tmp_path, label, before, after, rules, expected):
    assert decide(_diff(tmp_path, before, after), rules).decision is expected, label


def test_no_policy_file_uses_the_default_limits(tmp_path):
    diff = _diff(tmp_path, group(), group(rule(22, 22, "8.8.0.0/16")))
    decision = decide(diff)
    assert decision.decision is Decision.REVIEW
    assert "aws_security_group.g opens port 22/tcp (SSH) to 65,536 new public addresses (8.8.0.0/16)" in decision.headline
    assert any(note.startswith("Network limits in effect: IPv4 block /8, review /23; IPv6 block /16, review /47")
               for note in decision.policy_notes)


def test_a_small_range_is_a_note_only(tmp_path):
    decision = decide(_diff(tmp_path, group(), group(rule(22, 22, "8.8.8.0/24"))), policy(STRICT))
    assert decision.decision is Decision.SAFE
    assert any("that the policy allows" in note and "8.8.8.0/24" in note for note in decision.policy_notes)


# --- trusted ranges
def test_trusted_ranges_lower_the_review_count_only(tmp_path):
    diff = _diff(tmp_path, group(), group(rule(22, 22, "8.8.8.0/24", "8.8.9.0/24")))
    assert decide(diff, policy(STRICT, trusted_cidrs=["8.8.9.0/24"])).decision is Decision.SAFE
    assert decide(diff, policy(STRICT, trusted_cidrs=["9.9.9.0/24"])).decision is Decision.REVIEW
    wide = _diff(tmp_path, group(), group(rule(22, 22, "8.8.0.0/16")))
    assert decide(wide, policy(STRICT, trusted_cidrs=["8.8.0.0/16"])).decision is Decision.SAFE
    assert decide(wide, policy(STRICT, trusted_cidrs=["8.8.0.0/16"], block_public_ipv4_prefix=16)).decision is Decision.BLOCK


# --- validation
@pytest.mark.parametrize("network, message", [
    ({"block_public_ipv4_prefix": 7}, "from 8 to 32"),
    ({"block_public_ipv4_prefix": 0}, "from 8 to 32"),
    ({"block_public_ipv4_prefix": 33}, "from 8 to 32"),
    ({"block_public_ipv4_prefix": None}, "from 8 to 32"),
    ({"block_public_ipv4_prefix": "8"}, "from 8 to 32"),
    ({"block_public_ipv4_prefix": True}, "from 8 to 32"),
    ({"block_public_ipv4_prefix": 8.0}, "from 8 to 32"),
    ({"block_public_ipv6_prefix": 15}, "from 16 to 128"),
    ({"block_public_ipv6_prefix": 129}, "from 16 to 128"),
    ({"review_public_ipv4_prefix": 7}, "from 8 to 32"),
    ({"review_public_ipv6_prefix": 15}, "from 16 to 128"),
    ({"block_public_ipv4_prefix": 24}, "must not be smaller"),
    ({"block_public_ipv4_prefix": 16, "review_public_ipv4_prefix": 15}, "must not be smaller"),
    ({"block_public_ipv6_prefix": 48}, "must not be smaller"),
    ({"trusted_cidrs": ["8.0.0.0/15"]}, "wider than /16"),
    ({"trusted_cidrs": ["0.0.0.0/0"]}, "wider than /16"),
    ({"trusted_cidrs": ["2001:db8::/31"]}, "wider than /32"),
    ({"trusted_cidrs": ["8.8.8.8"]}, "expected a CIDR"),
    ({"trusted_cidrs": ["8.8.8.1/24"]}, "expected a CIDR"),
    ({"trusted_cidrs": ["office"]}, "expected a CIDR"),
    ({"trusted_cidrs": [8]}, "expected a CIDR"),
    ({"trusted_cidrs": "8.8.8.0/24"}, "must be a list"),
    ({"trusted_cidrs": ["8.8.8.0/24"] * 201}, "must be a list"),
    ({"review_ipv4": 20}, "Unknown network keys"),
    ([], "must be a mapping"),
])
def test_invalid_network_settings_are_rejected(network, message):
    with pytest.raises(PolicyError, match=message):
        load_policy_data({"version": 1, "network": network})
    if isinstance(network, dict) and "Unknown" not in message:
        with pytest.raises(ValueError):
            PolicyInput.model_validate({"network": network})


def test_valid_network_settings():
    loaded = policy(block_public_ipv4_prefix=16, review_public_ipv4_prefix=32, block_public_ipv6_prefix=128,
                    review_public_ipv6_prefix=None, trusted_cidrs=["203.0.113.0/24", "2001:db8::/32", "203.0.113.0/24"])
    assert loaded.network_limits() == {
        "block_public_ipv4_prefix": 16, "review_public_ipv4_prefix": 32, "block_public_ipv6_prefix": 128,
        "review_public_ipv6_prefix": None, "trusted_cidrs": ["203.0.113.0/24", "2001:db8::/32"]}
    assert policy(block_public_ipv4_prefix=23).block_public_ipv4_prefix == 23


def test_policies_without_a_network_section_load_unchanged():
    stored = {"version": 1, "gate": {"block_new_critical_paths": True, "block_new_sensitive_exposure": True,
                                      "block_public_admin_ports": True},
              "allowed": {"public_https": True}, "thresholds": {"minimum_security_score": None}}
    assert load_policy_data(stored).network_limits() == Policy().network_limits() == {
        "block_public_ipv4_prefix": 8, "review_public_ipv4_prefix": 23, "block_public_ipv6_prefix": 16,
        "review_public_ipv6_prefix": 47, "trusted_cidrs": []}
    assert load_policy_data({**stored, "network": None}).network_limits() == Policy().network_limits()
    saved = PolicyInput.model_validate(stored).stored()
    assert saved["network"] == Policy().network_limits()
    assert load_policy_data(saved).network_limits() == Policy().network_limits()


# --- output
def test_json_and_sarif_list_the_new_ranges(tmp_path):
    diff = _diff(tmp_path, group(), group(rule(22, 22, "8.8.0.0/16"), rule(443, 443, "1.1.1.0/24")))
    rules = policy(STRICT, trusted_cidrs=["203.0.113.0/24"])
    decision = decide(diff, rules)
    payload = json_payload(diff, decision)
    assert payload["network_policy"]["trusted_cidrs"] == ["203.0.113.0/24"]
    assert [(i["from_port"], i["new_addresses"], i["new_ranges"], i["outcome"], i["admin_port"])
            for i in payload["new_public_ingress"]] == [
        (22, 65536, ["8.8.0.0/16"], "review", True), (443, 256, ["1.1.1.0/24"], "note", False)]
    json.dumps(payload)
    sarif = build_sarif(diff, decision)
    results = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "BR006"]
    assert [(r["level"], r["properties"]["terraformResource"]) for r in results] == [("warning", "aws_security_group.g")]
    assert sarif["runs"][0]["tool"]["driver"]["rules"][results[0]["ruleIndex"]]["id"] == "BR006"
    json.dumps(sarif)


# --- review of step 5 --------------------------------------------------------

def test_an_icmp_rule_is_a_fact_whatever_its_type_and_code(tmp_path):
    facts = _facts(tmp_path, group(rule(8, 0, "8.8.0.0/16", protocol="icmp")))
    assert facts[("ipv4", "icmp", 0, 65535)].addresses == 2 ** 16
    assert facts[("ipv4", "icmp", 0, 65535)].ports == "protocol icmp"
    diff = _diff(tmp_path, group(), group(rule(8, 0, "8.0.0.0/8", protocol="icmp")))
    assert sum(item.addresses for item in diff.new_ingress_facts) == 2 ** 24


def test_narrowing_all_protocols_to_icmp_is_not_new(tmp_path):
    before = group(rule(0, 0, "8.8.0.0/16", protocol="-1"))
    assert _diff(tmp_path, before, group(rule(8, 0, "8.8.0.0/16", protocol="icmp"))).new_ingress_facts == []
    wider = _diff(tmp_path, before, group(rule(8, 0, "8.0.0.0/8", protocol="icmp")))
    assert sum(item.addresses for item in wider.new_ingress_facts) == 2 ** 24 - 2 ** 16


def test_a_group_that_drops_under_the_work_limit_is_compared_with_all_its_earlier_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(ingress_facts, "MAX_GROUP_RULES", 3)
    rules = [rule(port, port, "8.8.8.0/24") for port in range(100, 105)]
    diff = _diff(tmp_path, group(*rules), group(*rules[2:]))
    assert diff.new_ingress_facts == []


PROFILE = "  iam_instance_profile   = aws_iam_instance_profile.app.name\n"
OPEN_WEB = SAFE.replace("  ingress {\n", "  ingress {\n    from_port   = 8443\n    to_port     = 8443\n"
                        '    protocol    = "tcp"\n    cidr_blocks = ["RANGE"]\n  }\n\n  ingress {\n', 1)
assert PROFILE in SAFE and OPEN_WEB != SAFE


@pytest.mark.parametrize("cidr, expected", [
    ("8.0.0.0/9", Decision.REVIEW), ("8.8.8.0/24", Decision.SAFE), ("0.0.0.0/0", Decision.BLOCK),
], ids=["over-review-limit", "small", "everyone"])
def test_an_open_group_that_starts_to_reach_sensitive_data_is_new(tmp_path, cidr, expected):
    after = OPEN_WEB.replace("RANGE", cidr)
    diff = _diff(tmp_path, after.replace(PROFILE, ""), after)
    assert all(i.fact.reaches_sensitive and i.addresses == i.fact.addresses for i in diff.new_ingress_facts)
    assert 8443 in {i.fact.to_port for i in diff.new_ingress_facts}
    assert decide(diff).decision is expected
    same = _diff(tmp_path, after, after.replace("10.0.0.0/16", "10.1.0.0/16"))
    assert same.new_ingress_facts == [] and decide(same).decision is Decision.SAFE


def test_an_open_group_attached_to_a_server_that_already_reaches_the_data_is_new(tmp_path):
    spare = group(rule(8443, 8443, "8.0.0.0/9"), name="spare")
    attached = SAFE.replace("[aws_security_group.web.id]", "[aws_security_group.web.id, aws_security_group.spare.id]")
    assert attached != SAFE
    diff = _diff(tmp_path, SAFE + spare, attached + spare)
    assert [i.fact.group for i in diff.new_ingress_facts] == ["aws_security_group.spare"]
    assert decide(diff).decision is Decision.REVIEW


def test_a_group_with_count_zero_has_no_facts(tmp_path):
    text = group(rule(443, 443, "0.0.0.0/0")).replace('  name = "g"\n', '  name = "g"\n  count = 0\n')
    assert not _facts(tmp_path, text) and _facts(tmp_path, group(rule(443, 443, "0.0.0.0/0")))


def test_protocol_numbers_and_names_are_the_same_protocol(tmp_path):
    for name, number in (("icmp", "1"), ("icmpv6", "58")):
        diff = _diff(tmp_path, group(rule(8, 0, "8.0.0.0/8", protocol=name)),
                     group(rule(8, 0, "8.0.0.0/8", protocol=number)))
        assert diff.new_ingress_facts == []


def test_a_large_group_that_starts_to_reach_sensitive_data_is_new(tmp_path, monkeypatch):
    monkeypatch.setattr(ingress_facts, "MAX_GROUP_RULES", 3)
    extra = "".join(f'  ingress {{\n    from_port   = {port}\n    to_port     = {port}\n    protocol    = "tcp"\n'
                    '    cidr_blocks = ["8.8.8.0/24"]\n  }\n\n' for port in range(100, 104))
    after = OPEN_WEB.replace("RANGE", "8.0.0.0/8")
    before = after.replace(PROFILE, "").replace("  ingress {\n", extra + "  ingress {\n", 1)
    diff = _diff(tmp_path, before, after)
    assert any(d.code == "INGRESS_FACT_LIMIT" for d in diff.before.diagnostics)
    assert 8443 in {i.fact.to_port for i in diff.new_ingress_facts} and decide(diff).decision is Decision.BLOCK


@pytest.mark.parametrize("cidr, says", [("0.0.0.0/0", "to the whole internet (0.0.0.0/0)"),
                                        ("8.0.0.0/7", "to 33,554,432 new public addresses (8.0.0.0/7)")])
def test_the_text_names_the_range_that_is_open(tmp_path, cidr, says):
    decision = decide(_diff(tmp_path, group(), group(rule(443, 443, cidr))))
    assert any(says in note for note in decision.policy_notes)
