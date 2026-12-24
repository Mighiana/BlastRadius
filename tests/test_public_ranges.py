"""The internet must be recognised however its address ranges are written."""

from ipaddress import ip_network
from pathlib import Path

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.parser.values import broad_public_ranges
from blastradius.security.decision import Decision, decide
from blastradius.security.hcl_edit import restrict_admin_ingress, widen_admin_ingress

SAFE = Path("examples/safe/main.tf").read_text(encoding="utf-8")
SSH = 'cidr_blocks = ["10.0.0.0/24"]'
SPLIT = [str(n) for n in ip_network("0.0.0.0/0").subnets(new_prefix=5)]


def _decide(tmp_path, after, before=SAFE):
    results = []
    for name, text in (("before", before), ("after", after)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(text, encoding="utf-8")
        results.append(analyze(build_graph(parse_directory(tmp_path / name))))
    return decide(compare(*results))


def _ssh(line):
    assert SSH in SAFE
    return SAFE.replace(SSH, line, 1)


def _list(cidrs):
    return "cidr_blocks = [" + ", ".join(f'"{c}"' for c in cidrs) + "]"


@pytest.mark.parametrize("line", [
    _list(["0.0.0.0/0"]),
    _list(["0.0.0.0/1", "128.0.0.0/1"]),
    _list(["0.0.0.0/1"]),
    _list(["128.0.0.0/1", "10.0.0.0/24"]),
    _list(["52.0.0.0/8"]),
    _list(["52.0.0.0/9", "52.128.0.0/9"]),
    _list(SPLIT),
    'ipv6_cidr_blocks = ["::/0"]',
    'ipv6_cidr_blocks = ["0:0:0:0:0:0:0:0/0"]',
    'ipv6_cidr_blocks = ["::/1", "8000::/1"]',
    'ipv6_cidr_blocks = ["2000::/3"]',
], ids=["all", "halves", "half", "half-and-private", "slash8", "two-slash9", "thirty-two",
        "v6-all", "v6-long", "v6-halves", "v6-global"])
def test_wide_ssh_ranges_block(tmp_path, line):
    assert _decide(tmp_path, _ssh(line)).decision is Decision.BLOCK


@pytest.mark.parametrize("line", [
    _list(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]),
    _list(["203.0.113.7/32", "52.95.110.0/24"]),
    'ipv6_cidr_blocks = ["fc00::/7", "2001:db8::/48"]',
], ids=["private", "office", "v6-private"])
def test_private_and_narrow_ranges_stay_safe(tmp_path, line):
    assert _decide(tmp_path, _ssh(line)).decision is Decision.SAFE


def test_internet_split_across_rules_blocks(tmp_path):
    def rule(cidr):
        return f'''ingress {{
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["{cidr}"]
  }}
  '''
    quarters = "".join(rule(n) for n in ip_network("52.0.0.0/8").subnets(new_prefix=10))
    after = SAFE.replace("ingress {", quarters + "ingress {", 1)
    assert _decide(tmp_path, after).decision is Decision.BLOCK


@pytest.mark.parametrize("cidrs, expected", [
    (["0.0.0.0/1", "128.0.0.0/1"], ["0.0.0.0/0"]),
    (["0.0.0.0/0", "::/0"], ["0.0.0.0/0", "::/0"]),
    (["10.0.0.0/8"], []),
    (["10.0.0.0/7"], ["10.0.0.0/7"]),
    (["1.2.3.4/0"], ["0.0.0.0/0"]),
    (["var.cidr", None, 5, "300.0.0.0/1"], []),
    ([], []),
])
def test_broad_public_ranges(cidrs, expected):
    assert broad_public_ranges(cidrs) == expected


def test_remediation_narrows_a_split_range_and_simulation_leaves_it():
    split = _ssh(_list(["0.0.0.0/1", "128.0.0.0/1"]))
    fixed, count = restrict_admin_ingress(split)
    assert (fixed, count) == (SAFE, 1)
    assert widen_admin_ingress(split) == (split, 0)


def test_public_https_split_range_is_not_rewritten():
    text = _ssh(_list(["0.0.0.0/1", "128.0.0.0/1"])).replace("= 22", "= 443")
    assert restrict_admin_ingress(text) == (text, 0)


def test_split_range_opens_a_private_databases_group(tmp_path):
    def database(cidrs):
        return f'''
resource "aws_security_group" "db" {{
  ingress {{
    from_port = 5432
    to_port   = 5432
    protocol  = "tcp"
    {_list(cidrs)}
  }}
}}
resource "aws_db_instance" "main" {{
  engine                 = "postgres"
  publicly_accessible    = false
  vpc_security_group_ids = [aws_security_group.db.id]
}}
'''
    decision = _decide(tmp_path, database(["0.0.0.0/1", "128.0.0.0/1"]), database(["10.0.0.0/8"]))
    assert decision.decision is Decision.REVIEW


def test_partial_internet_is_not_called_the_whole_internet(tmp_path):
    group = 'resource "aws_security_group" "a" {{\n  ingress {{\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["{}"]\n  }}\n}}\n'
    decision = _decide(tmp_path, group.format("0.0.0.0/1"), group.format("10.0.0.0/8"))
    assert decision.decision is Decision.REVIEW and "a very large part of the internet" in decision.headline


def test_a_whole_ipv6_allocation_on_ssh_needs_review(tmp_path):
    # Until the network limits existed this was SAFE: a /32 is 2^96 addresses, far above the /47 review limit.
    assert _decide(tmp_path, _ssh('ipv6_cidr_blocks = ["fc00::/7", "2001:db8::/32"]')).decision is Decision.REVIEW
