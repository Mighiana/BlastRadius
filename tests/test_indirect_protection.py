"""Protection that a change takes away through `for_each` or `count`, and databases opened further."""

import copy
from ipaddress import ip_network

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import Decision, decide
from tests.test_harmless_changes import _only_the_database, decision

LOAD_BALANCER = 'resource "aws_lb" "web" {\n  name = "web"\n}\n'
KEEPS = {"storage_encrypted": "true", "backup_retention_period": "14", "deletion_protection": "true"}


def answer(tmp_path, before, after):
    sides = []
    for label, text in (("before", before), ("after", after)):
        folder = tmp_path / label
        folder.mkdir(exist_ok=True)
        (folder / "main.tf").write_text(text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), label))
    return decide(compare(*sides)).decision


def database(settings, head="", rest=""):
    lines = "".join(f"  {name} = {value}\n" for name, value in settings.items())
    return (f'resource "aws_db_instance" "db" {{\n  {head}\n  engine = "postgres"\n'
            f"  publicly_accessible = false\n{lines}}}\n{rest}")


@pytest.mark.parametrize("name,strong,weak", [
    ("storage_encrypted", "true", "false"), ("deletion_protection", "true", "false"), ("backup_retention_period", "14", "1")])
@pytest.mark.parametrize("value", ["each.value", "var.on ? each.value : each.value"])
def test_a_changed_collection_can_weaken_a_database(tmp_path, name, strong, weak, value):
    def side(given, size="t3.micro"):
        return database({**KEEPS, name: value, "instance_class": f'"db.{size}"'}, f"for_each = {{ prod = {given} }}")
    assert answer(tmp_path, side(strong), side(weak)) is Decision.REVIEW
    assert answer(tmp_path, side(strong), side(strong, "t3.large")) is Decision.SAFE


def test_a_changed_collection_behind_a_local_or_a_count(tmp_path):
    def local(given):
        return database({**KEEPS, "deletion_protection": "each.value"}, "for_each = local.dbs",
                        f"locals {{\n  dbs = {{ prod = {given} }}\n}}\n")
    assert answer(tmp_path, local("true"), local("false")) is Decision.REVIEW

    def count(number):
        return database({**KEEPS, "deletion_protection": "count.index == 0"}, f"count = {number}")
    assert answer(tmp_path, count(1), count(2)) is Decision.REVIEW


def test_true_and_one_are_not_the_same(tmp_path):
    def side(given):
        return database({**KEEPS, "deletion_protection": "each.value == true"}, f"for_each = {{ prod = {given} }}")
    assert answer(tmp_path, side("true"), side("1")) is Decision.REVIEW
    behind = [side("true").replace("{ prod = true }", "var.dbs") + f'variable "dbs" {{ default = {{ prod = {given} }} }}\n' for given in ("true", "1")]
    assert answer(tmp_path, *behind) is Decision.REVIEW

    def subnet(given):
        return ('resource "aws_subnet" "a" {\n  cidr_block = "10.0.1.0/24"\n  map_public_ip_on_launch = each.value != false\n'
                f"  for_each = {{ prod = {given} }}\n}}\n")
    assert answer(tmp_path, subnet("false"), subnet("0")) is Decision.REVIEW


def test_an_address_that_moves_to_another_server(tmp_path):
    def side(server, tag="a"):
        return (f'resource "aws_eip_association" "a" {{\n  for_each = {{ prod = "{server}" }}\n  instance_id = each.value\n'
                f'  allocation_id = "eipalloc-1"\n}}\nresource "aws_sqs_queue" "q" {{\n  tags = {{ Name = "{tag}" }}\n}}\n')
    assert answer(tmp_path, side("i-11111111111111111"), side("i-22222222222222222")) is Decision.REVIEW
    assert answer(tmp_path, side("i-11111111111111111"), side("i-11111111111111111", "b")) is Decision.SAFE


def test_only_the_names_in_a_collection_matter(tmp_path):
    def side(name="prod", size="db.t3.small", used='each.key == "prod"'):
        return database({**KEEPS, "deletion_protection": used, "instance_class": "each.value"}, f'for_each = {{ {name} = "{size}" }}')
    assert answer(tmp_path, side(), side(size="db.t3.large")) is Decision.SAFE
    assert answer(tmp_path, side(), side(name="test")) is Decision.REVIEW
    both = 'each.key == "prod" && each.value != "db.t3.large"'
    assert answer(tmp_path, side(used=both), side(size="db.t3.large", used=both)) is Decision.REVIEW


def test_two_rules_that_become_one(tmp_path):
    halves = public("0.0.0.0/1").replace('  ingress {', '  ingress {\n    from_port = 5432\n    to_port = 5432\n'
                                         '    protocol = "tcp"\n    cidr_blocks = ["128.0.0.0/1"]\n  }\n  ingress {')
    assert answer(tmp_path, halves, public("0.0.0.0/0")) is Decision.SAFE
    assert answer(tmp_path, public("0.0.0.0/1"), halves) is Decision.BLOCK
    # Narrow rules count together, also when they name other ports.
    def rules(*found):
        return public("0.0.0.0/0").replace('  ingress {\n    from_port = 5432\n    to_port = 5432\n    protocol = "tcp"\n'
                                           '    cidr_blocks = ["0.0.0.0/0"]\n  }\n', "".join(
            f'  ingress {{\n    from_port = {low}\n    to_port = 5432\n    protocol = "tcp"\n    cidr_blocks = ["{cidr}"]\n  }}\n'
            for low, cidr in found))
    known = (5432, "20.0.0.0/8")
    assert answer(tmp_path, rules(known), rules(known, (5432, "8.0.0.0/9"), (5431, "8.128.0.0/9"))) is Decision.BLOCK
    assert answer(tmp_path, rules(known, (5432, "8.0.0.0/9")), rules(known, (5432, "8.0.0.0/8"))) is Decision.SAFE
    two = ((5432, "8.0.0.0/9"), (5431, "8.128.0.0/9"))
    assert answer(tmp_path, rules(*two), rules((5432, "8.0.0.0/8"))) is Decision.SAFE
    assert answer(tmp_path, rules(two[0]), rules(*two)) is Decision.BLOCK   # now open to a very large part
    # One address more, written as another range.
    almost = [str(n) for n in ip_network("8.0.0.0/8").address_exclude(ip_network("8.0.0.1/32"))]
    assert answer(tmp_path, public("20.0.0.0/8", *almost), public("20.0.0.0/8", "8.0.0.0/8")) is Decision.SAFE


def test_a_collection_that_the_protection_does_not_use(tmp_path):
    def side(given):
        return database({**KEEPS, "identifier": "each.value"}, f'for_each = {{ prod = "{given}" }}')
    assert answer(tmp_path, side("a"), side("b")) is Decision.SAFE


@pytest.mark.parametrize("old,new", [("false", "true"), ('"no"', '"yes"')])
def test_a_changed_collection_can_make_a_subnet_public(tmp_path, old, new):
    def side(given):
        return (f'resource "aws_subnet" "a" {{\n  for_each = {{ prod = {given} }}\n  cidr_block = "10.0.1.0/24"\n'
                "  map_public_ip_on_launch = each.value\n}\n")
    assert answer(tmp_path, side(old), side(new)) is Decision.REVIEW
    assert answer(tmp_path, side(old), side(old)) is Decision.SAFE


DELETION = [  # setting, before, after (None: not written), needs review
    ("skip_final_snapshot", False, True, True), ("skip_final_snapshot", None, True, True),
    ("skip_final_snapshot", True, False, False), ("skip_final_snapshot", True, None, False),
    ("skip_final_snapshot", False, None, False),
    ("delete_automated_backups", False, True, True), ("delete_automated_backups", False, None, True),
    ("delete_automated_backups", True, False, False), ("delete_automated_backups", None, False, False),
    ("delete_automated_backups", None, True, False)]


@pytest.mark.parametrize("name,old,new,review", DELETION)
def test_what_a_deleted_database_leaves_behind(tmp_path, name, old, new, review):
    expected = Decision.REVIEW if review else Decision.SAFE
    texts = [database({**KEEPS, **({} if value is None else {name: str(value).lower()})}) for value in (old, new)]
    assert answer(tmp_path, *texts) is expected
    values = {"publicly_accessible": False, "storage_encrypted": True, "deletion_protection": True, "backup_retention_period": 14}
    plan = _only_the_database({**values, name: old}, {**values, name: new}, ["update"])
    assert decision(copy.deepcopy(plan)) is expected
    assert decision(reduce_plan(plan)) is expected


def test_more_deletion_protection_beside_a_part_that_is_not_read(tmp_path):
    weak = {**KEEPS, "deletion_protection": "false"}
    assert answer(tmp_path, database(weak, rest=LOAD_BALANCER), database(KEEPS, rest=LOAD_BALANCER)) is Decision.SAFE
    assert answer(tmp_path, database(KEEPS, rest=LOAD_BALANCER), database(weak, rest=LOAD_BALANCER)) is Decision.REVIEW


def public(*ranges):
    v4, v6 = [r for r in ranges if ":" not in r], [r for r in ranges if ":" in r]
    listed = "".join(f"    {name} = [{', '.join(f'{chr(34)}{r}{chr(34)}' for r in found)}]\n"
                     for name, found in (("cidr_blocks", v4), ("ipv6_cidr_blocks", v6)) if found)
    return ('resource "aws_security_group" "db" {\n  name = "db"\n  ingress {\n    from_port = 5432\n    to_port = 5432\n'
            f'    protocol = "tcp"\n{listed}  }}\n}}\n' + database(
                {**KEEPS, "vpc_security_group_ids": "[aws_security_group.db.id]"}).replace(
                "publicly_accessible = false", "publicly_accessible = true"))


@pytest.mark.parametrize("old,new,decision", [
    (["8.0.0.0/8"], ["0.0.0.0/0"], Decision.BLOCK),
    (["0.0.0.0/0"], ["0.0.0.0/0", "::/0"], Decision.BLOCK),
    (["8.0.0.0/8"], ["20.0.0.0/8"], Decision.BLOCK),
    (["0.0.0.0/0"], ["8.0.0.0/8"], Decision.SAFE),
    (["0.0.0.0/0", "::/0"], ["0.0.0.0/0"], Decision.SAFE),
    (["0.0.0.0/0"], ["0.0.0.0/1", "128.0.0.0/1"], Decision.SAFE),
    (["8.0.0.0/8"], ["8.0.0.0/8", "203.0.113.7/32"], Decision.SAFE),
])
def test_a_public_database_that_is_opened_further(tmp_path, old, new, decision):
    assert answer(tmp_path, public(*old), public(*new)) is decision


@pytest.mark.parametrize("written, understood", [("each.value.enc", True), ("try(each.value.enc, true)", True),
                                                 ('each.value["enc"]', False), ('lookup(each.value, "enc", true)', False)])
def test_another_part_of_the_same_collection(tmp_path, written, understood):
    """A larger server changes nothing about encryption that comes from the same collection."""
    def text(size, enc):
        return f'''
resource "aws_db_instance" "d" {{
  for_each = {{
    a = {{ size = "{size}", "enc" = {enc} }}
    b = {{ size = "db.t3.micro", enc = true }}
  }}
  identifier = each.key
  engine = "postgres"
  instance_class = each.value.size
  storage_encrypted = {written}
}}
'''
    known = text("db.t3.micro", "true")
    assert answer(tmp_path, known, text("db.t3.large", "true")) is (Decision.SAFE if understood else Decision.REVIEW)
    assert answer(tmp_path, known, text("db.t3.micro", "false")) is Decision.REVIEW
    assert answer(tmp_path, known, text("db.t3.large", "false")) is Decision.REVIEW
