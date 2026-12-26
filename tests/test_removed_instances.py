"""Instance losses in Terraform files and saved plans."""

import pytest

from blastradius.security.decision import Decision, decide
from tests.test_removed_resources import OTHER, _diff, _entry, _plan_diff


def db(body="", name="x"):
    return f'resource "aws_db_instance" "{name}" {{\n publicly_accessible = false\n {body}\n}}\n'


def titles(diff):
    return [f.title for f in diff.new_findings if f.kind == "protected_resource_removed"]


def gaps(diff):
    return [d.resource for d in diff.after.diagnostics if d.code == "INSTANCE_COUNT_UNRESOLVED" and d.blocks_analysis]


@pytest.mark.parametrize("kind", [
    "aws_db_instance", "aws_rds_cluster_instance", "aws_redshift_cluster", "aws_dynamodb_table",
    "aws_kinesis_stream", "aws_secretsmanager_secret", "aws_kms_key", "aws_s3_bucket",
    "aws_ebs_volume", "aws_ebs_snapshot", "aws_cloudwatch_log_group",
])
def test_protected(tmp_path, kind):
    text = OTHER + f'resource "{kind}" "x" {{\n count = 1\n tags = {{ Sensitive = "true" }}\n}}'
    for after, suffix in [(OTHER, ""), (text.replace("count = 1", "count = 0"), "[0]")]:
        diff = _diff(tmp_path, text, after)
        assert titles(diff) == [f"{kind}.x{suffix} was removed"]
        assert decide(diff).decision is Decision.REVIEW


@pytest.mark.parametrize("old,new,index", [
    ("count=2", "", "[1]"), ("", "count=0", ""),
    ('for_each=toset(["a"])', "for_each=toset([])", '["a"]'),
    ('for_each={a=1, "b"=2}', "for_each={a=3}", '["b"]'),
    ("count=1", "for_each={a=1}", "[0]"), ("for_each={a=1}", "", '["a"]'),
    ("count=true ? 2 : 1", "count=false ? 2 : 1", "[1]"),
])
def test_loss(tmp_path, old, new, index):
    assert titles(_diff(tmp_path, db(old), db(new))) == [f"aws_db_instance.x{index} was removed"]


@pytest.mark.parametrize("old,new", [
    ("", "count=1"), ("count=1", ""), ("count=1", "count=2"),
    ('for_each=toset(["a","b"])', 'for_each={b=1,a=2}'),
    ("count=length(var.names)", "count=length(var.names)"),
])
def test_no_loss(tmp_path, old, new):
    diff = _diff(tmp_path, db(old), db(new))
    assert not titles(diff) and not gaps(diff)


def test_many(tmp_path):
    diff = _diff(tmp_path, db("count=1000000000"), db("count=1"))
    assert titles(diff) == ["aws_db_instance.x[1], aws_db_instance.x[2], aws_db_instance.x[3] and 999999996 more were removed"]


@pytest.mark.parametrize("setting", [
    "count=local.enabled ? 1 : 0", 'for_each=toset(local.enabled ? ["a"] : [])',
    "for_each=local.enabled ? {a=1} : {}",
])
def test_condition(tmp_path, setting):
    old = 'variable "on" { default=true }\nlocals { enabled=var.on }\n' + db(setting)
    assert titles(_diff(tmp_path, old, old.replace("true", "false")))


def test_default_and_override(tmp_path):
    old = 'variable "n" { default=1 }\n' + db("count=var.n")
    new = old.replace("default=1", "default=0")
    assert titles(_diff(tmp_path, old, new))
    (tmp_path / "after" / "terraform.tfvars").write_text("n=2")
    diff = _diff(tmp_path, old, new)
    assert gaps(diff) == ["aws_db_instance.x"] and not titles(diff)
    assert decide(diff).decision is Decision.REVIEW


def test_unknown_dependency(tmp_path):
    old = 'variable "xs" { default=["a"] }\nlocals { n=length(var.xs) }\n' + db("count=local.n")
    assert gaps(_diff(tmp_path, old, old.replace('["a"]', '[]'))) == ["aws_db_instance.x"]
    assert not gaps(_diff(tmp_path, old, old))
    assert gaps(_diff(tmp_path, db("count=1"), db("count=length(var.xs)")))


def test_moves(tmp_path):
    rename = "moved { from=aws_db_instance.x to=aws_db_instance.y }"
    assert titles(_diff(tmp_path, db("count=1"), db("count=0", "y") + rename))
    move = 'moved { from=aws_db_instance.x[0] to=aws_db_instance.x["a"] }'
    new = db("for_each={a=1}") + move
    assert not titles(_diff(tmp_path, db("count=1"), new))
    assert titles(_diff(tmp_path, db("count=2"), new)) == ["aws_db_instance.x[1] was removed"]


def test_module(tmp_path):
    for side, n in (("before", 1), ("after", 0)):
        folder = tmp_path / side / "child"
        folder.mkdir(parents=True)
        (folder / "main.tf").write_text(db(f"count={n}"))
    root = 'module "data" { source="./child" }'
    assert titles(_diff(tmp_path, root, root)) == ["module.data.aws_db_instance.x[0] was removed"]


def test_plan():
    rows = [dict(_entry("aws_db_instance", "x", publicly_accessible=False),
                 address=f"aws_db_instance.x[{i}]", index=i) for i in range(2)]
    assert titles(_plan_diff(rows, rows[:1])) == ["aws_db_instance.x[1] was removed"]


def test_plain_bucket(tmp_path):
    text = 'resource "aws_s3_bucket" "x" { count=1 }'
    diff = _diff(tmp_path, text, text.replace("1", "0"))
    assert titles(diff) == ["aws_s3_bucket.x[0] was removed"]
    assert diff.new_findings[0].severity.value == "MEDIUM"


def test_set_from_default(tmp_path):
    old = 'variable "xs" { default=["a", "a"] }\n' + db("for_each=toset(var.xs)")
    assert titles(_diff(tmp_path, old, old.replace('["a", "a"]', '[]'))) == ['aws_db_instance.x["a"] was removed']


@pytest.mark.parametrize("expr", ["1 + 1", "true", "1.5", "var.missing", "local.loop"])
def test_unsupported_count(tmp_path, expr):
    prefix = "locals { loop=local.loop }\n"
    diff = _diff(tmp_path, prefix + db("count=1"), prefix + db(f"count={expr}"))
    assert gaps(diff) == ["aws_db_instance.x"] and not titles(diff)


def test_duplicate_default(tmp_path):
    old = 'variable "n" { default=1 }\n' * 2 + db("count=var.n")
    assert gaps(_diff(tmp_path, old, old.replace("default=1", "default=0"))) == ["aws_db_instance.x"]


def test_moved_singleton(tmp_path):
    move = 'moved { from=aws_db_instance.x to=aws_db_instance.x["a"] }'
    diff = _diff(tmp_path, db(), db("for_each={a=1}") + move)
    assert not titles(diff) and not gaps(diff)


@pytest.mark.parametrize("source,setting", [
    ('resource "aws_subnet" "s" { count=2 }', "count=length(aws_subnet.s)"),
    ('resource "aws_subnet" "s" { for_each={a=2} }', "for_each=aws_subnet.s"),
    ('data "aws_subnets" "s" { filter { values=["2"] } }', "count=length(data.aws_subnets.s.ids)"),
])
def test_collection_sources(tmp_path, source, setting):
    old = source + "\n" + db(setting)
    assert gaps(_diff(tmp_path, old, old.replace("2", "1"))) == ["aws_db_instance.x"]
    assert not gaps(_diff(tmp_path, old, old))


def test_other_attribute(tmp_path):
    old = 'resource "aws_subnet" "s" { count=2 tags={Name="old"} }\n' + db("count=length(aws_subnet.s)")
    assert not gaps(_diff(tmp_path, old, old.replace("old", "new")))


@pytest.mark.parametrize("source,setting,index", [
    ('variable "l" { type=list(string) default=LIST }', "count=length(var.l)", "[1]"),
    ('locals { l=LIST }', "count=length(local.l)", "[1]"),
    ('variable "s" { type=set(string) default=LIST }', "for_each=var.s", '["b"]'),
])
def test_literal_collections(tmp_path, source, setting, index):
    small, large = [source.replace("LIST", value) + "\n" + db(setting) for value in ('["a"]', '["a","b"]')]
    diff = _diff(tmp_path, small, large)
    assert not gaps(diff) and not titles(diff)
    assert decide(diff).decision is Decision.SAFE
    assert titles(_diff(tmp_path, large, small)) == [f"aws_db_instance.x{index} was removed"]


@pytest.mark.parametrize("before,after", [
    ("count=1", "count=2"),
    ('for_each=toset(["a"])', 'for_each=toset(["a","b"])'),
])
def test_length_of_growing_resource(tmp_path, before, after):
    old, new = (f'resource "aws_subnet" "s" {{ {body} }}\n' + db("count=length(aws_subnet.s)")
                for body in (before, after))
    assert decide(_diff(tmp_path, old, new)).decision is Decision.SAFE
    assert gaps(_diff(tmp_path, new, old)) == ["aws_db_instance.x"]
