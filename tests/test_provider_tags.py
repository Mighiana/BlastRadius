"""A bucket that only the default tags of its provider mark as sensitive."""

import json

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.parser.plan_parser import parse_plan
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import Decision, decide
from blastradius.security.rules import sensitive_tag

MARK = '{ DataClassification = "confidential", Team = "a" }'
BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "acme-b"\n%s}\n'
OPEN = 'resource "aws_s3_bucket_acl" "b" {\n  bucket = aws_s3_bucket.b.id\n  acl    = "%s"\n}\n'


def provider(tags, extra=""):
    return f'provider "aws" {{\n{extra}  default_tags {{\n    tags = {tags}\n  }}\n}}\n'


def parsed(folder, text):
    folder.mkdir(parents=True)
    (folder / "main.tf").write_text(text, encoding="utf-8")
    return parse_directory(folder)


def marker(config):
    return sensitive_tag(next(r for r in config.resources if r.type == "aws_s3_bucket"))


def answer(tmp_path, before, after):
    sides = [analyze(build_graph(parsed(tmp_path / name, text)), name) for name, text in (("before", before), ("after", after))]
    diff = compare(*sides)
    return decide(diff).decision, diff


CASES = {
    "written out": (provider(MARK) + BUCKET % "", True),
    "through a local": (provider("local.t") + f"locals {{\n  t = {MARK}\n}}\n" + BUCKET % "", True),
    "merged": (provider(f'merge({MARK}, {{ Env = "x" }})') + BUCKET % "", True),
    "a default of a variable": (provider("var.t") + f'variable "t" {{\n  default = {MARK}\n}}\n' + BUCKET % "", True),
    "beside own tags": (provider(MARK) + BUCKET % '  tags = { Team = "b" }\n', True),
    "own tag with the same key wins": (provider(MARK) + BUCKET % '  tags = { DataClassification = "public" }\n', False),
    "another provider": (provider(MARK, '  alias = "x"\n') + BUCKET % "", False),
    "the provider it names": (provider(MARK, '  alias = "x"\n') + BUCKET % "  provider = aws.x\n", True),
    "it names the other one": (provider(MARK) + 'provider "aws" {\n  alias = "x"\n}\n' + BUCKET % "  provider = aws.x\n", False),
    "merged with a value from elsewhere": (provider("merge(local.t, { Env = var.env })")
                                            + f'variable "env" {{}}\nlocals {{\n  t = {MARK}\n}}\n' + BUCKET % "", True),
    "no marker beside a value from elsewhere": (provider('merge({ Team = "a" }, { Env = var.env })') + 'variable "env" {}\n' + BUCKET % "", False),
    "no marker": (provider('{ Team = "a" }') + BUCKET % "", False),
}


@pytest.mark.parametrize("name", CASES)
def test_the_marker_of_the_provider(tmp_path, name):
    text, expected = CASES[name]
    config = parsed(tmp_path / "a", text)
    assert (marker(config) is not None) is expected
    assert not any(d.attribute == "tags" and d.code != "VARIABLE_DEFAULT_ASSUMED" for d in config.diagnostics)


def test_a_new_path_to_such_a_bucket_is_blocked(tmp_path):
    text = provider(MARK) + BUCKET % ""
    assert answer(tmp_path, text + OPEN % "private", text + OPEN % "public-read")[0] is Decision.BLOCK


def test_marking_and_unmarking_all_buckets_is_noticed(tmp_path):
    plain, marked = (provider(tags) + BUCKET % "" for tags in ('{ Team = "a" }', MARK))
    assert answer(tmp_path / "off", marked, plain)[0] is Decision.REVIEW
    public = OPEN % "public-read"
    assert answer(tmp_path / "on", plain + public, marked + public)[0] is not Decision.SAFE


def test_unread_default_tags_are_a_gap_only_where_they_matter(tmp_path):
    hidden = provider("var.t") + 'variable "t" {}\n'
    gaps = [d for d in parsed(tmp_path / "a", hidden + BUCKET % "").diagnostics if d.blocks_analysis]
    assert [(d.resource, d.attribute) for d in gaps] == [("aws_s3_bucket.b", "tags")]
    own = parsed(tmp_path / "b", hidden + BUCKET % '  tags = { Sensitive = "true" }\n')
    assert marker(own) and not [d for d in own.diagnostics if d.blocks_analysis]
    assert not [d for d in parsed(tmp_path / "c", hidden + 'resource "aws_vpc" "v" {}\n').diagnostics if d.attribute == "tags"]
    server = 'resource "aws_instance" "i" {\n  ami = "ami-1"\n  instance_type = "%s"\n}\n'
    assert answer(tmp_path / "d", hidden + BUCKET % "" + server % "t3.small", hidden + BUCKET % "" + server % "t3.large")[0] is Decision.SAFE


DYNAMIC = 'provider "aws" {\n  dynamic "default_tags" {\n    for_each = [1]\n    content {\n      tags = %s\n    }\n  }\n}\n'


@pytest.mark.parametrize("before, after", [
    *((provider('merge({ B = "1" }, { C = "2" })'), provider('merge({ B = "1" }, { "%s" = %s })' % key) + 'variable "k" {}\nvariable "env" {}\n')
      for key in (("${var.k}", "var.env"), ("Sens${var.k}", '"true"'))),
    (provider('{ Team = "a" }'), DYNAMIC % MARK), (DYNAMIC % MARK, provider('{ Team = "a" }')), (DYNAMIC % '{ Team = "a" }', DYNAMIC % MARK),
    (provider("var.a") + 'variable "a" {}\n', provider("var.b") + 'variable "a" {}\n'),
    (provider('{ Team = "a" }'), provider('{ (var.k) = "true" }') + 'variable "k" {}\n'),
    (provider('{ Team = "a" }'), provider('merge({ Team = "a" }, { Sensitive = var.s })') + 'variable "s" {}\n')],
    ids=["whole key in a merge", "part of a key in a merge", "dynamic added", "dynamic removed", "inside dynamic", "another variable", "a key from elsewhere", "a marker from elsewhere"])
def test_default_tags_that_nobody_can_read_are_never_safe(tmp_path, before, after):
    text = BUCKET % "" + OPEN % "public-read"
    assert answer(tmp_path, before + text, after + text)[0] is not Decision.SAFE


def test_an_assumed_default_is_named(tmp_path):
    config = parsed(tmp_path / "a", CASES["a default of a variable"][0])
    assert any(d.code == "VARIABLE_DEFAULT_ASSUMED" and d.attribute == "tags" for d in config.diagnostics)


def test_a_bucket_in_a_module_gets_the_tags_of_the_provider_above(tmp_path):
    (tmp_path / "a" / "m").mkdir(parents=True)
    (tmp_path / "a" / "m" / "main.tf").write_text(BUCKET % "", encoding="utf-8")
    (tmp_path / "a" / "main.tf").write_text(provider(MARK) + provider('{ Team = "x" }', '  alias = "x"\n')
                                          + 'module "m" {\n  source = "./m"\n}\n', encoding="utf-8")
    assert marker(parse_directory(tmp_path / "a"))
    (tmp_path / "a" / "main.tf").write_text(provider(MARK) + provider('{ Team = "x" }', '  alias = "x"\n')
                                          + 'module "m" {\n  source = "./m"\n  providers = { aws = aws.x }\n}\n', encoding="utf-8")
    assert not marker(parse_directory(tmp_path / "a"))


def _plan(tags, every):
    values = {"bucket": "acme-b", "tags": tags, "tags_all": every}
    entry = {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b"}
    return {"format_version": "1.2", "terraform_version": "1.9.0",
            "planned_values": {"root_module": {"resources": [{**entry, "values": values}]}},
            "resource_changes": [{**entry, "change": {"actions": ["create"], "before": None, "after": values, "after_unknown": {"id": True}}}],
            "configuration": {"root_module": {"resources": [{**entry, "expressions": {"bucket": {"constant_value": "acme-b"}}}]}}}


@pytest.mark.parametrize("tags", [None, {"Team": "b"}])
def test_a_plan_and_its_reduced_form(tags):
    every = {"DataClassification": "confidential", "Owner": "private-name", **(tags or {})}
    plan = _plan(tags, every)
    reduced = reduce_plan(plan)
    assert marker(parse_plan(plan)) == marker(parse_plan(reduced)) == 'DataClassification = "confidential"'
    assert "private-name" not in json.dumps(reduced)   # other default tags stay out
    assert marker(parse_plan(_plan(tags, tags or {}))) is None


def test_a_tag_that_terraform_marks_as_sensitive_stays_out_of_the_reduced_plan():
    plan = _plan({"DataClassification": "confidential"}, {"DataClassification": "confidential"})
    plan["planned_values"]["root_module"]["resources"][0]["sensitive_values"] = {"tags": {"DataClassification": True}, "tags_all": {}}
    plan["resource_changes"][0]["change"]["after_sensitive"] = {"tags": {"DataClassification": True}, "tags_all": {}}
    reduced = reduce_plan(plan)
    assert "confidential" not in json.dumps(reduced)
    assert any(d.code == "SENSITIVE_PLAN_VALUE" for d in parse_plan(reduced).diagnostics)


def test_optional_object_default(tmp_path):
    bucket = BUCKET % "  tags = var.t\n"

    def config(value):
        return ('variable "t" {\n  type = object({ Sensitive = optional(string, "' + value + '") })\n'
                '  default = {}\n}\n' + bucket + OPEN % "public-read")

    assert answer(tmp_path, config("false"), config("true"))[0] is Decision.REVIEW


def test_discarded_object_attribute(tmp_path):
    text = ('variable "t" {\n  type = object({ Team = string })\n  default = ' + MARK + '\n}\n'
            + BUCKET % "  tags = var.t\n")
    assert answer(tmp_path, text + OPEN % "private", text + OPEN % "public-read")[0] is Decision.REVIEW
