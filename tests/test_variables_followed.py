"""Variables and locals beside parts that are not read: who uses a changed one decides, not that there is one."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.graph.inherited import UNSEEN_VALUES
from blastradius.parser.blocks import read_blocks
from blastradius.parser.harmless import neutral_tags
from blastradius.parser.terraform_parser import parse_directory
from blastradius.parser.traced import split_arguments, changed_sources, retagged
from blastradius.security.decision import Decision, decide
from blastradius.server.analysis import analyze_input
from blastradius.server.schemas import AnalysisInput
from tests.test_inherited import _repo_result

# A usual project: a server and its rule, and a load balancer and a scaling policy that are not read.
PROJECT = {
    "variables.tf": '''variable "region" {
  type    = string
  default = "eu-central-1"
}
variable "environment" {
  type = string
}
variable "instance_type" {
  type    = string
  default = "t3.small"
}
variable "vpc_id" {
  type = string
}
variable "subnet_ids" {
  type = list(string)
}
variable "tags" {
  type    = map(string)
  default = {}
}
variable "log_days" {
  type    = number
  default = 14
}
variable "office_cidr" {
  type    = string
  default = "203.0.113.0/24"
}
''',
    "prod.tfvars": '''environment = "prod"
vpc_id      = "vpc-0abc"
subnet_ids  = ["subnet-1", "subnet-2"]
instance_type = "t3.medium"
''',
    "main.tf": '''provider "aws" {
  region = var.region
}
locals {
  name = "shop-${var.environment}"
  tags = merge(var.tags, { Project = "shop" })
}
resource "aws_security_group" "web" {
  name   = "${local.name}-web"
  vpc_id = var.vpc_id
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.office_cidr]
  }
  tags = merge(local.tags, { Name = "web" })
}
resource "aws_instance" "web" {
  ami                    = "ami-0123456789abcdef0"
  instance_type          = var.instance_type
  subnet_id              = var.subnet_ids[0]
  vpc_security_group_ids = [aws_security_group.web.id]
  tags = {
    Name = "${local.name}-web"
    Team = "shop"
  }
}
resource "aws_lb" "front" {
  name               = local.name
  internal           = true
  load_balancer_type = "application"
  subnets            = var.subnet_ids
}
resource "aws_autoscaling_policy" "cpu" {
  name                   = "${local.name}-cpu"
  autoscaling_group_name = "shop"
  scaling_adjustment     = 1
  adjustment_type        = "ChangeInCapacity"
}
resource "aws_cloudwatch_log_group" "app" {
  name              = "/shop/${var.environment}"
  retention_in_days = var.log_days
}
''',
}
M, V, P = ("main.tf", "variables.tf", "prod.tfvars")
EVERYDAY = {   # name: (safe?, [(file, old, new)])
 "tag of a server": (True, [(M, 'Team = "shop"', 'Team = "sales"')]),
 "tag with a variable": (True, [(M, 'Name = "${local.name}-web"\n    Team', 'Name = "${local.name}-server"\n    Team')]),
 "tag in merge": (True, [(M, '{ Name = "web" }', '{ Name = "web-new" }')]),
 "tag in shared local": (True, [(M, '{ Project = "shop" }', '{ Project = "shop2" }')]),
 "size default": (True, [(V, '"t3.small"', '"t3.large"')]),
 "size tfvars": (True, [(P, 't3.medium', 't3.large')]),
 "size literal": (True, [(M, 'var.instance_type', '"t3.large"')]),
 "log days default": (True, [(V, 'default = 14', 'default = 30')]),
 "log days literal": (False, [(M, 'var.log_days', '30')]),
 "new empty bucket": (True, [(M, 'resource "aws_lb"', 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\nresource "aws_lb"')]),
 "new bucket var name": (True, [(M, 'resource "aws_lb"', 'resource "aws_sqs_queue" "q" {\n  name = "${local.name}-q"\n}\nresource "aws_lb"')]),
 "description of variable": (True, [(V, 'variable "log_days" {', 'variable "log_days" {\n  description = "Days"')]),
 "unused new variable": (True, [(V, 'variable "log_days" {', 'variable "extra" {\n  default = 1\n}\nvariable "log_days" {')]),
 "office default changed": (False, [(V, '203.0.113.0/24', '198.51.100.0/24')]),
 "office default open": (False, [(V, '203.0.113.0/24', '0.0.0.0/0')]),
 "office open in tfvars": (False, [(P, 'environment', 'office_cidr = "0.0.0.0/0"\nenvironment')]),
 "vpc tfvars": (False, [(P, 'vpc-0abc', 'vpc-0def')]),
 "lb internal": (False, [(M, 'internal           = true', 'internal           = false')]),
 "environment tfvars": (False, [(P, '"prod"', '"dev"')]),
 "tag sensitive": (False, [(M, 'Team = "shop"', 'Sensitive = "true"')]),
}


def judge(tmp_path: Path, before: dict[str, str], after: dict[str, str]):
    sides = []
    for label, files in (("before", before), ("after", after)):
        folder = tmp_path / label
        folder.mkdir(parents=True)
        for name, text in files.items():
            (folder / name).write_text(text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), label))
    diff = compare(*sides)
    return diff, decide(diff).decision


def edited(files: dict[str, str], edits) -> dict[str, str]:
    files = dict(files)
    for name, old, new in edits:
        assert files[name].count(old) == 1, old
        files[name] = files[name].replace(old, new)
    return files


@pytest.mark.parametrize("name", list(EVERYDAY))
def test_everyday_changes_in_a_project_with_variables(tmp_path, name):
    safe, edits = EVERYDAY[name]
    after = edited(PROJECT, edits)
    diff, decision = judge(tmp_path, PROJECT, after)
    assert not diff.complete
    assert decision is (Decision.SAFE if safe else Decision.REVIEW)
    # Git mode reads the same files.
    (tmp_path / "git").mkdir()
    result = _repo_result(tmp_path / "git", *({f"infra/{n}": text for n, text in files.items()} for files in (PROJECT, after)))
    assert result["decision"] == decision.value


def test_the_result_says_what_is_not_seen(tmp_path):
    diff, _ = judge(tmp_path, PROJECT, edited(PROJECT, EVERYDAY["tag of a server"][1]))
    note, = (d for d in diff.after.diagnostics if d.code == UNSEEN_VALUES)
    assert not note.blocks_analysis and "var.environment, var.subnet_ids" in note.message and "-var" in note.message


HEAD = '''variable "a" {
  default = "x"
}
variable "k" {
  default = "Zone"
}
variable "n" {
  default = 2
}
variable "t" {
  type    = map(string)
  default = {}
}
locals {
  one = var.a
  two = "${local.one}-2"
  tags = merge(var.t, { Team = "a" })
}
resource "aws_instance" "w" {
  ami           = "ami-1"
  instance_type = "t3.small"
  tags = { Team = "a" }
}
'''
LB = 'resource "aws_lb" "f" {\n  name = "f"\n  internal = true\n  %s\n}\n'
DEF = ('default = "x"', 'default = "y"'); TEAM = ('tags = { Team = "a" }', 'tags = { Team = "b" }')
LT = ('merge(var.t, { Team = "a" })', 'merge(var.t, { Team = "b" })')
VARIABLE_FILE_NAME = 'variable "p" {\n  default = "./p.json"\n}\n'
NEVER_SAFE = {   # name: (more text, edits, variable file before, and after)
 "direct": (LB % "x = var.a", [DEF]), "through locals": (LB % "x = local.two", [DEF]),
 "bracket": (LB % 'x = local["two"]', [DEF]), "paren": (LB % 'x = (var).a', [DEF]),
 "tfvars": (LB % "x = var.a", [], '', 'a = "z"'), "tfvars removed": (LB % "x = var.a", [], 'a = "z"', None),
 "tfvars broken": (LB % "x = var.a", [], '', 'a = '), "tfvars locals": (LB % "x = local.two", [], 'a = "q"', 'a = "z"'),
 "count": (LB % "count = var.n", [('default = 2', 'default = 3')]),
 "for_each": (LB % "for_each = local.tags", [LT]),
 "dynamic": (LB % 'dynamic "listener" {\n    for_each = var.t\n    content {\n      p = listener.value\n    }\n  }', [], '', 't = { a = "1" }'),
 "module arg": (LB % "" + 'module "m" {\n  source = "a/b/aws"\n  version = "1.0.0"\n  x = var.a\n}\n', [DEF]),
 "data": (LB % "" + 'data "aws_vpc" "v" {\n  id = var.a\n}\n', [DEF]),
 "provider": (LB % "" + 'provider "aws" {\n  region = var.a\n}\n', [DEF]),
 "output": (LB % "" + 'output "o" {\n  value = var.a\n}\n', [DEF]),
 "nested block": (LB % "access_logs {\n    bucket = var.a\n  }", [DEF]),
 "tags whole default": (LB % "tags = var.t", [('default = {}', 'default = { Sensitive = "true" }')]),
 "tags whole tfvars": (LB % "tags = var.t", [], '', 't = { Sensitive = "true" }'),
 "tags merged tfvars": (LB % 'tags = merge(var.t, { Name = "a" })', [], '', 't = { Sensitive = "true" }'),
 "sensitive in local": (LB % "tags = local.tags", [('{ Team = "a" })', '{ Team = "a", Sensitive = "true" })')]),
 "order": (LB % 'tags = merge(var.t, { Sensitive = "true" })', [('merge(var.t, { Sensitive = "true" })', 'merge({ Sensitive = "true" }, var.t)')]),
 "computed key": (LB % 'tags = { (var.k) = "a" }', [('(var.k) = "a"', '(var.k) = "b"')]),
 "computed key default": (LB % 'tags = { (var.k) = "a" }', [('"Zone"', '"Sensitive"')]),
 "computed key text": (LB % 'tags = { "${var.k}" = "a" }', [('"Zone"', '"Sensitive"')]),
 "layer dropped": (LB % 'tags = merge(var.t, { Name = "a" })', [('merge(var.t, { Name = "a" })', '{ Name = "a" }')]),
 "expansion": (LB % 'tags = merge([var.t, { Name = "a" }]...)', [('Name = "a" }]', 'Name = "b" }]')]),
 "for tags": (LB % 'tags = { for k, v in local.tags : k => v }', [LT]),
 "conditional": (LB % 'tags = var.a == "x" ? { Name = "a" } : { Sensitive = "true" }', [DEF]),
 "sensitive value": (LB % 'tags = { Sensitive = var.a }', [DEF]), "sensitive local": (LB % 'tags = { Sensitive = local.two }', [DEF]),
 "tag read by index": (LB % 'x = local.tags["Team"]', [LT]), "tag read by name": (LB % 'x = local.tags.Team', [LT]),
 "tag from data": (LB % "" + 'data "aws_vpc" "v" {\n}\n', [('tags = { Team = "a" }', 'tags = { Team = data.aws_vpc.v.id }')]),
 "tag from file": (LB % "", [('tags = { Team = "a" }', 'tags = { Team = file("x") }')]),
 "tag undeclared": (LB % "", [('tags = { Team = "a" }', 'tags = { Team = var.nope }')]),
 "policy variable": (LB % "policy = var.a", [TEAM]), "policy via local": (LB % "policy = local.one", [TEAM]),
 "script variable": (LB % "user_data = var.a", [TEAM]), "script encoded": (LB % "user_data = base64encode(var.a)", [TEAM]),
 "filter variable": (LB % "" + 'data "aws_instances" "i" {\n  filter {\n    name = var.a\n    values = ["a"]\n  }\n}\n', [TEAM]),
 "filter via local": (LB % "" + 'data "aws_instances" "i" {\n  filter {\n    name = local.one\n    values = ["a"]\n  }\n}\n', [TEAM]),
 "condition variable": (LB % "" + 'data "aws_iam_policy_document" "i" {\n  statement {\n    condition {\n      test = "StringEquals"\n      variable = var.a\n      values = ["a"]\n    }\n  }\n}\n', [TEAM]),
 "condition key": (LB % 'policy = jsonencode({ Condition = { StringEquals = { (var.a) = "a" } } })', [TEAM]),
 "server count to zero": ('resource "aws_ecs_service" "s" {\n  desired_count = var.n\n}\n', [('default = 2', 'default = 0')]),
 "server count tfvars": ('resource "aws_ecs_service" "s" {\n  desired_count = var.n\n}\n', [], 'n = 1', 'n = 0'),
 "count other variable": ('resource "aws_ecs_service" "s" {\n  desired_count = 2\n}\n', [('desired_count = 2', 'desired_count = var.n')]),
 "literal to variable": (LB % "", [('internal = true', 'internal = var.a')]),
 "file in tfvars": (LB % "x = var.a", [TEAM], 'a = "./p.json"', 'a = "./p.json"'),
 "file in default": (VARIABLE_FILE_NAME + LB % "x = var.p", [TEAM]),
 "size also in rule": (LB % "x = var.a", [('instance_type = "t3.small"', 'instance_type = var.a'), DEF]),
 "size read": (LB % "x = aws_instance.w.instance_type", [('instance_type = "t3.small"', 'instance_type = var.a')]),
 "type of variable": (LB % "x = var.a", [('variable "a" {', 'variable "a" {\n  type = list(string)')]),
 "new local resource": (LB % "", [('one = var.a', 'one = var.a\n  three = aws_lb.f.arn')]),
 "local module": (LB % "" + 'module "m" {\n  source = "./m"\n  x = var.a\n}\n', [TEAM]),
 "default tags whole": (LB % "" + 'provider "aws" {\n  default_tags {\n    tags = var.t\n  }\n}\n', [], '', 't = { Sensitive = "true" }'),
 "new bucket unknown tags": (LB % "", [('resource "aws_lb"', 'resource "aws_sqs_queue" "q" {\n  tags = var.t\n}\nresource "aws_lb"')]),
 "new bucket policy": (LB % "", [('resource "aws_lb"', 'resource "aws_sqs_queue" "q" {\n  policy = var.a\n}\nresource "aws_lb"')]),
}


def pair(more, edits, *files):
    before = {M: HEAD + more, **({"terraform.tfvars": files[0]} if files and files[0] else {})}
    after = edited(before, [(M, *edit) for edit in edits])
    if len(files) > 1:
        after.pop("terraform.tfvars", None)
        after |= {"terraform.tfvars": files[1]} if files[1] is not None else {}
    return before, after


@pytest.mark.parametrize("name", list(NEVER_SAFE))
def test_a_change_that_reaches_more_than_sizes_and_tags_needs_review(tmp_path, name):
    before, after = pair(*NEVER_SAFE[name])
    assert before != after or name.startswith("file in")
    assert judge(tmp_path, before, after)[1] is not Decision.SAFE


SAFE_BESIDE = {
    "a variable that stays": (LB % "x = var.a", [TEAM]),
    "a variable without a default": (LB % "x = var.q" + 'variable "q" {}\n', [TEAM]),
    "the same variable file": (LB % "x = var.a", [TEAM], 'a = "z"', 'a = "z"'),
    "one tag on top of unknown ones": (LB % 'tags = merge(var.t, { Name = "a" })', [('Name = "a"', 'Name = "b"')]),
    "one tag more": (LB % "tags = var.t", [("tags = var.t", 'tags = merge(var.t, { Name = "b" })')]),
    "a tag of the local": (LB % "tags = local.tags", [LT]),
    "a tag from a variable": (LB % "tags = { Name = local.two }", [DEF]),
    "tags of the provider": (LB % "" + 'provider "aws" {\n  region = "eu-west-1"\n  default_tags {\n    tags = local.tags\n  }\n}\n', [LT]),
    "a number of copies": ('resource "aws_ecs_service" "s" {\n  desired_count = var.n\n}\n', [("default = 2", "default = 3")]),
    "a policy that names a variable": (LB % 'policy = jsonencode({ Resource = "arn:aws:s3:::${var.a}/*" })', [TEAM]),
    "a pinned module": (LB % "" + 'module "m" {\n  source = "a/b/aws"\n  version = "1.0.0"\n  x = var.a\n}\n', [TEAM]),
    "a new resource with known tags": (LB % "", [('resource "aws_lb"', 'resource "aws_sqs_queue" "q" {\n  tags = { Name = local.two }\n}\nresource "aws_lb"')]),
    "an unused variable goes": (LB % "", [('variable "k" {\n  default = "Zone"\n}\n', "")]),
}


@pytest.mark.parametrize("name", list(SAFE_BESIDE))
def test_a_harmless_change_beside_variables_is_safe(tmp_path, name):
    diff, decision = judge(tmp_path, *pair(*SAFE_BESIDE[name]))
    assert not diff.complete and decision is Decision.SAFE


def test_the_split_respects_strings_and_brackets():
    assert split_arguments('a, {b = "x,y", c = "${f("q,}", 1)}"}, [1, 2]') == ["a", '{b = "x,y", c = "${f("q,}", 1)}"}', "[1, 2]"]
    assert split_arguments(r'"a\",b", "$${c", d') == [r'"a\",b"', '"$${c"', "d"]
    assert [split_arguments(text) for text in ('"a', "(a", "a)", "[a)", '"${a"')] == [None] * 5


def test_random_tags_against_a_calculation():
    """Whenever a tag change is called harmless, no other key differs, whatever the variables hold."""
    rng = random.Random(7)
    keys, meant = ["Name", "Team", "Zone"], ["Sensitive", "DataClass"]
    harmless = 0

    def written(depth=0):
        """(text, function of the variables) of a random tag expression."""
        kind = rng.choice(["map", "map", "var", "merge", "local"] if depth < 3 else ["map", "var"])
        if kind == "var":
            name = rng.choice(["t", "u"])
            return f"var.{name}", lambda values: values[name]
        if kind == "local":
            return "local.base", lambda values: {**values["t"], "Name": "base"}
        if kind == "map":
            found = {key: rng.choice("ab") for key in rng.sample(keys + meant, rng.randint(0, 2))}
            return "{" + ", ".join(f'{k} = "{v}"' for k, v in found.items()) + "}", lambda values: found
        parts = [written(depth + 1) for _ in range(rng.randint(1, 3))]
        return ("merge(" + ", ".join(text for text, _ in parts) + ")",
                lambda values: {k: v for _, part in parts for k, v in part(values).items()})

    blocks = read_blocks([("main.tf", {"variable": [{'"t"': {}}, {'"u"': {}}],
                                       "locals": [{"base": '${merge(var.t, {Name = "base"})}'}]})])
    for _ in range(4000):
        (old, old_value), (new, new_value) = written(), written()
        answer = retagged("${" + old + "}", "${" + new + "}", blocks, blocks, set())
        for _ in range(4):
            values = {name: {key: rng.choice("abc") for key in rng.sample(keys + meant, rng.randint(0, 3))} for name in "tu"}
            was, now = old_value(values), new_value(values)
            assert answer is not None and neutral_tags(was, now) and (answer or was == now) or answer is None, (old, new, values)
        harmless += answer is not None
    assert harmless > 200


def test_a_changed_source_is_followed_through_locals():
    def side(default, description="a"):
        return read_blocks([("main.tf", {
            "variable": [{'"a"': {"default": default, "description": json.dumps(description)}}, {'"b"': {}}],
            "locals": [{"one": "${var.a}", "two": '"${local.one}-x"', "three": "${var.b}"}]})])

    assert changed_sources(side(1), side(2)) == {"var.a", "local.one", "local.two"}
    assert changed_sources(side(1), side(1, "b")) == set()


# --- files elsewhere in the repository that can give the variables other values

_VALUES = '''variable "internal" {
  type    = bool
  default = true
}
variable "team" {
  default = "a"
}
resource "aws_lb" "web" {
  name     = "web"
  internal = var.internal
  subnets  = ["subnet-1", "subnet-2"]
  tags     = { Team = var.team }
}
resource "aws_s3_bucket" "data" {
  bucket = "acme-data"
  tags   = { Team = var.team }
}
'''
_WORKFLOW = "steps:\n  - run: ./apply.sh -var internal=true\n"
OUTSIDE = {
    "variable-file": ("env/prod.tfvars", "internal = true\n", "internal = false\n"),
    "variable-file-json": ("env/prod.tfvars.json", '{"internal": true}', '{"internal": false}'),
    "new-variable-file": ("env/prod.tfvars", None, "internal = false\n"),
    "removed-variable-file": ("env/prod.tfvars", "internal = true\n", None),
    "workflow-flag": (".github/workflows/deploy.yml", _WORKFLOW, _WORKFLOW.replace("true", "false")),
    "flag-is-new": (".github/workflows/deploy.yml", "steps:\n  - run: ./apply.sh\n", _WORKFLOW.replace("true", "false")),
    "flag-is-gone": (".github/workflows/deploy.yml", _WORKFLOW, "steps:\n  - run: ./apply.sh\n"),
    "environment": ("deploy.sh", "export TF_VAR_internal=true", "export TF_VAR_internal=false"),
    "environment-file": (".env.production", "A=1", "A=2"),
    "workspace": ("Makefile", "a:\n\tterraform workspace select prod", "a:\n\tterraform workspace select dev"),
    "terragrunt": ("live/terragrunt.hcl", "inputs = {}", "inputs = { internal = false }"),
    "terragrunt-reads-yaml": ("live/env.yaml", "internal: true", "internal: false"),
    "other-suffix": ("env/prod.vars", "internal = true", "internal = false"),
    "name-with-a-newline": ("env/a\nb.tfvars", "internal = true\n", "internal = false\n"),
}


def _outside(path, old, new, terraform=_VALUES):
    return ({"infra/main.tf": terraform} | ({} if old is None else {path: old}),
            {"infra/main.tf": terraform.replace('default = "a"', 'default = "b"')} | ({} if new is None else {path: new}))


@pytest.mark.parametrize("name", sorted(OUTSIDE))
def test_a_changed_file_elsewhere_that_can_set_variables_keeps_the_review(tmp_path, name):
    before, after = _outside(*OUTSIDE[name])
    if name == "terragrunt-reads-yaml":
        for side in (before, after):
            side["live/terragrunt.hcl"] = 'inputs = yamldecode(file("env.yaml"))'
    result = _repo_result(tmp_path, before, after)
    assert result["decision"] == "REVIEW REQUIRED" and not result["change_analysis_complete"]
    assert "VARIABLE_VALUES_CAN_DIFFER" in json.dumps(result)


_CALL = 'module "app" {\n  source   = "%s"\n  internal = %s\n}\n'


@pytest.mark.parametrize("caller, extra", [
    ({"live/main.tf": _CALL % ("../infra", "true")}, ("live/main.tf", _CALL % ("../infra", "false"))),
    ({"live/main.tf": _CALL % ("..//infra/", "var.x"), "live/variables.tf": 'variable "x" {\n  default = true\n}\n'},
     ("live/variables.tf", 'variable "x" {\n  default = false\n}\n')),
    ({"stack/main.tf": _CALL % ("../infra", "var.x"), "live/main.tf": 'module "s" {\n  source = "../stack"\n  x = true\n}\n'},
     ("live/main.tf", 'module "s" {\n  source = "../stack"\n  x = false\n}\n')),
    ({"live/main.tf.json": '{"module": {"app": {"source":\n "../infra", "internal": true}}}'},
     ("live/main.tf.json", '{"module": {"app": {"source":\n "../infra", "internal": false}}}')),
    ({"live/main.tf": _CALL % ("../infra", "true")}, ("live/main.tf", None)),
], ids=["caller", "variables-of-the-caller", "caller-of-the-caller", "json", "caller-is-gone"])
def test_a_folder_that_is_called_as_a_module_gets_its_values_from_the_caller(tmp_path, caller, extra):
    before, after = _outside(extra[0], caller[extra[0]], extra[1])
    result = _repo_result(tmp_path, {**caller, **before}, {**{k: v for k, v in caller.items() if k != extra[0]}, **after})
    assert result["decision"] == "REVIEW REQUIRED" and "VARIABLE_VALUES_CAN_DIFFER" in json.dumps(result)


def test_a_change_elsewhere_matters_only_when_it_can_reach_the_caller(tmp_path):
    """`live` calls the folder and a module that gives it a name; `stage` and the module below the folder do neither."""
    fixed = {"live/main.tf": _CALL % ("../infra", "module.names.internal") + 'module "names" {\n  source = "../names"\n}\n'}
    results = {}
    for path in ("names/outputs.tf", "stage/main.tf", "read/main.tf", "computed/main.tf"):
        before, after = _outside(path, 'output "internal" {\n  value = true\n}\n', 'output "internal" {\n  value = false\n}\n')
        (tmp_path / path.split("/")[0]).mkdir()
        if path == "read/main.tf":   # the caller reads a Terraform file as a text
            fixed["live/locals.tf"] = 'locals {\n  text = file("${path.module}/../read/main.tf")\n}\n'
        if path == "computed/main.tf":
            fixed["live/locals.tf"] = "locals {\n  text = file(var.name)\n}\n"
        results[path] = _repo_result(tmp_path / path.split("/")[0], {**fixed, **before}, {**fixed, **after})
    assert results["stage/main.tf"]["decision"] == "SAFE TO MERGE"
    assert results["read/main.tf"]["decision"] == results["computed/main.tf"]["decision"] == "REVIEW REQUIRED"
    asks = results["names/outputs.tf"]
    assert asks["decision"] == "REVIEW REQUIRED"
    assert [place["address"] for place in asks["places_to_look"]] == ["names/outputs.tf"]   # the file that changed


def test_other_terraform_that_calls_another_module_does_not_matter(tmp_path):
    call = _CALL % ("../modules/app", "%s")
    assert _repo_result(tmp_path, *_outside("live/main.tf", call % "true", call % "false"))["decision"] == "SAFE TO MERGE"


@pytest.mark.parametrize("path, old, new", [
    ("src/app.py", "print(1)", "print(2)"), ("README.md", "a", "terraform apply -var x=1"),
    ("package.json", "{}", '{"name": "x"}'), ("config/a.yaml", "a: 1", "a: 2"), ("other/main.tf", "", 'variable "internal" {}'),
    ("env/prod.tfvars", "internal = true\n", "internal = true\n"),
], ids=["code", "readme", "json", "yaml", "other-terraform", "same-variable-file"])
def test_other_changed_files_do_not_matter(tmp_path, path, old, new):
    result = _repo_result(tmp_path, *_outside(path, old, new))
    assert result["decision"] == "SAFE TO MERGE"
    assert "VARIABLE_VALUES_CAN_DIFFER" not in json.dumps(result)


def test_without_variables_a_variable_file_elsewhere_does_not_matter(tmp_path):
    plain = 'resource "aws_lb" "web" {\n  internal = true\n}\nresource "aws_s3_bucket" "data" {\n  bucket = "acme-data"\n  tags = { Team = "TEAM" }\n}\n'
    result = _repo_result(tmp_path, {"infra/main.tf": plain, "env/prod.tfvars": "a = 1\n"},
                          {"infra/main.tf": plain.replace("TEAM", "b"), "env/prod.tfvars": "a = 2\n"})
    assert result["decision"] == "SAFE TO MERGE"


def test_a_default_that_another_file_can_override_is_not_settled(tmp_path):
    """The rule itself uses the variable, and there is no part outside coverage."""
    rule = '''variable "cidr" {
  default = "10.0.0.0/8"
}
resource "aws_security_group" "w" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.cidr]
  }
}
resource "aws_s3_bucket" "data" {
  bucket = "acme-data"
  tags   = { Team = "TEAM" }
}
'''
    before = {"infra/main.tf": rule, "env/prod.tfvars": 'cidr = "10.0.0.0/8"\n'}
    changed = rule.replace("TEAM", "b")
    for name, value, decision in (("same", "10.0.0.0/8", "SAFE TO MERGE"), ("open", "0.0.0.0/0", "REVIEW REQUIRED")):
        folder = tmp_path / name
        folder.mkdir()
        result = _repo_result(folder, before, {"infra/main.tf": changed, "env/prod.tfvars": f'cidr = "{value}"\n'})
        assert result["decision"] == decision, name


def test_variable_files_in_folders_that_start_with_a_dot_count_in_both_modes(tmp_path):
    changed = _VALUES.replace('default = "a"', 'default = "b"')
    before, after = {"main.tf": _VALUES}, {"main.tf": changed, ".env/prod.tfvars": "internal = false\n"}
    sides = []
    for name, files in (("before", before), ("after", after)):
        for path, text in files.items():
            file = tmp_path / name / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(text)
        sides.append(analyze(build_graph(parse_directory(tmp_path / name)), name))
    assert decide(compare(*sides)).decision is Decision.REVIEW
    result = _repo_result(tmp_path / "before", *({f"infra/{path}": text for path, text in files.items()} for files in (before, after)))
    assert result["decision"] == "REVIEW REQUIRED"


def test_the_hosted_service_uses_the_same_rule(tmp_path):
    before, after = (files["infra/main.tf"] for files in _outside("x", None, None))
    for can_differ, decision in ((False, "SAFE TO MERGE"), (True, "REVIEW REQUIRED")):
        folder = tmp_path / str(can_differ)
        folder.mkdir()
        payload = AnalysisInput(project_id="p", before_files={"main.tf": before}, after_files={"main.tf": after},
                                values_can_differ=can_differ)
        assert analyze_input(payload, folder, 1000)["decision"] == decision
