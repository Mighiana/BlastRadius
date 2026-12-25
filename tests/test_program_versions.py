"""A new version of a program, or of the AWS provider, opens nothing itself. The report says that it is not checked."""

import io
import json
import subprocess

import pytest

from blastradius.cli import run
from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.parser.program import locked_versions, new_program, newer_provider
from blastradius.report import build_pr_comment
from blastradius.security.decision import Decision, decide

TASK, FUNCTION = "aws_ecs_task_definition", "aws_lambda_function"
DIGEST = "@sha256:" + "a" * 64


def _files(tmp_path, before, after):
    sides = []
    for name, text in (("before", before), ("after", after)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(tmp_path / name)), name))
    return compare(*sides)


def _task(image, more=""):
    return ('variable "tag" {\n  default = "1"\n}\nvariable "repo" {\n  default = "acme"\n}\nlocals {\n  v = "1"\n}\n'
            f'resource "{TASK}" "t" {{\n  family = "app"\n  container_definitions = jsonencode([{{\n    name  = "app"\n'
            f'    image = {image}\n{more}  }}])\n}}\n')


@pytest.mark.parametrize(("old", "new", "safe"), [
    ('"acme/app:1"', '"acme/app:2"', True),
    ('"acme/app:1"', f'"acme/app:1{DIGEST}"', True),
    ('"acme/app"', '"acme/app:2"', True),
    ('"${aws_ecr_repository.r.repository_url}:1"', '"${aws_ecr_repository.r.repository_url}:2"', True),
    ('"acme/app:${var.tag}"', '"acme/app:${local.v}"', True),
    ('"localhost:5000/app:1"', '"localhost:5000/app:2"', True),
    ('"localhost:5000/app"', '"localhost:6000/app"', False),
    ('"acme/app:1"', '"evil/app:1"', False),
    ('"acme/app:1"', '"registry.example.com/acme/app:1"', False),
    ('"${aws_ecr_repository.r.repository_url}:1"', '"${aws_ecr_repository.other.repository_url}:1"', False),
    ('"acme/app:1"', "aws_ssm_parameter.image.value", False),
    ('"acme/app:1"', '"acme/app:${aws_ssm_parameter.image.value}"', False),
])
def test_an_image(tmp_path, old, new, safe):
    diff = _files(tmp_path, _task(old), _task(new))
    result = decide(diff)
    assert result.decision is (Decision.SAFE if safe else Decision.REVIEW)
    assert ("What the new program does is not checked." in result.headline) is safe
    if safe:
        report = build_pr_comment(diff, result).replace("\\", "")
        assert f"{TASK}.t" in report and "is not checked" in report


@pytest.mark.parametrize("more", [
    '    command = ["sh"]\n', "    privileged = true\n", "    portMappings = [{ containerPort = 22 }]\n",
    '    secrets = [{ name = "A", valueFrom = "arn:aws:ssm:eu-west-1:111122223333:parameter/a" }]\n',
    '    environment = [{ name = "A", value = "b" }]\n', '    command = ["sh", "-c", "image = \\"a:1\\""]\n'])
def test_an_image_with_something_else(tmp_path, more):
    assert decide(_files(tmp_path, _task('"acme/app:1"'), _task('"acme/app:2"', more))).decision is Decision.REVIEW


def test_a_text_that_looks_like_an_image_is_compared(tmp_path):
    more = '    command = ["sh", "-c", "image = \\"a:%s\\""]\n'
    assert decide(_files(tmp_path, _task('"acme/app:1"', more % 1), _task('"acme/app:1"', more % 2))).decision is Decision.REVIEW


@pytest.mark.parametrize(("name", "safe"), [("tag", True), ("repo", False)])
def test_a_variable_in_an_image(tmp_path, name, safe):
    text = _task('"${var.repo}/app:${var.tag}"')
    value = {"tag": '"1"', "repo": '"acme"'}[name]
    changed = text.replace(f"default = {value}", 'default = "other"', 1)
    assert decide(_files(tmp_path, text, changed)).decision is (Decision.SAFE if safe else Decision.REVIEW)


def test_a_json_text(tmp_path):
    text = f'resource "{TASK}" "t" {{\n  container_definitions = <<EOF\n[{{"name": "app", "image": "acme/app:1", "privileged": false}}]\nEOF\n}}\n'
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    assert decide(_files(tmp_path / "a", text, text.replace("app:1", "app:2"))).decision is Decision.SAFE
    assert decide(_files(tmp_path / "b", text, text.replace("app:1", "app:2").replace("false", "true"))).decision is Decision.REVIEW


@pytest.mark.parametrize(("name", "was", "now", "safe"), [
    ("runtime", '"python3.12"', '"python3.13"', True),
    ("runtime", '"python3.12"', "${aws_ssm_parameter.r.value}", False),
    ("filename", '"a.zip"', '"b.zip"', True),
    ("source_code_hash", '${filebase64sha256("a.zip")}', '${filebase64sha256("b.zip")}', True),
    ("s3_key", '"builds/1.zip"', '"builds/2.zip"', True),
    ("s3_bucket", '"builds"', '"other"', False),
    ("image_uri", '"1.dkr.ecr.eu-west-1.amazonaws.com/a:1"', '"1.dkr.ecr.eu-west-1.amazonaws.com/a:2"', True),
    ("image_uri", '"1.dkr.ecr.eu-west-1.amazonaws.com/a:1"', '"2.dkr.ecr.eu-west-1.amazonaws.com/a:1"', False),
    ("role", '"a"', '"b"', False), ("handler", '"a"', '"b"', False), ("layers", ['"a"'], ['"b"'], False),
    ("environment", None, [{"variables": {"LEVEL": '"info"'}}], True),
    ("environment", [{"variables": {"LEVEL": '"info"', "T": "${aws_x_y.z.id}"}}], [{"variables": {"T": "${aws_x_y.z.id}"}}], True),
    ("environment", None, [{"variables": {"T": "${aws_x_y.z.id}"}}], False),
    ("environment", None, [{"variables": {"LEVEL": '"${var.level}"'}}], False),
    ("environment", None, [{"variables": "${merge(var.a, {})}"}], False),
    *[("environment", None, [{"variables": {name: '"x"'}}], False)
      for name in ("API_KEY", '"DB_PASSWORD"', "authToken", "ClientSecret", "DATABASE_DSN", "PRIVATE_KEY")],
])
def test_settings_of_a_function(name, was, now, safe):
    assert new_program(FUNCTION, name, was, now, {}, {}, set()) is safe
    assert not new_program("aws_instance", name, was, now, {}, {}, set())


def test_who_reads_the_setting_of_a_program(tmp_path):
    text = f'resource "{FUNCTION}" "f" {{\n  runtime = "python3.12"\n}}\nresource "aws_x_policy" "p" {{\n  name = {FUNCTION}.f.runtime\n}}\n'
    assert decide(_files(tmp_path, text, text.replace("3.12", "3.13"))).decision is Decision.REVIEW


def _terraform(version, source='"hashicorp/aws"', **more):
    return {"required_providers": [{"aws": {"source": source, "version": version}, **more}], "required_version": '">= 1.6"'}


@pytest.mark.parametrize(("old", "new", "same"), [
    ("~> 5.0", "~> 5.60", True), ("~> 5.0", "~> 5.60.1", True), ("5.1.0", "5.2.0", True), (">= 5.0, < 6.0", ">= 5.60, < 6.0", True),
    ("~> 5.0", "~> 6.0", False), ("~> 5.0", "~> 5", False), ("5.1.0", ">= 5.1.0", False), (">= 5.0, < 6.0", ">= 5.0, < 6.5", False),
    (">= 5.0, < 6.0", ">= 5.0", False), ("5.1.0", "5.2.0-beta1", False), ("5.1.0", "latest", False)])
def test_a_provider_version(old, new, same):
    assert newer_provider(_terraform(f'"{old}"'), _terraform(f'"{new}"')) is same


def test_a_provider_version_with_something_else():
    old, new = _terraform('"~> 5.0"'), _terraform('"~> 5.60"')
    assert not newer_provider(_terraform('"~> 5.0"', '"acme/aws"'), _terraform('"~> 5.60"', '"acme/aws"'))
    assert not newer_provider(old, _terraform('"~> 5.60"', '"acme/aws"'))
    assert not newer_provider(old, {**new, "backend": [{"s3": {}}]})
    assert not newer_provider(old, _terraform('"~> 5.60"', random={"source": '"hashicorp/random"'}))
    assert not newer_provider(old, None) and not newer_provider(old, {**new, "required_version": '">= 1.7"'})


@pytest.mark.parametrize(("value", "safe"), [
    ("aws_db_instance.d.address", True), ("aws_db_instance.d.password", False), ("nonsensitive(aws_x_y.z.name)", False),
    ("aws_iam_access_key.k.id", False), ("random_password.p.result", False)])
def test_a_new_output(tmp_path, value, safe):
    text = 'resource "aws_lb" "l" {\n  name = "l"\n}\nresource "aws_db_instance" "d" {\n  engine = "postgres"\n}\n'
    output = 'output "o" {\n  value = %s\n}\n'
    (tmp_path / "new").mkdir()
    (tmp_path / "changed").mkdir()
    assert decide(_files(tmp_path / "new", text, text + output % value)).decision is (Decision.SAFE if safe else Decision.REVIEW)
    changed = _files(tmp_path / "changed", text + output % "aws_lb.l.name", text + output % value)
    assert decide(changed).decision is Decision.REVIEW


LOCK = ('# This file is maintained automatically by "terraform init".\n\nprovider "registry.terraform.io/hashicorp/aws" {\n'
        '  version     = "%s"\n  constraints = "~> 5.0"\n  hashes = [\n    "h1:%s",\n  ]\n}\n\n'
        'provider "registry.terraform.io/hashicorp/random" {\n  version = "%s"\n  hashes = [\n    "h1:x",\n  ]\n}\n')


def test_the_lock_file(tmp_path):
    first = locked_versions(LOCK % ("5.1.0", "a", "3.1.0"))
    assert first and first == locked_versions(LOCK % ("5.60.0", "b", "3.1.0"))
    assert first != locked_versions(LOCK % ("6.0.0", "b", "3.1.0")) and first != locked_versions(LOCK % ("5.60.0", "b", "3.2.0"))
    assert locked_versions("") is None and locked_versions('provider "x" {}\n' + LOCK % ("5.1.0", "a", "3.1.0")) is None


@pytest.mark.parametrize(("version", "locked", "safe"), [("~> 5.60", "5.60.0", True), ("~> 5.60", "6.0.0", False), ("~> 6.0", "6.0.0", False)])
def test_an_update_of_the_provider_in_git(tmp_path, version, locked, safe):
    """What Dependabot and Renovate change: the version and the lock file."""
    def git(*args):
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q", "-b", "main", ".")
    (tmp_path / "infra").mkdir()
    for number, (allowed, used) in enumerate((("~> 5.0", "5.1.0"), (version, locked))):
        (tmp_path / "infra" / "main.tf").write_text(
            f'terraform {{\n  required_providers {{\n    aws = {{\n      source  = "hashicorp/aws"\n      version = "{allowed}"\n    }}\n  }}\n}}\n'
            'resource "aws_lb" "l" {\n  name = "l"\n}\n', encoding="utf-8")
        (tmp_path / "infra" / ".terraform.lock.hcl").write_text(LOCK % (used, number, "3.1.0"), encoding="utf-8")
        git("add", "-A")
        git("commit", "-q", "-m", "x")
    stream = io.StringIO()
    assert run(["--repo", str(tmp_path), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "infra", "--format", "json"], stream=stream) == 0
    assert json.loads(stream.getvalue())["decision"] == ("SAFE TO MERGE" if safe else "REVIEW REQUIRED")
