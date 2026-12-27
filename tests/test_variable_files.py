"""A change in a .tfvars file can change what a variable really is, so it is never ignored."""

import re
import subprocess

import pytest

from blastradius import gitsource
from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.parser.limits import MAX_FILES, InputLimitError
from blastradius.security.decision import Decision, decide

CONFIG = '''
variable "cidr" {
  default = "10.0.0.0/8"
}
variable "size" {
  default = "t3.micro"
}
resource "aws_security_group" "admin" {
  name = var.size
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.cidr]
  }
}
'''
OPEN = 'cidr = "0.0.0.0/0"\n'


def _write(folder, files):
    for name, text in {"main.tf": CONFIG, **files}.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _judge(tmp_path, before, after):
    results = []
    for side, files in (("before", before), ("after", after)):
        _write(tmp_path / side, files)
        results.append(analyze(build_graph(parse_directory(tmp_path / side))))
    return decide(compare(*results)).decision


@pytest.mark.parametrize("before, after", [
    ({}, {"terraform.tfvars": OPEN}),
    ({}, {"prod.auto.tfvars": OPEN}),
    ({}, {"prod.tfvars": OPEN}),
    ({}, {"env/prod.tfvars": OPEN}),
    ({}, {"terraform.tfvars.json": '{"cidr": "0.0.0.0/0"}'}),
    ({"terraform.tfvars": 'cidr = "10.1.0.0/16"\n'}, {"terraform.tfvars": OPEN}),
    ({"terraform.tfvars": 'cidr = "10.1.0.0/16"\n'}, {}),
    ({}, {"terraform.tfvars": "cidr = \n"}),
    ({}, {"terraform.tfvars.json": "[1]"}),
], ids=["added", "auto", "named", "subfolder", "json", "changed", "removed", "invalid", "invalid-json"])
def test_changed_value_needs_review(tmp_path, before, after):
    assert _judge(tmp_path, before, after) is Decision.REVIEW


@pytest.mark.parametrize("before, after", [
    ({"terraform.tfvars": OPEN}, {"terraform.tfvars": OPEN}),
    ({"terraform.tfvars": "size = \"a\"\n"}, {"terraform.tfvars": "size = \"b\"\n"}),
    ({}, {"terraform.tfvars": 'cidr = "10.0.0.0/8" # the default\n'}),
    ({}, {"terraform.tfvars.json": '{"cidr": "10.0.0.0/8"}'}),
    ({}, {".terraform/modules/m/terraform.tfvars": OPEN}),
], ids=["same", "unrelated-variable", "repeats-default", "repeats-default-json", "downloaded-module"])
def test_other_values_do_not_need_review(tmp_path, before, after):
    assert _judge(tmp_path, before, after) is Decision.SAFE


def test_values_are_not_kept(tmp_path):
    _write(tmp_path, {"terraform.tfvars": 'cidr = "secret-value"\n'})
    assert "secret-value" not in repr(parse_directory(tmp_path))


def test_too_many_variable_files(tmp_path):
    _write(tmp_path, {f"{n}.tfvars": "" for n in range(MAX_FILES + 1)})
    with pytest.raises(InputLimitError):
        parse_directory(tmp_path)


@pytest.mark.parametrize("folder, name", [
    ("infra", "terraform.tfvars"), ("infra", "env/prod.tfvars"), (".", "terraform.tfvars")])
def test_git_comparison_sees_variable_files(tmp_path, folder, name):
    repo = tmp_path / "repo"
    _write(repo / folder, {})

    def git(*args):
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
                       cwd=repo, check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("commit", "-qm", "baseline")
    git("checkout", "-q", "-b", "feature")
    _write(repo / folder, {name: OPEN})
    git("add", "-A")
    git("commit", "-qm", "open")
    comparison = gitsource.prepare_comparison(repo, "main", "feature", tmp_path / "work")
    results = [analyze(build_graph(parse_directory(d))) for d in (comparison.before_dir, comparison.after_dir)]
    assert comparison.head_files == ["main.tf"]
    assert decide(compare(*results)).decision is Decision.REVIEW


@pytest.mark.parametrize("remove", [False, True])
@pytest.mark.parametrize("first,last", [
    ("terraform.tfvars", "terraform.tfvars.json"),
    ("terraform.tfvars.json", "a.auto.tfvars"),
    ("a.auto.tfvars.json", "b.auto.tfvars"),
])
def test_effective_assignment(tmp_path, first, last, remove):
    public = '{"cidr":"0.0.0.0/0"}' if first.endswith(".json") else OPEN
    default = '{"cidr":"10.0.0.0/8"}' if last.endswith(".json") else 'cidr = "10.0.0.0/8"'
    sides = [{first: public}, {first: public, last: default}]
    if remove:
        sides.reverse()
    assert _judge(tmp_path, *sides) is Decision.REVIEW


def test_shadowed_assignment(tmp_path):
    last = {"z.auto.tfvars": 'cidr = "10.0.0.0/8"'}
    assert _judge(tmp_path, last, {**last, "terraform.tfvars": OPEN}) is Decision.SAFE


def test_empty_provider_default(tmp_path):
    base = {"main.tf": '''variable "tags" { default = {} }
provider "aws" {
  default_tags { tags = var.tags }
}
resource "aws_s3_bucket" "b" {}
'''}
    assert _judge(tmp_path, base, {**base, "terraform.tfvars": 'tags = { Sensitive = "true" }'}) is Decision.REVIEW


def test_default_beside_unread_file(tmp_path):
    unknown = {"terraform.tfvars": "cidr = "}
    assert _judge(tmp_path, unknown, {**unknown, "a.auto.tfvars": 'cidr = "10.0.0.0/8"'}) is Decision.REVIEW


def test_a_file_that_only_repeats_the_default(tmp_path):
    same = 'cidr = "10.0.0.0/8"'
    assert _judge(tmp_path, {}, {"env/dev.tfvars": same}) is Decision.SAFE
    assert _judge(tmp_path, {"terraform.tfvars": OPEN}, {"terraform.tfvars": OPEN, "env/dev.tfvars": same}) is Decision.REVIEW


@pytest.mark.parametrize("name", ["__tags", "__tags__"])
def test_a_name_that_starts_with_two_underscores(tmp_path, name):
    text = 'variable "%s" { default = {} }\nresource "aws_s3_bucket" "b" { tags = var.%s }\n' % (name, name)
    base = {"main.tf": text}
    assert _judge(tmp_path, base, {**base, "terraform.tfvars": name + ' = { Sensitive = "true" }'}) is Decision.REVIEW


@pytest.mark.parametrize("files, decision", [
    ({}, Decision.SAFE),
    ({"terraform.tfvars": 'tags = { Team = "a" }'}, Decision.SAFE),
    ({"terraform.tfvars": 'tags = { Team = "a", Sensitive = "true" }'}, Decision.REVIEW),
    ({"terraform.tfvars": "tags = "}, Decision.REVIEW),
])
def test_provider_tags_from_a_variable_do_not_disturb_other_changes(tmp_path, files, decision):
    """Many projects write `default_tags { tags = var.tags }`; only a tag that marks data matters."""
    text = """variable "tags" { default = {} }
provider "aws" {
  default_tags { tags = var.tags }
}
resource "aws_s3_bucket" "b" {}
"""
    new = 'resource "aws_security_group" "s" {}\nresource "aws_s3_bucket" "c" {}\n'
    assert _judge(tmp_path, {**files, "main.tf": text}, {**files, "main.tf": text + new}) is decision


def _rdp(ranges):
    from tests.conftest import ROOT

    text = (ROOT / "examples/safe/main.tf").read_text(encoding="utf-8")
    text = text.replace("= 22", "= 3389").replace('["10.0.0.0/24"]', 'var.office', 1)
    return {"main.tf": 'variable "office" { type = list(string) }\n' + text,
            "terraform.tfvars": f"office = {ranges}\n"}


def test_automatic_rdp_input(tmp_path):
    private = _rdp('["10.0.0.0/8"]')
    public = _rdp('["0.0.0.0/0"]')
    assert _judge(tmp_path / "open", private, public) is Decision.BLOCK
    assert _judge(tmp_path / "close", public, private) is Decision.SAFE
    assert _judge(tmp_path / "remove", private, {"main.tf": private["main.tf"]}) is Decision.REVIEW
    assert _judge(tmp_path / "named", private, {**private, "prod.tfvars": public["terraform.tfvars"]}) is Decision.REVIEW
    assert _judge(tmp_path / "last", private, {**private, "a.auto.tfvars": private["terraform.tfvars"],
                  "z.auto.tfvars.json": '{"office":["0.0.0.0/0"]}'}) is Decision.BLOCK


@pytest.mark.parametrize("filename, text", [
    ("terraform.tfvars", OPEN + OPEN),
    ("terraform.tfvars", 'cidr = { a = 1, "a" = 2 }'),
    ("terraform.tfvars.json", '{"cidr":"one","cidr":"two"}'),
    ("terraform.tfvars", 'cidr = '),
    ("terraform.tfvars", '__start_line__ = "192.0.2.0/24"'),
    ("terraform.tfvars", '__comments__ = "192.0.2.0/24"'),
])
def test_invalid_even_when_unchanged(tmp_path, filename, text):
    assert _judge(tmp_path, {filename: text}, {filename: text}) is Decision.REVIEW
    assert any(d.code == "INVALID_VARIABLE_FILE" for d in parse_directory(tmp_path / "after").diagnostics)


def test_sensitive_assignment(tmp_path):
    text = CONFIG.replace('default = "10.0.0.0/8"', 'sensitive = true')
    _write(tmp_path, {"main.tf": text, "terraform.tfvars": 'cidr = "never-print-this"'})
    assert "never-print-this" not in repr(parse_directory(tmp_path))


@pytest.mark.parametrize("argument, value", [("count", "0"), ("for_each", "{}")])
def test_file_cannot_hide_instances(tmp_path, argument, value):
    text = 'variable "instances" {}\nresource "aws_instance" "host" { %s = var.instances }' % argument
    _write(tmp_path, {"main.tf": text, "terraform.tfvars": "instances = " + value})
    assert parse_directory(tmp_path).resources[0].attributes[argument] == "var.instances"


def test_narrower_input_also_reaches_unread_setting(tmp_path):
    files = _rdp('["10.0.0.0/8"]')
    files["main.tf"] += 'resource "aws_unknown" "other" { ranges = var.office }\n'
    assert _judge(tmp_path, files, {**files, "terraform.tfvars": 'office = ["10.0.0.0/24"]'}) is Decision.REVIEW


@pytest.mark.parametrize("problem", ["too large", "unreadable"])
def test_variable_file_read_failure(tmp_path, monkeypatch, problem):
    from pathlib import Path

    from blastradius.parser import variable_files
    from blastradius.report import build_report

    before, after = tmp_path / "before", tmp_path / "after"
    _write(before, {})
    _write(after, {"terraform.tfvars": OPEN})
    if problem == "too large":
        monkeypatch.setattr(variable_files, "MAX_INPUT_BYTES", len(OPEN) - 1)
    else:
        original = Path.open

        def guarded(path, *args, **kwargs):
            if path.name == "terraform.tfvars":
                raise PermissionError("private details")
            return original(path, *args, **kwargs)

        monkeypatch.setattr(Path, "open", guarded)
    diff = compare(*(analyze(build_graph(parse_directory(folder))) for folder in (before, after)))
    assert decide(diff).decision is Decision.REVIEW
    report = build_report(diff, before_dir=before, after_dir=after)
    assert problem in report and "terraform.tfvars" in report and "private details" not in report


@pytest.mark.parametrize("text", ['cidr = null', 'cidr = local.unknown', 'cidr = -1', 'cidr = "10.0.0.0/8"\nother = null'])
def test_one_value_that_is_not_known_spoils_no_other(tmp_path, text):
    """`null` and negative numbers are ordinary; only the variable itself stays open."""
    files = {"terraform.tfvars": text, "env/prod.tfvars": "size = null\n"}
    note = 'resource "aws_sqs_queue" "q" { visibility_timeout_seconds = %s }\n'
    diff = _judge(tmp_path, {**files, "q.tf": note % 30}, {**files, "q.tf": note % 60})
    assert diff is Decision.SAFE
    config = parse_directory(tmp_path / "after")
    assert not any(d.code == "INVALID_VARIABLE_FILE" for d in config.diagnostics)


def test_a_broken_file_for_another_environment_counts_only_when_it_changes(tmp_path):
    files = {"env/prod.tfvars": "size = \n"}
    queue = 'resource "aws_sqs_queue" "q" { visibility_timeout_seconds = %s }\n'
    assert _judge(tmp_path / "same", {**files, "q.tf": queue % 30}, {**files, "q.tf": queue % 60}) is Decision.SAFE
    assert _judge(tmp_path / "other", files, {"env/prod.tfvars": "size = 1 +\n"}) is Decision.REVIEW


def test_a_value_that_stays_unknown_is_not_replaced_by_the_default(tmp_path):
    """The default would be the wrong value: the file sets another one."""
    _write(tmp_path, {"main.tf": CONFIG, "terraform.tfvars": "cidr = null\n"})
    assert "10.0.0.0/8" not in repr([r.attributes for r in parse_directory(tmp_path).resources])


def test_text_in_json_reads_like_text_in_hcl(tmp_path):
    import json

    from blastradius.parser.variable_files import _values

    policy = json.dumps({"Statement": [{"Sid": "a\\b"}]}) + "\n"
    as_json = _values(tmp_path / "x.auto.tfvars.json", json.dumps({"policy": policy}).encode())
    as_hcl = _values(tmp_path / "x.auto.tfvars", f"policy = {json.dumps(policy)}\n".encode())
    assert as_json == as_hcl


@pytest.mark.parametrize("tag", ['{ Classification = "secret" }', '{ DataClass = "confidential" }', '{ sensitive = "true" }'])
def test_tags_that_mark_data_are_used(tmp_path, tag):
    from tests.conftest import ROOT

    text = (ROOT / "examples/safe/main.tf").read_text(encoding="utf-8")
    text, count = re.subn(r'(resource "aws_s3_bucket" "customer_data" \{.*?)tags\s*=\s*\{.*?\}', r"\1tags = var.tags", text, count=1, flags=re.S)
    assert count == 1
    text = 'variable "tags" { type = map(string) }\n' + text
    files = {"terraform.tfvars": f"tags = {tag}\n"}
    opened = text.replace("10.0.0.0/24", "0.0.0.0/0", 1)
    assert opened != text
    assert _judge(tmp_path, {**files, "main.tf": text}, {**files, "main.tf": opened}) is Decision.BLOCK
