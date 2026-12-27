"""Stage A of section 5: a coverage gap the change did not touch does not force REVIEW.

Every case here either shows the one narrow way to get "SAFE for this change", or a
way that must keep giving REVIEW.
"""

from __future__ import annotations

import io
import itertools
import json
import subprocess
from pathlib import Path

import pytest

from blastradius.cli import json_payload, run
from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.blocks import pinned_module, ranged_module
from blastradius.parser.terraform_parser import parse_directory
from blastradius.policy import load_policy_data
from blastradius.report import build_report
from blastradius.sarif import build_sarif
from blastradius.security.decision import INHERITED_HEADLINE, Decision, decide

SAFE = (Path(__file__).resolve().parents[1] / "examples" / "safe" / "main.tf").read_text(encoding="utf-8")
NAME = 'Name = "web-server"'
RENAMED = 'Name = "web2"'
assert NAME in SAFE
LB = '\nresource "aws_lb" "front" {\n  name     = "front"\n  internal = true\n}\n'
MODULE = '\nmodule "network" {\n  source = "%s"\n%s  name   = "main"\n}\n'
PINNED = MODULE % ("terraform-aws-modules/vpc/aws", '  version = "5.1.0"\n')


def _diff(tmp_path: Path, before: str, after: str, inherit: bool = True, extra: dict[str, str] | None = None,
          same_files: bool = False):
    results = []
    for label, text in (("before", before), ("after", after)):
        directory = tmp_path / f"{label}-{len(list(tmp_path.iterdir()))}"
        directory.mkdir()
        (directory / "main.tf").write_text(text, encoding="utf-8")
        for name, content in (extra or {}).items():
            (directory / name).write_text(content, encoding="utf-8")
        results.append(analyze(build_graph(parse_directory(directory)), label))
    return compare(*results, inherit=inherit, same_files=same_files)


def _retag(text: str) -> str:
    return text.replace(NAME, RENAMED)


def _decision(tmp_path, before: str, after: str, same_files: bool = False) -> Decision:
    return decide(_diff(tmp_path, before, after, same_files=same_files)).decision


# --- the cases that become SAFE for this change

def test_a_tag_edit_beside_an_untouched_load_balancer(tmp_path):
    diff = _diff(tmp_path, SAFE + LB, _retag(SAFE) + LB)
    decision = decide(diff)
    assert decision.decision is Decision.SAFE and decision.headline == INHERITED_HEADLINE + ": aws_lb."
    assert not diff.complete and diff.change_complete
    assert [d.code for d in diff.inherited_diagnostics] == ["UNSUPPORTED_RESOURCE"]
    assert any("aws_lb [UNSUPPORTED_RESOURCE]" in note for note in decision.policy_notes)


def test_the_outputs_never_call_the_analysis_complete(tmp_path):
    diff = _diff(tmp_path, SAFE + LB, _retag(SAFE) + LB)
    decision = decide(diff)
    payload = json_payload(diff, decision)
    assert payload["analysis_complete"] is False and payload["change_analysis_complete"] is True
    assert {d["inherited"] for d in payload["coverage_diagnostics"] if d["blocks_analysis"]} == {True}
    properties = build_sarif(diff, decision)["runs"][0]["properties"]
    assert properties["analysisComplete"] is False and properties["changeAnalysisComplete"] is True
    report = build_report(diff, decision)
    assert INHERITED_HEADLINE + ": aws" in report
    assert "complete for this change only" in report and "(inherited)" in report
    assert "complete within documented model" not in report


def test_a_complete_analysis_is_unchanged(tmp_path):
    diff = _diff(tmp_path, SAFE, _retag(SAFE))
    decision = decide(diff)
    assert diff.complete and diff.change_complete and not diff.inherited_only
    assert decision.decision is Decision.SAFE and decision.headline != INHERITED_HEADLINE
    assert json_payload(diff, decision)["analysis_complete"] is True


def test_strict_coverage_keeps_review(tmp_path):
    diff = _diff(tmp_path, SAFE + LB, _retag(SAFE) + LB)
    strict = load_policy_data({"version": 1, "gate": {"strict_coverage": True}})
    decision = decide(diff, strict)
    assert decision.decision is Decision.REVIEW
    assert any("strict_coverage" in note for note in decision.policy_notes)
    assert decide(diff, load_policy_data({"version": 1})).decision is Decision.SAFE


def test_the_feature_can_be_switched_off(tmp_path):
    diff = _diff(tmp_path, SAFE + LB, _retag(SAFE) + LB, inherit=False)
    assert not diff.change_complete and decide(diff).decision is Decision.REVIEW


def test_a_description_edit_on_a_listed_type(tmp_path):
    key = '\nresource "aws_iam_role" "extra" {\n  name = "extra"\n  description = "%s"\n  assume_role_policy = ' \
          'jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", ' \
          'Principal = { Service = "ec2.amazonaws.com" } }] })\n}\n'
    assert _decision(tmp_path, SAFE + LB + key % "one", SAFE + LB + key % "two") is Decision.SAFE
    group = SAFE.replace('description = "', 'description = "x ', 1)
    assert group != SAFE and _decision(tmp_path, SAFE + LB, group + LB) is Decision.REVIEW


def test_nothing_changed(tmp_path):
    """The smallest change of all follows the rules of the other harmless ones."""
    diff = _diff(tmp_path, SAFE + LB, SAFE + LB)
    assert not diff.complete and diff.change_complete and decide(diff).decision is Decision.SAFE
    unpinned = SAFE + MODULE % ("terraform-aws-modules/vpc/aws", "")
    assert _decision(tmp_path, unpinned, unpinned) is Decision.REVIEW


def test_an_unreadable_policy_is_inherited_beside_a_new_size_but_not_beside_a_new_tag(tmp_path):
    policy = ('\nresource "aws_iam_role_policy" "extra" {\n  name   = "extra"\n  role   = aws_iam_role.app.id\n'
              '  policy = jsonencode({ Version = "2012-10-17", Statement = concat([], []) })\n}\n')
    diff = _diff(tmp_path, SAFE + policy, _retag(SAFE) + policy)
    assert any(d.blocks_analysis and not d.inherited for d in diff.after.diagnostics)
    assert not diff.change_complete and decide(diff).decision is Decision.REVIEW   # it could choose by tag
    size = SAFE.replace("t3.micro", "t3.small")
    assert size != SAFE and _decision(tmp_path, SAFE + policy, size + policy) is Decision.SAFE
    changed = policy.replace("concat([], [])", "concat([], [1])")
    assert _decision(tmp_path, SAFE + policy, size + changed) is Decision.REVIEW


def test_terraform_settings_split_over_two_blocks(tmp_path):
    settings = '\nterraform {\n  required_version = ">= 1.5"\n}\nterraform {\n  backend "s3" {}\n}\n'
    assert _decision(tmp_path, SAFE + LB + settings, _retag(SAFE) + LB + settings) is Decision.SAFE
    assert _decision(tmp_path, SAFE + LB + settings, _retag(SAFE) + LB + settings.replace("1.5", "1.6")) is Decision.SAFE
    assert _decision(tmp_path, SAFE + LB + settings, _retag(SAFE) + LB + settings.replace('"s3"', '"local"')) is Decision.REVIEW


def test_a_removed_output_and_a_newer_terraform(tmp_path):
    old = '\noutput "name" {\n  value = "x"\n}\nterraform {\n  required_version = ">= 1.5"\n}\n'
    assert _decision(tmp_path, SAFE + LB + old, _retag(SAFE) + LB + '\nterraform {\n  required_version = ">= 1.9"\n}\n') is Decision.SAFE


@pytest.mark.parametrize("name", ["override.tf", "backend_override.tf"])
def test_an_override_file_inherits_nothing(tmp_path, name):
    settings = 'terraform {\n  required_version = ">= 1.5"\n}\n'
    diff = _diff(tmp_path, SAFE + LB, _retag(SAFE) + LB, extra={name: settings})
    assert not diff.change_complete and decide(diff).decision is Decision.REVIEW


# --- files and programs that Terraform reads without `file()`

QUEUE = '\nresource "aws_sqs_queue_policy" "l" {\n  queue_url = "q"\n  policy    = %s\n}\n'
READS_OUTSIDE = {
    "local-file": 'data "local_file" "f" {\n  filename = "p"\n}\n' + QUEUE % "data.local_file.f.content",
    "path-module": 'data "local_file" "f" {\n  filename = "${path.module}/p.json"\n}\n'
                   + QUEUE % "data.local_file.f.content",
    "sensitive-file": 'data "local_sensitive_file" "f" {\n  filename = "p"\n}\n'
                      + QUEUE % "data.local_sensitive_file.f.content",
    "external": 'data "external" "f" {\n  program = ["python3", "p"]\n}\n' + QUEUE % "data.external.f.result.policy",
    "archive": 'data "archive_file" "f" {\n  type        = "zip"\n  source_dir  = "src"\n  output_path = "out"\n}\n'
               + QUEUE % "data.archive_file.f.output_base64sha256",
    "template": 'data "template_file" "f" {\n  template = "x"\n}\n' + QUEUE % "data.template_file.f.rendered",
    "http": 'data "http" "f" {\n  url = "https://example.com/p"\n}\n' + QUEUE % "data.http.f.response_body",
    "path-root": QUEUE % '"${path.root}/p"',
    "path-cwd": QUEUE % 'path.cwd',
    "file-name": '\nresource "aws_lb" "front" {\n  name   = "front"\n  access = "rules.yaml"\n}\n',
    "name-in-a-local": 'locals {\n  p = "../policies/p.json"\n}\n'
                       '\nresource "aws_iot_policy" "l" {\n  name   = "k"\n  policy = local.p\n}\n',
    "plain-name-in-a-local": 'locals {\n  p = "../policies/p"\n}\n'
                             '\nresource "aws_iot_policy" "l" {\n  name   = "k"\n  policy = local.p\n}\n',
    "folder-in-a-local": 'locals {\n  d = "../policies"\n}\n'
                         '\nresource "aws_iot_policy" "l" {\n  name   = "k"\n  policy = "${local.d}/p"\n}\n',
    "indexed-local": 'locals {\n  p = { a = "../policies/p" }\n}\n'
                     '\nresource "aws_iot_policy" "l" {\n  name   = "k"\n  policy = local.p["a"]\n}\n',
    "relative-folder": '\nresource "helm_release" "l" {\n  name  = "x"\n  chart = "../charts/app"\n}\n',
    "build-context": '\nresource "docker_image" "l" {\n  name = "x"\n  build {\n    context = "./app"\n  }\n}\n',
    "folder-in-a-local-only": 'locals {\n  c = "../charts/app"\n}\n'
                              '\nresource "helm_release" "l" {\n  name  = "x"\n  chart = local.c\n}\n',
    "folder-in-a-local-map": 'locals {\n  c = { app = ["./app"] }\n}\n'
                             '\nresource "helm_release" "l" {\n  name  = "x"\n  chart = local.c.app[0]\n}\n',
    "provisioner": '\nresource "aws_lb" "front" {\n  name = "front"\n  provisioner "local-exec" {\n'
                   '    command = "run"\n  }\n}\n',
    "through-a-local": 'data "local_file" "f" {\n  filename = "p"\n}\nlocals {\n  doc = data.local_file.f.content\n}\n'
                       + QUEUE % "local.doc",
}



NAMES_A_FILE = {"local-file", "path-module", "through-a-local", "file-name", "name-in-a-local", "folder-in-a-local"}


@pytest.mark.parametrize("name", ["unpinned", "http", "external", "path-module", "through-a-local"])
def test_nothing_changed_in_the_whole_repository(tmp_path, name):
    """Then Terraform gets exactly what it got before, whatever it reads."""
    text = SAFE + (MODULE % ("terraform-aws-modules/vpc/aws", "") if name == "unpinned" else READS_OUTSIDE[name])
    assert _decision(tmp_path, text, text) is Decision.REVIEW
    assert _decision(tmp_path, text, text, same_files=True) is Decision.SAFE
    module = SAFE + 'module "m" {\n  source = "acme/iam/aws"\n  version = "1.2.3"\n  folder = "p"\n}\n'
    for same_files, expected in ((True, Decision.SAFE), (None, Decision.SAFE), (False, Decision.REVIEW)):
        assert _decision(tmp_path, module, module, same_files=same_files) is expected


@pytest.mark.parametrize("name", sorted({*NAMES_A_FILE, "unpinned", "http", "external", "provisioner"}))
def test_a_file_that_did_not_change(tmp_path, name):
    """Beside a harmless change a file of the repository is the same as before. A web page, a program or a module can
    give another answer tomorrow, but not because of a change that it gets nothing from."""
    extra = MODULE % ("terraform-aws-modules/vpc/aws", "") if name == "unpinned" else READS_OUTSIDE[name]
    size = SAFE.replace("t3.micro", "t3.small")
    assert _decision(tmp_path, SAFE + extra, size + extra, same_files=True) is Decision.SAFE
    assert _decision(tmp_path, SAFE + extra, size + extra) is Decision.REVIEW


def test_an_uploaded_file_does_not_matter(tmp_path):
    page = '\nresource "aws_s3_object" "o" {\n  bucket = "b"\n  key    = "index.html"\n  source = "${path.module}/%s"\n  etag   = filemd5("%s")\n}\n'
    assert _decision(tmp_path, SAFE + page % ("a", "a"), _retag(SAFE) + page % ("a", "a")) is Decision.SAFE
    opened = page.replace("etag ", 'acl    = "public-read"\n  etag ')
    assert _decision(tmp_path, SAFE + page % ("a", "a"), SAFE + opened % ("a", "a")) is Decision.REVIEW


@pytest.mark.parametrize("name", sorted(READS_OUTSIDE))
def test_a_gap_that_reads_outside_the_terraform_files_is_not_inherited(tmp_path, name):
    extra = READS_OUTSIDE[name]
    diff = _diff(tmp_path, SAFE + extra, _retag(SAFE) + extra)
    assert not diff.complete, "the case needs a coverage gap"
    assert not diff.change_complete and decide(diff).decision is Decision.REVIEW


NOT_FILES = {
    "tag-named-source": '\nresource "aws_lb" "front" {\n  name = "front"\n  tags = {\n    Source = "terraform"\n  }\n}\n',
    "literal-body": '\nresource "aws_lb_listener" "l" {\n  port = 80\n  default_action {\n    type = "fixed-response"\n'
                    '    fixed_response {\n      content_type = "text/plain"\n      message_body = "ok"\n    }\n  }\n}\n',
    "resource-reference": '\nresource "aws_lb" "front" {\n  name   = "front"\n  source = aws_s3_bucket.customer_data.arn\n}\n',
    "indexed-reference": '\nresource "aws_lb" "front" {\n  count  = 1\n  name   = "front"\n}\n'
                         '\nresource "aws_dms_replication_task" "t" {\n  source_endpoint_arn = aws_lb.front[0].arn\n}\n',
    "keyed-reference": '\nresource "aws_dms_replication_task" "t" {\n  source_endpoint_arn = aws_s3_bucket.customer_data["a"].arn\n}\n',
    "iam-path": '\nresource "aws_lb" "front" {\n  name = "front"\n  path = "/team/"\n}\n',
}


@pytest.mark.parametrize("name", sorted(NOT_FILES))
def test_literal_metadata_is_not_a_file(tmp_path, name):
    extra = NOT_FILES[name]
    diff = _diff(tmp_path, SAFE + extra, _retag(SAFE) + extra)
    assert not diff.complete and diff.change_complete and decide(diff).decision is Decision.SAFE


def _repository(tmp_path, before: dict[str, str], after: dict[str, str]) -> Path:
    def git(*args):
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
                       cwd=str(tmp_path), check=True, capture_output=True)

    git("init", "-q", "-b", "main", ".")
    for message, files in (("before", before), ("after", after)):
        for name in before.keys() - files.keys():
            (tmp_path / name).unlink()
        for name, text in files.items():
            (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / name).write_text(text, encoding="utf-8")
        git("add", "-A")
        git("commit", "-q", "-m", message)
        if message == "before":
            git("checkout", "-q", "-b", "change")
    return tmp_path


def _repo_result(tmp_path, before, after) -> dict:
    repo = _repository(tmp_path, before, after)
    stream = io.StringIO()
    run(["--repo", str(repo), "--base", "main", "--head", "change", "--terraform-dir", "infra", "--format", "json"],
        stream=stream)
    return json.loads(stream.getvalue())


OTHER_FILES = {
    "policy-file": ("infra/p.json", '"${path.module}/p.json"'),
    "nested-file": ("infra/policies/p.json", '"${path.module}/policies/${var.name}.json"'),
    "variable-file": ("infra/terraform.tfvars", ""),
    "new-file": ("infra/new.txt", "var.name"),
}
READS = 'locals {\n  text = file(%s)\n}\n'


@pytest.mark.parametrize("name", sorted(OTHER_FILES))
def test_in_git_mode_a_changed_file_beside_the_terraform_files_inherits_nothing(tmp_path, name):
    path, read = OTHER_FILES[name]
    uses = USES_VAR if name == "variable-file" else LB + READS % read   # only a variable that is used can matter
    before = {"infra/main.tf": SAFE + uses} | ({} if name == "new-file" else {path: "{}"})
    after = {"infra/main.tf": _retag(SAFE) + uses, path: '{"Principal": "*"}'}
    result = _repo_result(tmp_path, before, after)
    assert result["decision"] == "REVIEW REQUIRED" and result["change_analysis_complete"] is False


def test_in_git_mode_a_file_that_the_code_does_not_read_does_not_matter(tmp_path):
    result = _repo_result(tmp_path, {"infra/main.tf": SAFE + LB, "infra/p.json": "{}"},
                          {"infra/main.tf": _retag(SAFE) + LB, "infra/p.json": '{"Principal": "*"}', "infra/new.txt": "a"})
    assert result["decision"] == "SAFE TO MERGE" and result["change_analysis_complete"] is True


def test_in_git_mode_a_file_outside_the_terraform_folder_does_not_matter(tmp_path):
    result = _repo_result(tmp_path,
                          {"infra/main.tf": SAFE + LB, "infra/p.json": "{}", "README.md": "a"},
                          {"infra/main.tf": _retag(SAFE) + LB, "infra/p.json": "{}", "README.md": "b"})
    assert result["decision"] == "SAFE TO MERGE" and result["change_analysis_complete"] is True


# --- section 5.4: which module calls can be inherited

@pytest.mark.parametrize("source, version, pinned", [
    ("terraform-aws-modules/vpc/aws", '  version = "5.1.0"\n', True),
    ("terraform-aws-modules/iam/aws//modules/iam-user", '  version = "5.1.0"\n', True),
    ("terraform-aws-modules/iam/aws//modules/iam-user", "", False),
    ("terraform-aws-modules/vpc/aws", "", False),
    ("terraform-aws-modules/vpc/aws", '  version = "~> 5.1"\n', True),
    ("terraform-aws-modules/vpc/aws", '  version = ">= 5.1.0"\n', False),
    ("git::https://example.com/vpc.git?ref=" + "a" * 40, "", True),
    ("git::https://example.com/vpc.git?ref=v1.2.0", "", False),
    ("git::https://example.com/vpc.git?ref=main", "", False),
    ("git::https://example.com/vpc.git", "", False),
    ("github.com/hashicorp/example", "", False),
    ("./modules/vpc", "", False),
    ("../shared/vpc", "", False),
], ids=["exact", "submodule", "submodule-none", "none", "range", "minimum", "commit", "tag", "branch", "no-ref", "github", "local", "parent"])
def test_module_sources(tmp_path, source, version, pinned):
    call = MODULE % (source, version)
    expected = Decision.SAFE if pinned else Decision.REVIEW
    assert _decision(tmp_path, SAFE + call, _retag(SAFE) + call) is expected


def test_a_computed_module_source_is_not_pinned():
    assert not pinned_module({"source": '"${var.source}"', "version": '"5.1.0"'})
    assert not pinned_module({"source": '"terraform-aws-modules/vpc/aws"', "version": "${var.v}"})
    assert pinned_module({"source": '"terraform-aws-modules/vpc/aws"', "version": '"5.1.0"'})


@pytest.mark.parametrize("version, one_major", [
    ("~> 5.0", True), ("~> 5.1.2", True), ("~> 0.3", True), (">= 5.1, < 6.0", True), (">= 5.1, < 6", True), (">= 5, <= 5.9", True),
    (">= 5.0, ~> 5.2", True), ("~> 5.0, != 5.3.0", True), ("= 5.1.0", True), ("5.1", True), ("~> v2.0", True), ("v5.1.0", True), ("~> v2", False),
    ("~> 5", False), (">= 5.0", False), ("< 6.0", False), (">= 4.0, < 6.0", False), (">= 5.1, < 6.1", False), ("!= 5.1", False),
    (">= 6.0, ~> 5.2", False), ("~> 5.0-beta", False), ("latest", False), ("", False), ("${var.v}", False)])
def test_a_range_within_one_major_version(version, one_major):
    assert ranged_module({"source": '"terraform-aws-modules/vpc/aws"', "version": f'"{version}"'}) is one_major
    assert not ranged_module({"source": '"./modules/vpc"', "version": f'"{version}"'})


# --- section 5.6: these must still give REVIEW

USES_LOCAL = '\nlocals {\n  lb_name = "%s"\n}\nresource "aws_lb" "front" {\n  name     = local.lb_name\n  internal = true\n}\n'
USES_DATA = ('\ndata "aws_vpc" "main" {\n  id = "%s"\n}\nresource "aws_lb" "front" {\n  name     = "front"\n'
             '  subnets  = [data.aws_vpc.main.id]\n}\n')
USES_VAR = '\nvariable "lb_name" {\n  default = "front"\n}\nresource "aws_lb" "front" {\n  name = var.lb_name\n}\n'
PRIVATE_GROUP = '\nresource "aws_security_group" "extra" {\n  name = "extra"\n  ingress {\n    from_port = 5432\n' \
                '    to_port = 5432\n    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/16"]\n  }\n}\n'
PROFILE = "  iam_instance_profile   = aws_iam_instance_profile.app.name\n"
PROVIDER = '\nprovider "aws" {\n  region = "%s"\n}\n'
ALIASED = '\nprovider "aws" {\n  alias  = "%s"\n  region = "us-east-1"\n}\n'
ASSUMED = '\nprovider "aws" {\n  region = "us-east-1"\n  assume_role {\n    role_arn = "arn:aws:iam::111122223333:role/%s"\n  }\n}\n'
CONDITION = ('\nresource "aws_iam_policy" "abac" {\n  name   = "abac"\n  policy = jsonencode({ Version = "2012-10-17", '
             'Statement = [{ Effect = "Allow", Action = "ec2:StartInstances", Resource = "*", '
             'Condition = { StringEquals = { "%s/Name" = "web-server" } } }] })\n}\n')
assert PROFILE in SAFE

READS_TAG = 'internal = aws_instance.web_server.tags.Name == "x"'

STILL_REVIEW = {
    "local-changed": (SAFE + USES_LOCAL % "front", _retag(SAFE) + USES_LOCAL % "front2"),
    "local-only": (SAFE + USES_LOCAL % "front", SAFE + USES_LOCAL % "front2"),
    "data-changed": (SAFE + USES_DATA % "vpc-1", _retag(SAFE) + USES_DATA % "vpc-2"),
    "variable-changed": (SAFE + USES_VAR, _retag(SAFE) + USES_VAR.replace('"front"', '"other"')),
    "server-gains-role": (SAFE.replace(PROFILE, "") + LB, SAFE + LB),
    "module-output-used": (
        SAFE + PINNED,
        SAFE.replace('cidr_blocks = ["10.0.0.0/24"]', "cidr_blocks = module.network.private_cidrs", 1) + PINNED),
    "private-ingress": (SAFE + LB, SAFE + LB + PRIVATE_GROUP),
    "marker-removed": (SAFE + LB, SAFE.replace('Sensitive = "true"', 'Sensitive = "false"') + LB),
    "marker-added": (SAFE + LB, SAFE.replace(NAME, NAME + '\n    DataClass = "pii"') + LB),
    "tag-in-condition": (SAFE + LB + CONDITION % "aws:ResourceTag",
                         _retag(SAFE) + LB + CONDITION % "aws:ResourceTag"),
    "principal-tag": (SAFE + LB + CONDITION % "aws:PrincipalTag", _retag(SAFE) + LB + CONDITION % "aws:PrincipalTag"),
    "provider-region": (SAFE + LB + PROVIDER % "us-east-1", _retag(SAFE) + LB + PROVIDER % "eu-west-1"),
    "provider-alias": (SAFE + LB + ALIASED % "one", _retag(SAFE) + LB + ALIASED % "two"),
    "provider-role": (SAFE + LB + ASSUMED % "deploy", _retag(SAFE) + LB + ASSUMED % "admin"),
    "count": (SAFE + LB, SAFE.replace('resource "aws_lb" "front" {', 'resource "aws_lb" "front" {\n  count = 2') + LB.replace(
        'resource "aws_lb" "front" {', 'resource "aws_lb" "front" {\n  count = 2')),
    "for-each": (SAFE + LB, _retag(SAFE) + LB.replace("  internal = true", '  internal = true\n  for_each = toset(["a"])')),
    "renamed": (SAFE + LB + LB.replace('"front"', '"back"'),
                SAFE + LB.replace('"front"', '"back"').replace("internal = true", "internal = false")
                + LB.replace('resource "aws_lb" "front"', 'resource "aws_lb" "spare"')),
    "swapped": (SAFE + LB + LB.replace('"front"', '"back"').replace("true", "false"),
                SAFE + LB.replace("true", "false") + LB.replace('"front"', '"back"')),
    "block-added": (SAFE + LB, _retag(SAFE) + LB + '\ndata "aws_region" "now" {}\n'),
    "output-edited": (SAFE + LB + '\noutput "name" {\n  value = "x"\n}\n', _retag(SAFE) + LB + '\noutput "name" {\n  value = "y"\n}\n'),
    "data-removed": (SAFE + LB + '\ndata "aws_region" "now" {}\n', _retag(SAFE) + LB),
    "lb-edited": (SAFE + LB, SAFE + LB.replace("true", "false")),
    "lb-retagged-by-reference": (SAFE + LB, SAFE.replace(NAME, "Name = aws_lb.front.name") + LB),
    "controller-tag": (SAFE + LB, SAFE.replace(NAME, NAME + '\n    "kubernetes.io/cluster/main" = "owned"') + LB),
    "tag-read-elsewhere": (SAFE + LB.replace("internal = true", READS_TAG),
                           _retag(SAFE) + LB.replace("internal = true", READS_TAG)),
    "data-filter-by-tag": (SAFE + LB + '\ndata "aws_instances" "all" {\n  instance_tags = {\n    Name = "web-server"\n  }\n}\n',
                           _retag(SAFE) + LB + '\ndata "aws_instances" "all" {\n  instance_tags = {\n    Name = "web-server"\n  }\n}\n'),
    "file-read": (SAFE + LB.replace('name     = "front"', 'name     = file("name.txt")'),
                  _retag(SAFE) + LB.replace('name     = "front"', 'name     = file("name.txt")')),
    "workspace": (SAFE + LB.replace('name     = "front"', "name     = terraform.workspace"),
                  _retag(SAFE) + LB.replace('name     = "front"', "name     = terraform.workspace")),
    "other-spelling": (SAFE + '\nlocals {\n  n = "a"\n}\n' + LB.replace('name     = "front"', 'name     = local["n"]'),
                       _retag(SAFE) + '\nlocals {\n  n = "a"\n}\n' + LB.replace('name     = "front"', 'name     = local["n"]')),
    "duplicate": (SAFE + LB + LB, _retag(SAFE) + LB + LB),
    "unpinned-module": (SAFE + MODULE % ("terraform-aws-modules/vpc/aws", ""),
                        _retag(SAFE) + MODULE % ("terraform-aws-modules/vpc/aws", "")),
    "module-version": (SAFE + PINNED, _retag(SAFE) + PINNED.replace("5.1.0", "5.2.0")),
    "terraform-block": (SAFE + LB + '\nterraform {\n  backend "s3" {\n    bucket = "a"\n  }\n}\n',
                        _retag(SAFE) + LB + '\nterraform {\n  backend "s3" {\n    bucket = "b"\n  }\n}\n'),
}


@pytest.mark.parametrize("value", ['upper("web")', '"%{ if true }a%{ else }b%{ endif }"'])
def test_a_plain_tag_may_hold_any_text(tmp_path, value):
    """The key says that nothing reads it, so it does not matter how its value is made."""
    assert _decision(tmp_path, SAFE + LB, SAFE.replace(NAME, f"Name = {value}") + LB) is Decision.SAFE
    assert _decision(tmp_path, SAFE + LB, SAFE.replace(NAME, "Name = file(\"web\")") + LB) is Decision.REVIEW


@pytest.mark.parametrize("name", sorted(STILL_REVIEW))
def test_still_review(tmp_path, name):
    before, after = STILL_REVIEW[name]
    assert before != after
    diff = _diff(tmp_path, before, after)
    assert not diff.complete, "the case must have a coverage gap to be meaningful"
    assert not diff.change_complete
    assert decide(diff).decision is Decision.REVIEW


def test_a_json_file_beside_the_change_is_not_inherited(tmp_path):
    diff = _diff(tmp_path, SAFE, _retag(SAFE), extra={"extra.tf.json": "{}"})
    assert not diff.change_complete and decide(diff).decision is Decision.REVIEW


def test_a_blocking_result_is_never_softened(tmp_path):
    opened = SAFE.replace('cidr_blocks = ["10.0.0.0/24"]', 'cidr_blocks = ["0.0.0.0/0"]', 1)
    for extra in (LB, PINNED):
        assert _decision(tmp_path, SAFE + extra, opened + extra) is Decision.BLOCK
        assert _decision(tmp_path, SAFE + extra, _retag(opened) + extra) is Decision.BLOCK


# --- property: the switch only ever turns REVIEW into SAFE, and only for a neutral change

EDITS = {
    "none": lambda text: text,
    "retag": _retag,
    "tag-added": lambda text: text.replace(NAME, NAME + '\n    Team = "payments"'),
    "ssh-open": lambda text: text.replace('cidr_blocks = ["10.0.0.0/24"]', 'cidr_blocks = ["0.0.0.0/0"]', 1),
    "ssh-wide": lambda text: text.replace('cidr_blocks = ["10.0.0.0/24"]', 'cidr_blocks = ["8.0.0.0/9"]', 1),
    "unmark": lambda text: text.replace('Sensitive = "true"', 'Sensitive = "false"'),
    "lb-public": lambda text: text.replace("internal = true", "internal = false"),
    "group-added": lambda text: text + PRIVATE_GROUP,
    "module-bumped": lambda text: text.replace("5.1.0", "5.2.0"),
}
NEUTRAL = {"none", "retag", "tag-added"}
GAPS = {"lb": LB, "pinned": PINNED, "unpinned": MODULE % ("terraform-aws-modules/vpc/aws", ""), "both": LB + PINNED,
        "none": ""}


@pytest.mark.parametrize("gap, first, second", [
    pytest.param(gap, first, second, id=f"{gap}-{first}-{second}")
    for gap in GAPS for first, second in itertools.combinations_with_replacement(sorted(EDITS), 2)
])
def test_the_switch_only_relaxes_neutral_changes(tmp_path, gap, first, second):
    before = SAFE + GAPS[gap]
    middle = EDITS[first](before)
    after = EDITS[second](middle)
    applied = {name for name, was, now in ((first, before, middle), (second, middle, after)) if was != now}
    off = decide(_diff(tmp_path, before, after, inherit=False)).decision
    diff = _diff(tmp_path, before, after)
    on = decide(diff).decision
    if on is not off:
        assert (off, on) == (Decision.REVIEW, Decision.SAFE)
        assert applied <= NEUTRAL and gap in ("lb", "pinned", "both")
        assert not diff.complete and diff.change_complete
    if off is Decision.BLOCK:
        assert on is Decision.BLOCK
    assert json.dumps(json_payload(diff, decide(diff))["analysis_complete"]) == json.dumps(diff.complete)


@pytest.mark.parametrize("name", ["http", "external", "provisioner", "module"])
def test_an_answer_that_is_asked_with_the_edited_part_can_differ(tmp_path, name):
    key = 'resource "aws_kms_key" "k" {\n  description = "%s"\n}\n'
    asks = {
        "http": 'data "http" "f" {\n  url = "https://example.com/${aws_kms_key.k.id}"\n}\n' + QUEUE % "data.http.f.response_body",
        "external": 'data "external" "f" {\n  program = ["p", aws_kms_key.k.id]\n}\n' + QUEUE % "data.external.f.result.policy",
        "provisioner": '\nresource "aws_lb" "front" {\n  name = aws_kms_key.k.id\n  provisioner "local-exec" {\n    command = "run"\n  }\n}\n',
        "module": 'module "m" {\n  source = "git::https://example.com/m.git?ref=main"\n  key = aws_kms_key.k.id\n}\n',
    }[name]
    assert _decision(tmp_path, SAFE + key % "a" + asks, SAFE + key % "b" + asks, same_files=True) is Decision.REVIEW
    alone = asks.replace("aws_kms_key.k.id", '"x"').replace("${\"x\"}", "x")
    assert _decision(tmp_path, SAFE + key % "a" + alone, SAFE + key % "b" + alone, same_files=True) is Decision.SAFE


@pytest.mark.parametrize("reader, decision", [
    ("", Decision.SAFE),
    ('resource "aws_iam_role_policy" "q" {\n  role = "r"\n  policy = jsonencode({ Statement = [{ Effect = "Allow", Resource = "*", '
     'Action = jsondecode(aws_iam_policy.p.policy).Statement[0].Action[0] }] })\n}\n', Decision.REVIEW),
    ('locals {\n  first = element(jsondecode(aws_iam_policy.p[0].policy).Statement[0].Action, 0)\n}\n', Decision.REVIEW),
    ('locals {\n  all = aws_iam_policy.p\n}\n', Decision.REVIEW),
    ('output "policy" {\n  value = aws_iam_policy.p.policy\n}\n', Decision.REVIEW),
    ('data "aws_iam_policy" "again" {\n  arn = aws_iam_policy.p.arn\n}\n', Decision.REVIEW),
    ('output "arn" {\n  value = aws_iam_policy.p.arn\n}\n', Decision.SAFE),
    ('resource "aws_iam_role_policy_attachment" "a" {\n  role = "r"\n  policy_arn = aws_iam_policy.p[0].arn\n  depends_on = [aws_iam_policy.p]\n}\n',
     Decision.SAFE),
    ('output "arn" {\n  value = aws_iam_policy.p[var.map[var.key]].arn\n}\n', Decision.SAFE),
    ('output "arns" {\n  value = [aws_iam_policy.p[*].arn, aws_iam_policy.p.*.id]\n}\n', Decision.SAFE),
    ('output "first" {\n  value = jsondecode(aws_iam_policy.p.east.policy).Statement[0].Action[0]\n}\n', Decision.REVIEW),
    ('output "first" {\n  value = jsondecode(aws_iam_policy.p["policy"]).Statement[0].Action[0]\n}\n', Decision.REVIEW),
    ('output "first" {\n  value = jsondecode(aws_iam_policy.p.name.policy).Statement[0].Action[0]\n}\n', Decision.REVIEW),
    ('module "m" {\n  source = "./m"\n  policies = aws_iam_policy.p[*]\n}\n', Decision.REVIEW),
    ('output "first" {\n  value = [for p in aws_iam_policy.p : jsondecode(p.policy).Statement[0].Action[0]]\n}\n', Decision.REVIEW),
], ids=["nobody", "another-policy", "a-local", "the-whole-resource", "an-output", "read-back", "its-arn", "an-attachment",
        "nested-index", "splats", "a-key", "brackets", "a-key-called-name", "a-module", "a-loop"])
def test_the_order_of_actions_counts_when_other_code_reads_the_policy(tmp_path, reader, decision):
    policy = 'resource "aws_iam_policy" "p" {\n  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = [%s], Resource = var.r }] })\n}\nvariable "r" {}\n'
    was, now = (SAFE + LB + policy % actions + reader for actions in ('"s3:GetObject", "s3:*"', '"s3:*", "s3:GetObject"'))
    assert _decision(tmp_path, was, now) is decision


@pytest.mark.parametrize("reader, decision", [("aws_iam_policy.p.name", Decision.REVIEW), ('aws_iam_policy.p["name"].name', Decision.SAFE)])
def test_a_key_of_several_resources_can_look_like_a_setting(tmp_path, reader, decision):
    policy = ('resource "aws_iam_policy" "p" {\n  for_each = toset(["name"])\n  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = [%s], '
              'Resource = var.r }] })\n}\nvariable "r" {}\nlocals {\n  one = ' + reader + '\n}\n')
    was, now = (SAFE + LB + policy % actions for actions in ('"s3:GetObject", "s3:*"', '"s3:*", "s3:GetObject"'))
    assert _decision(tmp_path, was, now) is decision


@pytest.mark.parametrize("reader, decision", [("aws_iam_policy.p.name", Decision.REVIEW), ('aws_iam_policy.p["name"].name', Decision.SAFE)])
def test_a_key_of_several_resources_can_look_like_a_setting(tmp_path, reader, decision):
    policy = ('resource "aws_iam_policy" "p" {\n  for_each = toset(["name"])\n  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = [%s], '
              'Resource = var.r }] })\n}\nvariable "r" {}\nlocals {\n  one = ' + reader + '\n}\n')
    was, now = (SAFE + LB + policy % actions for actions in ('"s3:GetObject", "s3:*"', '"s3:*", "s3:GetObject"'))
    assert _decision(tmp_path, was, now) is decision
