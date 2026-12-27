"""Rules that came from changes of real public projects, each beside a change that looks alike and still needs a person."""

import subprocess

import pytest

from blastradius.gitsource import harmless_lock, reads_other_files_only
from blastradius.parser.program import same_providers
from blastradius.security.decision import Decision, decide
from tests.test_places import OLD, diff_of, places
from tests.test_program_versions import LOCK
from tests.test_variables_followed import _repo_result

TOPIC = 'resource "aws_sns_topic" "t" {\n  name = "t"\n%s}\n'
VOLUME = 'resource "aws_ebs_volume" "v" {\n  availability_zone = "eu-central-1a"\n  encrypted = %s\n  type = "%s"\n}\n'
ZONE = 'resource "aws_route53_zone" "z" {\n  name = "a.example"\n%s}\n'
GROUP = 'resource "aws_iam_group" "g" {\n  name = "g"\n}\n'
ALARM = '''resource "aws_cloudwatch_metric_alarm" "a" {
  alarm_name          = "a"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  alarm_actions       = [%s]
  metric_query {
    id         = "e"
    expression = "IF(m > 1, 1, 0)"
  }
}
'''


def providers(aws="~> 5.0", other="~> 1.0", source="auth0/auth0", more=""):
    return ('terraform {\n  required_providers {\n    aws = {\n      source  = "hashicorp/aws"\n      version = "%s"\n    }\n'
            '    auth0 = {\n      source  = "%s"\n      version = "%s"\n    }\n  }\n%s}\n') % (aws, source, other, more)


@pytest.mark.parametrize("before, after, safe", [
    (TOPIC % "", TOPIC % '  kms_master_key_id = "alias/aws/sns"\n', False),   # who sends to the topic may not use the key
    (TOPIC % '  kms_master_key_id = "alias/aws/sns"\n', TOPIC % "", False),
    (TOPIC % '  kms_master_key_id = "alias/a"\n', TOPIC % '  kms_master_key_id = "alias/b"\n', False),
    (VOLUME % ("true", "gp2"), VOLUME % ("true", "gp3"), True),
    (VOLUME % ("true", "gp2"), VOLUME % ("false", "gp3"), False),
    ("", ZONE % "", True),
    ("", ZONE % '  vpc {\n    vpc_id = "vpc-1"\n  }\n', False),
    (ZONE % "", ZONE.replace("a.example", "b.example") % "", False),
    ("", GROUP, True),
    ("", GROUP + 'resource "aws_iam_group_policy_attachment" "a" {\n  group = aws_iam_group.g.name\n'
                 '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n', False),
    ("", ALARM % '"arn:aws:sns:eu-central-1:111122223333:alerts"', True),
    ("", ALARM % '"arn:aws:automate:eu-central-1:ec2:terminate"', False),
    (providers(), providers(other="~> 2.0"), True),
    (providers(), providers("~> 5.40", "~> 2.0"), True),
    (providers(), providers("~> 6.0"), False),
    (providers(), providers(source="other/auth0"), False),
    (providers(), providers(more='  required_version = ">= 1.9"\n'), True),
    (providers(), providers(more='  backend "s3" {}\n'), False),
], ids=["key-added", "key-removed", "key-replaced", "disk-type", "disk-type-and-encryption", "zone", "zone-in-a-network", "zone-renamed",
        "group", "group-with-a-policy", "alarm-expression", "alarm-that-stops-a-server", "other-provider", "both-providers",
        "next-major-version", "another-source", "newer-terraform", "backend"])
def test_beside_old_parts(tmp_path, before, after, safe):
    result = decide(diff_of(tmp_path, OLD + before, OLD + after))
    assert (result.decision is Decision.SAFE) is safe, result.headline


SHOW = 'output "o" {\n  value     = aws_lb.old.name\n  sensitive = %s\n}\n'


@pytest.mark.parametrize("before, after, text", [
    (SHOW % "true", (SHOW % "false").replace("aws_lb.old.name", "var.db_password"), "sensitive, value changed"),
    ("", (SHOW % "true").replace("aws_lb.old.name", "var.db_password"), "is new"),
])
def test_an_output_is_named_with_what_changed(tmp_path, before, after, text):
    assert ("output.o", text) in places(diff_of(tmp_path, OLD + before, OLD + after))


MODULE = 'module "%s" {\n  source = "%s"\n}\n'
SERVER = 'resource "aws_lb" "l" {\n  name     = "l"\n  internal = %s\n}\n'


def _git_places(tmp_path, before, after):
    tmp_path.mkdir(exist_ok=True)
    result = _repo_result(tmp_path, before, after)
    return result["decision"], [(place["address"], place["text"]) for place in result["places_to_look"]]


def test_only_the_changed_file_of_an_unread_module(tmp_path):
    """One module cannot be read. An edit in the other one is judged as if it stood alone."""
    def files(unread, read):
        return {"infra/main.tf": MODULE % ("a", "./a") + MODULE % ("b", "./b"), "infra/a/main.tf": SERVER % unread,
                "infra/a/more.tf": SERVER.replace('"l"', '"m"') % "true", "infra/a/x.tf.json": "{}",
                "infra/b/main.tf": f'resource "aws_sqs_queue" "q" {{\n  delay_seconds = {read}\n}}\n' + SERVER % "true"}
    decision, found = _git_places(tmp_path / "1", files("true", 1), files("false", 1))
    assert decision == "REVIEW REQUIRED" and found == [("a/main.tf", "changed, in a module that is not read")]
    decision, found = _git_places(tmp_path / "2", files("true", 1), files("true", 2))
    assert "a/main.tf" not in dict(found) and all(address.startswith("module.b.") for address in dict(found))


def test_the_same_edit_in_every_copy_is_one_place(tmp_path):
    def files(internal):
        return {"infra/main.tf": "".join(MODULE % (name, "./a") for name in "xyz"), "infra/a/main.tf": SERVER % internal}
    decision, found = _git_places(tmp_path, files("true"), files("false"))
    [(address, text)] = found
    assert decision == "REVIEW REQUIRED" and address.startswith("module.") and text == "internal changed, also in 2 more copies of the module"


def test_an_unreadable_file_of_values_matters_only_for_a_variable(tmp_path):
    base = {"infra/terraform.tfvars": "\x00GITCRYPT", "infra/main.tf": 'variable "a" {\n  default = "x"\n}\n' + SERVER % "true" + ZONE % ""}
    edits = {'resource "aws_iam_group" "g" {\n  name = "g"\n}\n': "SAFE TO MERGE",
             'resource "aws_iam_group" "g" {\n  name = var.a\n}\n': "REVIEW REQUIRED"}
    for number, (edit, expected) in enumerate(edits.items()):
        decision, _ = _git_places(tmp_path / str(number), base, {**base, "infra/main.tf": base["infra/main.tf"] + edit})
        assert decision == expected
    decision, _ = _git_places(tmp_path / "file", base, {**base, "infra/terraform.tfvars": "\x00GITCRYPT2"})
    assert decision == "REVIEW REQUIRED"


@pytest.mark.parametrize("code, only", [
    ('data "template_file" "t" {\n  template = file("${path.module}/a.json")\n}\n', True),
    ('data "template_file" "t" {\n  filename = "${path.module}/a"\n}\n', False),
    ('data "template_file" "t" {\n  template = file("${path.module}/main.tf")\n}\n', False),
    ('data "template_file" "t" {\n  template = file(var.name)\n}\n', False),
    ('locals {\n  a = file(\n    "${path.module}/a.js",\n  )\n}\n', True),
    ('data "local_file" "t" {\n  filename = "a"\n}\n', False),
])
def test_what_the_code_reads(code, only):
    assert reads_other_files_only([code], [("main.tf", "100644")], documents=False) is only


@pytest.mark.parametrize("old, new, same", [
    (("5.1.0", "a", "3.1.0"), ("5.2.0", "b", "3.2.0"), True), (("5.1.0", "a", "3.1.0"), ("6.0.0", "b", "3.1.0"), False)])
def test_the_lock_file_of_an_update(old, new, same):
    assert same_providers(LOCK % old, LOCK % new) is same
    assert not same_providers(None, LOCK % new) and not same_providers(LOCK % old, "?")


@pytest.mark.parametrize("path, folder, same, harmless", [
    ("infra/.terraform.lock.hcl", "infra", True, True), ("infra/.terraform.lock.hcl", "infra", False, False),
    (".terraform.lock.hcl", ".", False, False), ("other/.terraform.lock.hcl", "infra", False, True), ("infra/a.hcl", "infra", True, False)])
def test_which_lock_file_counts(path, folder, same, harmless):
    assert harmless_lock(path, folder, same) is harmless


@pytest.mark.parametrize("more, expected", [("", "SAFE TO MERGE"), ('resource "aws_iam_user" "u" {\n  name = "u"\n}\n', "REVIEW REQUIRED")])
def test_a_project_with_a_new_folder(tmp_path, more, expected):
    def git(*args):
        subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@example.com", *args], cwd=tmp_path, check=True, capture_output=True)
    from tests.test_program_versions import io, json, run
    git("init", "-q", "-b", "main", ".")
    (tmp_path / "README.md").write_text("a", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "x")
    (tmp_path / "infra").mkdir()
    (tmp_path / "infra" / "main.tf").write_text('resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n' + more, encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "y")
    stream = io.StringIO()
    assert run(["--repo", str(tmp_path), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "infra", "--format", "json"], stream=stream) == 0
    assert json.loads(stream.getvalue())["decision"] == expected
