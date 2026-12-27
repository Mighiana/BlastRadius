"""Rules that came from changes of real public projects, each beside a change that looks alike and still needs a person."""

import io
import subprocess

import pytest

from blastradius.cli import run
from blastradius.gitsource import harmless_lock, reads_other_files_only
from blastradius.parser.program import same_providers
from blastradius.security.decision import Decision, decide
from tests.test_inherited import _repository, _repo_result
from tests.test_places import OLD, diff_of, places
from tests.test_program_versions import LOCK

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


def _dir(path):
    path.mkdir()
    return path


def _git_places(tmp_path, before, after):
    tmp_path.mkdir(exist_ok=True)
    result = _repo_result(tmp_path, before, after)
    return result["decision"], [(place["address"], place["text"]) for place in result["places_to_look"]]


def test_only_the_changed_file_of_an_unread_module(tmp_path):
    """One module cannot be read. An edit in the other one is judged as if it stood alone."""
    def files(unread, internal, delay=1, data="{}"):
        return {"infra/main.tf": MODULE % ("a", "./a") + MODULE % ("b", "./b"), "infra/a/main.tf": SERVER % unread,
                "infra/a/more.tf": SERVER.replace('"l"', '"m"') % "true", "infra/a/x.tf.json": "{}", "infra/a/data.json": data,
                "infra/b/main.tf": f'resource "aws_sqs_queue" "q" {{\n  delay_seconds = {delay}\n}}\n' + SERVER % internal}
    base = files("true", "true")
    unread = "changed, in a module that is not read"
    assert _git_places(tmp_path / "1", base, files("false", "true")) == ("REVIEW REQUIRED", [("a/main.tf", unread)])
    assert _git_places(tmp_path / "2", base, files("true", "true", data="[]")) == ("REVIEW REQUIRED", [("a/data.json", unread)])
    assert _git_places(tmp_path / "3", base, files("true", "true", delay=2)) == ("SAFE TO MERGE", [])
    assert _git_places(tmp_path / "4", base, files("true", "false")) == ("REVIEW REQUIRED", [("module.b.aws_lb.l", "internal changed")])


RECORD = 'resource "aws_route53_record" "r" {\n  zone_id = "Z"\n  name    = "%s"\n  type    = "%s"\n  records = ["%s"]\n}\n'


@pytest.mark.parametrize("before, after, safe", [
    (("a", "A", "10.0.0.1"), ("a", "A", "10.0.0.2"), True),
    (("www", "CNAME", "a.example.com"), ("www", "CNAME", "b.example.com"), True),
    (("api.${var.domain}", "CNAME", "a.example.com"), ("api.${var.domain}", "CNAME", "b.example.com"), True),
    (("_x1", "CNAME", "_y.acm-validations.aws"), ("_x2", "CNAME", "_y.acm-validations.aws"), False),
    (("s._domainkey", "CNAME", "s.dkim.amazonses.com"), ("t._domainkey", "CNAME", "t.dkim.amazonses.com"), False),
    (("k", "CNAME", "a.example.com"), ("k", "CNAME", "\\u005fa.example.com"), False),
    (("${var.token}", "CNAME", "a.example.com"), ("${var.token}", "CNAME", "b.example.com"), False),
    (("a", "TXT", "v=spf1 -all"), ("a", "TXT", "v=spf1 include:example.net -all"), False),
    (("a", "CAA", "0 issue \\\"amazon.com\\\""), ("a", "CAA", "0 issue \\\"letsencrypt.org\\\""), False),
], ids=["address", "alias", "alias-in-a-domain", "certificate", "mail-key", "written-as-a-code", "unknown-name", "who-sends-mail", "who-makes-certificates"])
def test_a_record_that_gives_a_right_needs_a_person(tmp_path, before, after, safe):
    result = decide(diff_of(tmp_path, OLD + RECORD % before, OLD + RECORD % after))
    assert (result.decision is Decision.SAFE) is safe, result.headline


STREAM = 'resource "aws_cloudwatch_log_stream" "s" {\n  name           = "audit"\n  log_group_name = "g"\n}\n'
BUDGET = ('resource "aws_budgets_budget" "b" {\n  budget_type = "COST"\n  limit_amount = "%s"\n  notification {\n'
          '    subscriber_email_addresses = ["%s"]\n  }\n}\n')
EACH = ('resource "datadog_monitor" "m" {\n  for_each = { team = "%s@example.com" }\n  name     = "m"\n  query    = "q"\n'
        '  message  = "Look @${each.value}"\n}\n')
NOTIFY = 'variable "notify" {\n  default = "x@example.com"\n}\n'
MONITOR = 'resource "datadog_monitor" "m" {\n  name    = "m"\n  query   = "%s"\n  message = "Look @%s"\n}\n'


@pytest.mark.parametrize("before, after, safe", [
    (STREAM, "", False),
    (BUDGET % (1, "a@example.com"), BUDGET % (2, "a@example.com"), True),
    (BUDGET % (1, "a@example.com"), BUDGET % (1, "b@example.org"), False),
    ("", BUDGET % (1, "a@example.com"), False),
    (MONITOR % ("a", "x@example.com"), MONITOR % ("b", "x@example.com"), True),
    (MONITOR % ("a", "x@example.com"), MONITOR % ("a", "y@example.org"), False),
    (MONITOR % ("a", "x@example.com"), "", True),
    ("", MONITOR % ("a", "x@example.com"), False),
    ("", MONITOR % ("a", "slack-alerts"), True),
    (NOTIFY + MONITOR % ("a", "x@example.com"), NOTIFY + MONITOR % ("a", "${var.notify}"), False),
    (NOTIFY + MONITOR % ("a", "${var.notify}"), NOTIFY + MONITOR % ("b", "${var.notify}"), True),
    (NOTIFY + MONITOR % ("a", "${var.notify}"), NOTIFY.replace("x@", "y@") + MONITOR % ("a", "${var.notify}"), False),
    (NOTIFY + MONITOR % ("a", "ops@${var.notify}"), NOTIFY + MONITOR % ("a", "sales@${var.notify}"), False),
    (EACH % "a", EACH % "b", False),
    (MONITOR % ("a", "slack-a"), MONITOR % ("a", "slack-b"), False),
    (EACH.replace('"%s@example.com"', "true"), EACH.replace('"%s@example.com"', "1"), False),
    ("", MONITOR % ("a", "x\\u0040example.com"), False),
], ids=["log-events-lost", "budget-amount", "budget-receiver", "new-budget", "monitor", "monitor-receiver", "monitor-gone",
        "new-monitor-to-an-address", "new-monitor", "receiver-in-a-variable", "same-variable", "variable-with-another-receiver",
        "part-of-an-address", "address-in-for-each", "another-channel", "another-type-of-value",
        "written-as-a-code"])
def test_lost_logs_and_new_receivers_need_a_person(tmp_path, before, after, safe):
    result = decide(diff_of(tmp_path, OLD + before, OLD + after))
    assert (result.decision is Decision.SAFE) is safe, result.headline


OPEN_WHEN = 'resource "aws_lb" "l" {\n  name     = "l"\n  internal = %s\n}\n'
LOCKED, NEWER = LOCK % ("5.1.0", "a", "3.1.0"), LOCK % ("5.1.0", "a", "3.2.0")


@pytest.mark.parametrize("internal, changed", [
    ('tobool(data.external.s.result.internal)', {"infra/prod.tfvars.json": ('{"internal":"true"}', '{"internal":"false"}')}),
    ('fileexists("../dev/.terraform.lock.hcl")', {"dev/.terraform.lock.hcl": (LOCKED, None)}),
    ('strcontains(file(".terraform.lock.hcl"), "3.1.0")', {"infra/.terraform.lock.hcl": (LOCKED, NEWER)}),
    ('length(fileset("..", "**/*.hcl")) > 1', {"dev/.terraform.lock.hcl": (LOCKED, None)}),
    ('fileexists("${var.old}/.terraform.lock.hcl")', {"dev/.terraform.lock.hcl": (LOCKED, None)}),
], ids=["program", "lock-exists", "lock-text", "listed", "lock-in-a-variable-folder"])
def test_a_file_that_decides_who_can_connect(tmp_path, internal, changed):
    """A lock file is harmless as a list of providers, not as data. A program can read any file."""
    program = 'data "external" "s" {\n  program = ["python3", "settings.py"]\n}\nvariable "old" {\n  default = "../dev"\n}\n'
    main = {"infra/main.tf": (program if "external" in internal else program[program.index("variable"):]) + OPEN_WHEN % internal,
            "dev/x.txt": "x"}
    before, after = ({**main, **{path: texts[side] for path, texts in changed.items() if texts[side]}} for side in (0, 1))
    decision, found = _git_places(tmp_path, before, after)
    assert decision == "REVIEW REQUIRED" and found


def test_a_lock_file_below_the_folder_is_not_used(tmp_path):
    before = {"infra/main.tf": OLD + SERVER % "true", "infra/sub/.terraform.lock.hcl": LOCKED}
    assert _git_places(tmp_path, before, {"infra/main.tf": before["infra/main.tf"]}) == ("SAFE TO MERGE", [])


def test_a_changed_policy_file_is_named_beside_another_edit(tmp_path):
    main = OPEN_WHEN % "true" + 'resource "aws_iam_policy" "p" {\n  name   = "p"\n  policy = file("policy.json")\n}\n' + (
        'variable "n" {}\nlocals {\n  notes = file("../${var.n}.txt")\n}\n')
    text = '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "%s", "Resource": "*"}]}'
    before = {"infra/main.tf": main, "infra/policy.json": text % "s3:GetObject", "notes.txt": "1"}
    after = {"infra/main.tf": main.replace('name     = "l"', 'name     = "l2"'), "infra/policy.json": text % "*", "notes.txt": "2"}
    out = io.StringIO()
    run(["--repo", str(_repository(tmp_path, before, after)), "--base", "main", "--head", "change", "--terraform-dir", "infra",
         "--format", "pr"], out)
    assert "policy.json: changed, and the Terraform code may use this file" in out.getvalue().replace("\\", "")
    assert "need no review" not in out.getvalue() and "a changed file that was not read: ../notes.txt" in out.getvalue().replace("\\", "")


@pytest.mark.parametrize("path, internal", [
    ("infra/sub/.terraform.lock.hcl", 'fileexists("sub/.terraform.lock.hcl")'), ("infra/sub/config.tf", 'fileexists("sub/config.tf")'),
    ("infra/README.md", "tobool(data.external.s.result.internal)")])
def test_the_rest_is_not_called_harmless_when_the_code_may_read_it(tmp_path, path, internal):
    main = 'data "external" "s" {\n  program = ["python3", "settings.py"]\n}\n' + OPEN_WHEN % internal
    before = {"infra/main.tf": main, path: "# x\n"}
    out = io.StringIO()
    run(["--repo", str(_repository(tmp_path, before, {"infra/main.tf": main.replace('name     = "l"', 'name     = "l2"')})),
         "--base", "main", "--head", "change", "--terraform-dir", "infra", "--format", "pr"], out)
    text = out.getvalue().replace("\\", "")
    assert "REVIEW REQUIRED" in text
    if path == "infra/README.md":   # nothing says that the program reads it
        assert "The other edits in this change need no review" in text
    else:
        assert path.removeprefix("infra/") + ": changed, and the Terraform code may use this file" in text


def test_a_new_folder_with_parts_of_another_one(tmp_path):
    """Everything counts as new, so what a part lost on the way must not stay hidden."""
    topic = 'resource "aws_sns_topic" "t" {\n  name = "t"\n}\n'
    alone = _repo_result(_dir(tmp_path / "1"), {"old/main.tf": topic}, {"old/main.tf": topic, "infra/main.tf": topic})
    moved = _repo_result(_dir(tmp_path / "2"), {"old/main.tf": topic}, {"infra/main.tf": topic})
    codes = [[d["code"] for d in result["coverage_diagnostics"]] for result in (alone, moved)]
    assert "TERRAFORM_MAY_HAVE_MOVED" not in codes[0] and "TERRAFORM_MAY_HAVE_MOVED" in codes[1]
    assert moved["decision"] == "REVIEW REQUIRED"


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
