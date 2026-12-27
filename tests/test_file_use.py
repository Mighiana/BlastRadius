"""Which changed files beside the Terraform code are certainly not used. A file that may be used must never be left out."""

import io
import json
import subprocess

import pytest

from blastradius.gitsource import prepare_comparison
from blastradius.graph.inherited import _same_policy
from blastradius.parser.code_only import code_only, same_code
from blastradius.parser.file_use import _uses, files_beside, programs_read_none
from blastradius.parser.links import linked_files
from blastradius.parser.script_files import FileDigests, without

MAIN = "infra/main.tf"


def _code(value):
    return value if isinstance(value, dict) else {MAIN: value}


def _used(code, path, root="infra", values_only=False):
    uses = _uses(_code(code), root, values_only)
    return bool(uses.everything or uses.given) or uses.path(path)


CALLED = {MAIN: 'module "m" {\n  source = "./m"\n  f      = "${path.module}/p.json"\n}\n', "infra/m/a.tf": "x = file(var.f)\n"}
NOT_KNOWN = {MAIN: 'module "m" {\n  source = "./m"\n  f      = var.g\n}\n', "infra/m/a.tf": "x = file(var.f)\n"}


@pytest.mark.parametrize("code, path", [
    ('x = file("p.json")', "infra/p.json"),
    ('x = file("p.json")', "live/p.json"),   # a module runs in the folder of its caller
    ('x = file("${path.module}/p.json")', "infra/p.json"),
    ('x = file("${path.module}/../web/q.json")', "web/q.json"),
    ('x = file("${path.root}/web/q.json")', "a/web/q.json"),
    ('x = file("${path.cwd}/web/q.json")', "web/q.json"),
    ('x = file("policies/${var.name}.json")', "infra/policies/a.json"),
    ('x = file("policies/${var.name}/x.json")', "infra/policies/a/x.json"),
    ('x = file("${var.name}.json")', "a/b.json"),
    ('x = file("\\u002e./web/q.json")', "web/q.json"),
    ("x = file(var.a)", "infra/y.txt"),
    ("x = [for f in var.l : file(f)]", "infra/y.txt"),
    ('x = [for f in fileset(path.module, "p/*.json") : file("${path.module}/${f}")]', "infra/p/y.json"),
    ('x = fileset("${path.module}/p", "*.json")', "infra/p/y.json"),
    ('x = fileset(var.folder, "*.json")', "web/y.json"),
    ('x = file("${dirname(path.module)}/web/q.json")', "web/q.json"),
    ("x = dirname(path.module)", "web/q.py"),
    ("x = { folder = path.module }", "infra/a/q.py"),
    ("x = path.cwd", "web/q.py"),
    ('x = file(join("", [path.module, "/../web/q.json"]))', "web/q.json"),
    ('x = file(join("/", ["..", "web", "q.json"]))', "web/q.json"),
    ('x = file(format("%s/web/%[2]s.json", path.module, "q"))', "infra/web/q.json"),
    ('x = file("${lookup(var.m, "a")}.json")', "web/q.json"),
    ('x = file("${lookup(var.m, "a")}")', "web/q.json"),
    ('x = file("a/${lookup(var.m, "a")}")', "infra/a/q.json"),
    ('x = <<EOF\n${file("${path.module}/q.json")}\nEOF', "infra/q.json"),
    ('x = file(var.a ? "a.json" : "b.json")', "infra/b.json"),
    ('locals {\n  a = "${path.module}/x.json"\n}\nx = file(local.a)', "infra/x.json"),
    ('locals {\n  a = var.b\n}\nx = file(local.a)', "infra/y.txt"),
    ('locals {\n  a = "${lookup(var.m, "")}"\n}\nx = file(local.a)', "infra/y.txt"),
    (CALLED, "infra/p.json"),
    (NOT_KNOWN, "infra/y.txt"),
    # what a provider, a module or a program can get
    ('data "archive_file" "z" {\n  source_dir = "${path.module}/../app"\n}', "app/a/main.py"),
    ('data "archive_file" "z" {\n  source_dir = var.folder\n}', "app/main.py"),
    ('x = [{ name = "a", source_dir = var.folder }]', "app/main.py"),
    ("  files = [\n    var.a,\n  ]", "app/main.py"),
    ("  filename = each.value.file", "app/main.py"),
    ("  source_dir = module.build.folder", "app/main.py"),
    ('locals {\n  c = yamldecode(file("c.yaml"))\n}', "app/main.py"),
    ('  provisioner "local-exec" {\n    command = "echo"\n  }', "app/main.py"),
    ('module "m" {\n  source = "acme/lambda/aws"\n}', "infra/src/main.py"),
    ('module "m" {\n  source = "../gone"\n}', "app/main.py"),
    ('x = provider::acme::read("a")', "app/main.py"),
], ids=range(43))
def test_a_file_that_the_code_can_use(code, path):
    assert _used(code, path)


@pytest.mark.parametrize("code, path", [
    ('x = file("${path.module}/p.json")', "infra/q.json"),
    ('x = file("${path.module}/p.json")', "app/p.json"),
    ('x = file("policies/${var.name}.json")', "app/main.py"),
    ('x = file("policies/${var.name}.json")', "infra/policies/a.py"),
    ('x = fileset("${path.module}/p", "*.json")', "infra/p/y.py"),
    ('x = file("${basename(abspath(path.module))}.json")', "infra/main.py"),
    ("# see file(var.x)\nx = 1 # ../web/q.json", "web/q.json"),
    ('  description = "Reads ../web/q.json"', "web/q.json"),
    ('variable "a" {\n  validation {\n    error_message = "Not ${var.a}."\n  }\n}', "app/main.py"),
    ('locals {\n  a = "${path.module}/x.json"\n}\nx = file(local.a)', "infra/y.json"),
    (CALLED, "infra/y.json"),
    ('data "archive_file" "z" {\n  source_dir = "${path.module}/../app"\n}', "web/main.py"),
    ('resource "aws_lambda_function" "f" {\n  filename = data.archive_file.z.output_path\n}', "app/main.py"),
], ids=range(13))
def test_a_file_that_the_code_does_not_use(code, path):
    assert not _used(code, path)


ASKS = 'data "external" "v" {\n  program = ["bash", "${path.module}/v.sh"]\n}\n'


@pytest.mark.parametrize("script, changed, none", [
    ("echo '{}'", ["app/main.py"], True),
    ("git describe --tags", ["app/main.py"], True),
    ("cat app/main.py", ["app/main.py"], False),
    ("cat $1.py", ["app/main.py"], False),
    ("git ls-files -s", ["app/main.py"], False),
    ("find . -type f", ["app/main.py"], False),
    ("cat app/*", ["app/main.py"], False),
    ("source ./lib.sh", ["app/main.py"], False),
    (None, ["app/main.py"], False),
    ("cat ../infra/main.tf", ["infra/main.tf"], False),
    ("grep -r version .", ["infra/main.tf"], False),
], ids=range(11))
def test_what_a_program_reads(script, changed, none):
    texts = {} if script is None else {"infra/v.sh": script}
    tree = {"infra/v.sh", "infra/main.tf", "app/main.py"}
    assert programs_read_none({MAIN: ASKS}, "infra", changed, tree, lambda paths: texts) is none


@pytest.mark.parametrize("script, none", [
    ("import json\nprint('{}')", True),
    ("import helper\nprint(helper.values())", False),
    ("from tools.values import v\nprint(v())", False),
    ("# not a helper\nprint('{}')", True),
    ("import sys\nsys.path.append('../lib')\nimport other\nprint(other.values())", False),
], ids=["alone", "a-helper", "a-folder", "a-comment", "another-place"])
def test_what_the_helpers_of_a_program_read(script, none):
    """`import helper` names a file without its ending, and what that one reads is not looked for."""
    asks = 'data "external" "v" {\n  program = ["python3", "${path.module}/v.py"]\n}\n'
    tree = {"infra/v.py", "infra/helper.py", "infra/tools/values.py", "lib/other.py", "app/data.json", MAIN}
    assert programs_read_none({MAIN: asks}, "infra", ["app/data.json"], tree, lambda paths: {"infra/v.py": script}) is none


def _git(repo, *args):
    subprocess.run(["git", "-c", "user.name=a", "-c", "user.email=a@example.invalid", *args], cwd=repo, check=True, capture_output=True)


BASE = {
    MAIN: 'resource "aws_sns_topic" "t" {\n  policy = file("${path.module}/policies/topic.json")\n}\n',
    "infra/policies/topic.json": "{}", "infra/README.md": "a", "README.md": "a", "app/main.py": "a", "app/run.sh": "a", "shared/x.json": "{}",
}


def _compared(tmp_path, change, base=None, links=None):
    """The comparison of a commit with these files, and links, with one in which `change` is written."""
    repo = tmp_path / "repo"
    for name, text in {**BASE, **(base or {})}.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    for name, target in (links or {}).items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).symlink_to(target)
    _git(repo.parent, "init", "-q", str(repo))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "a")
    for name, text in change.items():
        (repo / name).write_text(text)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "b", "--allow-empty")
    return prepare_comparison(repo, "HEAD~1", "HEAD", tmp_path / "work", "infra")


CODE = 'resource "aws_sns_topic" "t" {\n  policy = %s\n}\n'


@pytest.mark.parametrize("change, base, links, same", [
    ({}, None, None, True),
    ({"README.md": "b", "infra/README.md": "b"}, None, None, True),
    ({"app/main.py": "b"}, None, None, True),
    ({"infra/policies/topic.json": "[]"}, None, None, False),
    ({"app/main.py": "b", "infra/policies/topic.json": "[]"}, None, None, False),
    ({MAIN: BASE[MAIN] + "# a\n", "app/main.py": "b"}, None, None, True),
    # behind a link
    ({"shared/x.json": "[]"}, {MAIN: CODE % 'file("${path.module}/x.json")'}, {"infra/x.json": "../shared/x.json"}, False),
    ({"shared/x.json": "[]"}, {MAIN: CODE % 'file("${path.module}/s/x.json")'}, {"infra/s": "../shared"}, False),
    ({"shared/x.json": "[]"}, {MAIN: CODE % 'file("../s/${var.a}.json")'}, {"s": "shared"}, False),
    ({MAIN: CODE % 'file("${path.module}/x.json")' + "# b\n"}, {MAIN: CODE % 'file("${path.module}/x.json")'}, {"infra/x.json": "main.tf"}, False),
    ({"app/main.py": "b"}, None, {"app/run": "run.sh", "docs": "app"}, True),
    ({"app/main.py": "b"}, {MAIN: CODE % 'file("${path.module}/s/x.json")'}, {"infra/s": "../../outside"}, False),
    # a template can read files
    ({"shared/x.json": "[]"}, {MAIN: CODE % 'templatefile("${path.module}/t.tpl", {})', "infra/t.tpl": 'a ${file("../shared/x.json")}'}, None, False),
    ({"shared/x.json": "[]"}, {MAIN: CODE % 'templatefile("${path.module}/t.tpl", {})', "infra/t.tpl": "a ${b}"}, None, True),
    ({"infra/t.tpl": "b"}, {MAIN: CODE % 'templatefile("${path.module}/t.tpl", {})', "infra/t.tpl": "a ${b}"}, None, False),
    # a program
    ({"app/main.py": "b"}, {MAIN: ASKS + CODE % "data.external.v.result.p", "infra/v.sh": "cat ../app/main.py"}, None, False),
    ({"app/main.py": "b"}, {MAIN: ASKS + CODE % "data.external.v.result.p", "infra/v.sh": "echo '{}'"}, None, True),
    ({"app/main.py": "b"}, {MAIN: ASKS + CODE % "data.external.v.result.p", "app/v.sh": "ls -lR"}, {"infra/v.sh": "../app/v.sh"}, False),
    ({"infra/v.sh": "echo '{}' "}, {MAIN: ASKS + CODE % "data.external.v.result.p", "infra/v.sh": "echo '{}'"}, None, False),
    # a document that a program names
    ({"infra/README.md": "b"}, {MAIN: ASKS + CODE % "data.external.v.result.p", "infra/v.sh": "cat README.md"}, None, False),
    ({"infra/README.md": "b"}, {MAIN: ASKS + CODE % "data.external.v.result.p", "infra/v.sh": "echo '{}'"}, None, True),
], ids=range(21))
def test_a_change_of_other_files(tmp_path, change, base, links, same):
    assert _compared(tmp_path, change, base, links).same_files is same


@pytest.mark.parametrize("value, same", [
    ("file(var.a)", True),
    ("[for f in var.l : filebase64sha256(f)]", True),
    ('[for f in fileset(path.module, "p/*.json") : file(f)]', True),
    ('"${file(var.a)}${var.a}/infra"', True),
    # these can read a Terraform file
    ('[for f in fileset(path.module, "**") : filesha1("${path.module}/${f}")]', False),
    ('[for f in fileset(var.folder, "**") : filesha1("${var.folder}/${f}")]', False),
    ('[for f in fileset(var.folder, var.names) : filesha1("${var.folder}/${f}")]', False),
    ('[for f in fileset("${var.a}/infra", "**") : filesha1(f)]', False),
    ('file("${path.module}/${var.a}")', False),
    ('file("${var.a}.tf")', False),
    ('[for n in ["main.tf"] : file(n)]', False),
    ('"${templatefile(var.a, {})}${file("t.tpl")}"', False),   # `t.tpl` can be that template, and it reads a file
    ('filesha256(join(".", ["main", "tf"]))', False),
    ('concat([for f in var.files : file(f)], [for f in [\n    join(".", ["main", "tf"])\n  ] : file(f)])', False),
    ('concat([for f in var.files : file(f)], [for f, x in { (join(".", ["main", "tf"])) = 1 } : file(f)])', False),
    ('concat([for f in var.files : file(f)], [for f in var.b ? ["x"] : [join(".", ["main", "tf"])] : file(f)])', False),
    ('[for f in [join(".", ["main", "tf"])] : filesha256(f)]', False),
    ('filesha256("${path.module}/main.${lower("TF")}")', False),
], ids=range(18))
def test_a_name_that_a_person_gives_is_not_a_terraform_file(tmp_path, value, same):
    """`file(var.certificate)`: any file can be meant, but a `.tf` file holds no value for anybody."""
    code = CODE % value
    assert _compared(tmp_path, {MAIN: code + "# b\n"}, {MAIN: code, "t.tpl": '${file("main.tf")}'}).same_files is same
    if value == "file(var.a)":
        _git(tmp_path / "repo", "checkout", "-q", "HEAD~1")
        (tmp_path / "again").mkdir()
        assert _compared(tmp_path / "again", {"README.md": "b"}, {MAIN: code}).same_files is False


@pytest.mark.parametrize("change, value, same", [
    ({MAIN: "# b\n"}, '"${var.a}-app"', True),
    ({"app/x.json": "2"}, '"${var.a}-app"', False),
    ({"app/x.json": "2"}, 'file("${path.module}/../app/app/x.json")', False),
], ids=["nothing-there", "perhaps-used", "used"])
def test_a_link_to_its_own_folder(tmp_path, change, value, same):
    """`docs/docs -> .`: what is behind the link is known, it is the folder."""
    code = CODE % value
    change = {name: code + text if name == MAIN else text for name, text in change.items()}
    assert _compared(tmp_path, change, {MAIN: code, "app/x.json": "1"}, {"app/app": "."}).same_files is same


def test_only_files_that_may_be_used_are_named(tmp_path):
    comparison = _compared(tmp_path, {"app/main.py": "b", "infra/policies/topic.json": "[]"})
    assert "../app/main.py" not in comparison.head_digests.digests
    assert "policies/topic.json" in comparison.head_digests.digests


def test_what_a_link_leads_to():
    entries = {"a.json": ("100644", "1"), "l": ("120000", "a"), "k": ("120000", "b"), "d/x": ("100644", "2"), "f": ("120000", "c"),
               "out": ("120000", "d"), "g": ("120000", "e"), "h/k": ("120000", "f")}
    texts = {"a": b"a.json", "b": b"l", "c": b"d", "d": b"../a", "e": b"h", "f": b"../a.json"}
    found = linked_files(entries, ["l", "k", "f", "out", "g"], texts.get)
    assert {link: target for link, (target, _) in found.items()} == {"l": "a.json", "k": "a.json", "f": "d"}
    other = linked_files({**entries, "d/x": ("100644", "3")}, ["l", "f"], texts.get)
    assert other["l"] == found["l"] and other["f"] != found["f"]
    assert linked_files(entries, ["l"], lambda name: None) == {}   # not read


def test_a_file_that_is_not_used_is_left_out():
    files = FileDigests({"../app/a.py": "1", "b.json": "2"})
    assert without(files, {"app/a.py"}, "infra").digests == {"b.json": "2"}


def test_too_many_files_are_not_looked_at():
    trees = [{f"app/{n}.py": ("100644", str(n + side)) for n in range(600)} for side in (0, 1)]
    beside = files_beside([{MAIN: "x = 1"}] * 2, "infra", trees, [FileDigests({})] * 2, [lambda paths: {}] * 2)
    assert not beside.unused and not beside.no_code_read


@pytest.mark.parametrize("old, new, same", [
    ('a = "x"\n', '# why\n\na   =  "x"   \n', True),
    ('a = "x"\n', 'a = "x" # why\n', False),   # not certain enough
    ('a = "x"\n', 'a = "x  "\n', False),
    ('a = [\n  "FOO = bar; run",\n]\n', 'a = [\n  "FOO=bar; run",\n]\n', False),   # a line of a script
    ('a = {\n  "x-y" = 1\n}\n', 'a = {\n  "x-y"=1\n}\n', True),
    ("a = <<EOF\n# x\nEOF\n", "a = <<EOF\n# y\nEOF\n", False),
    ("a = <<EOF\nx\nEOF\n# b\n", "a = <<EOF\nx\nEOF\n", True),
    ("a = <<-EOF\n  x\n  EOF\n# b\n", "a = <<-EOF\n  x\n  EOF\n# c\n", True),
    ("a = <<EOF\n${<<B\nEOF\nB\n}\n# x\nEOF\n", "a = <<EOF\n${<<B\nEOF\nB\n}\n# y\nEOF\n", False),
    ("/*\n# a */ b = 1\n", "/*\n# a */ b = 2\n", False),
    ("a == b\n", "a = = b\n", False),
    ("a = 1\r\n", "a = 1\n", True),
], ids=range(12))
def test_the_same_code(old, new, same):
    assert same_code(old, new) is same


def test_only_whole_lines_are_left_out():
    assert code_only('# a\nresource "x" "y" {\n  a  = "b" // c\n\n}\n') == 'resource "x" "y" {\na="b" // c\n}'


VARIABLE = 'variable "a" {\n  description = "%s"\n  default = {\n    description = "%s"\n  }\n}\n'


@pytest.mark.parametrize("old, new, same", [
    (VARIABLE % ("x", "y"), VARIABLE % ("z", "y"), True),
    (VARIABLE % ("x", "y"), VARIABLE % ("x", "z"), False),   # a value
    ('resource "a" "b" {\n  description = "x"\n}\n', 'resource "a" "b" {\n  description = "y"\n}\n', False),
    ('variable "a" {\n  default = { # }\n    description = "x"\n  }\n}\n', 'variable "a" {\n  default = { # }\n    description = "y"\n  }\n}\n', False),
], ids=range(4))
def test_the_description_of_a_variable(old, new, same):
    assert same_code(old, new) is same


DOCUMENT = """data "aws_iam_policy_document" "d" {
  statement {
    actions   = [%s]
    resources = [aws_sqs_queue.q.arn, "*"]
    effect    = "%s"
  }
}
resource "aws_iam_user_policy" "p" {
  user   = var.user
  policy = data.aws_iam_policy_document.d.json
}
variable "user" {
  description = "%s"
}
resource "aws_sqs_queue" "q" {
  name = var.user
}
resource "aws_iam_policy" "w" {
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = [%s], Resource = aws_sqs_queue.q.arn }]
  })
}
"""
FIRST = DOCUMENT % ('"sqs:SendMessage", "sqs:ReceiveMessage"', "Allow", "x", '"sqs:SendMessage", "sqs:ReceiveMessage"')


@pytest.mark.parametrize("after, safe", [
    (DOCUMENT % ('"sqs:ReceiveMessage", "sqs:SendMessage"', "Allow", "x", '"sqs:SendMessage", "sqs:ReceiveMessage"'), True),
    (DOCUMENT % ('"sqs:SendMessage", "sqs:ReceiveMessage"', "Allow", "x", '"sqs:ReceiveMessage", "sqs:SendMessage"'), True),
    (DOCUMENT % ('"sqs:SendMessage", "sqs:ReceiveMessage"', "Allow", "y", '"sqs:SendMessage", "sqs:ReceiveMessage"'), True),
    (FIRST + 'variable "team" {\n  type = string\n}\n', True),
    (DOCUMENT % ('"sqs:SendMessage", "sqs:DeleteQueue"', "Allow", "x", '"sqs:SendMessage", "sqs:ReceiveMessage"'), False),
    (DOCUMENT % ('"sqs:SendMessage", "sqs:ReceiveMessage"', "Allow", "x", '"sqs:SendMessage", "sqs:DeleteQueue"'), False),
    (FIRST.replace("name = var.user", "name = var.team") + 'variable "team" {\n  default = "b"\n}\n', False),
], ids=["order", "order-in-json", "description", "new-variable", "other-action", "other-action-in-json", "used-variable"])
def test_edits_that_mean_nothing(tmp_path, after, safe):
    from blastradius.cli import run
    comparison = _compared(tmp_path, {MAIN: after}, {MAIN: FIRST})
    out = io.StringIO()
    run(["--repo", str(comparison.repo), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "infra", "--format", "json"], out)
    result = json.loads(out.getvalue())
    assert result["decision"] == ("SAFE TO MERGE" if safe else "REVIEW REQUIRED") and not result["analysis_complete"]


POLICIES = {
    "heredoc": 'policy = <<EOF\n{"Statement": [{"Effect": "Allow", "Action": [%s], "Resource": "arn:aws:sqs:eu-west-1:${var.a}:q"}]}\nEOF\n',
    "computed": 'policy = jsonencode({ Statement = concat([{ Effect = "Allow", Action = [%s], Resource = var.b }], var.c) })\n',
    "indexed": 'policy = jsonencode({ Statement = [{ Effect = "Allow", Action = [%s][0], Resource = var.b }] })\n',
    "taken-in-a-loop": 'policy = jsonencode({ Statement = [for s in [{ Action = [%s] }] : { Effect = "Allow", Action = s.Action[0], Resource = var.b }] })\n',
    "old-index": 'policy = jsonencode({ Statement = [{ Effect = "Allow", Action = [%s].0, Resource = var.b }] })\n',
    "compared": 'policy = jsonencode({ Statement = [{ Effect = "Allow", Action = [%s] == ["sqs:A", "sqs:B"] ? "sqs:A" : "*", Resource = var.b }] })\n',
    "taken": 'policy = jsonencode({ Statement = [{ Effect = "Allow", Action = { Action = [%s] }.Action[0], Resource = var.b }] })\n',
    "taken-by-a-key": 'policy = jsonencode({ Statement = [{ Effect = "Allow", Action = { Action = [%s] }[var.k][0], Resource = var.b }] })\n',
    "in-brackets": 'policy = jsonencode({ Statement = [{ Effect = "Allow", Action = ({ Action = [%s] }).Action[0], Resource = var.b }] })\n',
    "next-line": 'policy = jsonencode({ Statement = [{ Effect = "Allow", Action = (\n{ Action = [%s] }\n["Action"][0]), Resource = var.b }] })\n',
    "objects-compared": 'policy = jsonencode({ Statement = [{ Effect = { Action = [%s] } == var.d ? "Allow" : "Deny", Action = "*", Resource = var.b }] })\n',
    "other-functions": 'policy = jsonencode({ Statement = concat([{ Effect = "Allow", Action = [%s], Resource = replace(lookup(var.b, "x"), "(a)", var.c[0].d) }], var.c == "x" ? [] : [merge(var.d, {})]) })\n',
    "others-looked-into": 'policy = jsonencode({ Statement = [{ Effect = "Allow", Action = [%s], Resource = concat([for b in var.b : b.arn], [var.g[0].arn]), Sid = var.c == [] ? "a" : { x = "b" }["x"] }] })\n',
    "taken-by-a-function": 'policy = jsonencode({ Statement = [{ Effect = "Allow", Action = values({ Action = [%s] })[0][0], Resource = var.b }] })\n',
    "not-a-policy": 'name = jsonencode({ Action = [%s], Resource = var.b })\n',
}


@pytest.mark.parametrize("policy, now, same", [
    ("heredoc", '"sqs:B",\n "sqs:A"', True),
    ("computed", '"sqs:B", "sqs:A",', True),
    ("heredoc", '"sqs:B", "sqs:C"', False),
    ("computed", '"sqs:A", "sqs:B", "sqs:*"', False),
    ("computed", '"sqs:B", var.d', False),
    ("indexed", '"sqs:B", "sqs:A"', False),
    ("taken-in-a-loop", '"sqs:B", "sqs:A"', False),
    ("taken", '"sqs:B", "sqs:A"', False),
    ("old-index", '"sqs:B", "sqs:A"', False),
    ("taken-by-a-key", '"sqs:B", "sqs:A"', False),
    ("in-brackets", '"sqs:B", "sqs:A"', False),
    ("next-line", '"sqs:B", "sqs:A"', False),
    ("objects-compared", '"sqs:B", "sqs:A"', False),
    ("other-functions", '"sqs:B", "sqs:A"', True),
    ("others-looked-into", '"sqs:B", "sqs:A"', True),
    ("compared", '"sqs:B", "sqs:A"', False),
    ("taken-by-a-function", '"sqs:B", "sqs:A"', False),
    ("not-a-policy", '"sqs:B", "sqs:A"', False),
], ids=["heredoc", "computed", "other-heredoc", "one-more", "a-variable", "indexed", "taken-in-a-loop", "taken", "old-index", "taken-by-a-key", "in-brackets",
        "next-line", "objects-compared", "other-functions", "others-looked-into", "compared", "taken-by-a-function", "not-a-policy"])
def test_the_order_of_actions_in_the_text_of_a_policy(policy, now, same):
    was, now = (POLICIES[policy] % actions for actions in ('"sqs:A", "sqs:B"', now))
    name, was = was.split(" = ", 1)
    assert _same_policy(name, was, now.split(" = ", 1)[1]) is same


@pytest.mark.parametrize("name", ["deploy/a [b]*.sh", "deploy/:(top)x.sh", b"deploy/caf\xe9.sh"], ids=["wildcards", "magic", "not-utf-8"])
def test_a_changed_script_is_searched_by_its_name(tmp_path, name):
    """The search for `-var` looks at the changed files only, whatever they are called."""
    if isinstance(name, bytes):
        name = name.decode("utf-8", "surrogateescape")
    code = {MAIN: 'variable "a" {}\n', "deploy/a b.sh": "terraform apply -var a=1"}
    assert _compared(tmp_path, {name: "terraform apply -var a=2"}, {**code, name: "terraform apply -var a=1"}).values_can_differ
    (tmp_path / "again").mkdir()
    assert not _compared(tmp_path / "again", {name: "echo 2"}, {**code, name: "echo 1"}).values_can_differ


@pytest.mark.parametrize("value", [
    'templatestring("$${file(\\"${path.module}/x.json\\")}", {})', 'file("${path.module}//x.json")', 'file("${ var.a }.json")', 'file("${path.module}/${ var.a }.json")', 'file("x${1 + 1}.json")',
    'file("${path.module}/x${ var.a }")', 'file("x\\u002ejson")', 'file("./y/../x.json")',
])
def test_other_ways_to_write_the_name_of_a_file(tmp_path, value):
    name = "infra/x2.json" if "1 + 1" in value else "infra/x.json"
    assert _compared(tmp_path, {name: "2"}, {MAIN: CODE % value, name: "1"}).same_files is False


def test_settings_of_git_do_not_change_the_search(tmp_path, monkeypatch):
    """`GIT_LITERAL_PATHSPECS` gives the names in a search another meaning."""
    code = {MAIN: 'variable "a" {}\n', "live/main.tf": 'module "m" {\n  source = "../infra"\n  a = 1\n}\n', "x.sh": "terraform apply -var a=1"}
    for number, (setting, change) in enumerate([
            ("GIT_NOGLOB_PATHSPECS", {"live/main.tf": code["live/main.tf"].replace("1", "2")}), ("GIT_LITERAL_PATHSPECS", {"x.sh": "terraform apply -var a=2"})]):
        monkeypatch.setenv(setting, "1")
        (tmp_path / str(number)).mkdir()
        assert _compared(tmp_path / str(number), change, code).values_can_differ
        monkeypatch.delenv(setting)
