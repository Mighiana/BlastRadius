"""Local Git pull-request analysis (Phase 2)."""

import io
import json
import subprocess
import time
from pathlib import Path

import pytest

from blastradius import gitsource
from blastradius.brand import NAME
from blastradius.cli import run
from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.parser.variable_files import gives_values
from blastradius.security.decision import Decision, decide
from tests.conftest import SAFE_DIR, VULNERABLE_DIR


def _git(repo, *args):
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        cwd=str(repo),
        check=True,
        capture_output=True,
    )


@pytest.fixture
def repo(tmp_path):
    """A repository with `main` (safe) and `feature` (one-line risky change)."""
    root = tmp_path / "repo"
    (root / "infra").mkdir(parents=True)
    _git(root.parent, "init", "-q", "-b", "main", str(root))

    (root / "infra" / "main.tf").write_text(
        (SAFE_DIR / "main.tf").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (root / "README.md").write_text("not terraform\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "baseline")

    _git(root, "checkout", "-q", "-b", "feature")
    (root / "infra" / "main.tf").write_text(
        (VULNERABLE_DIR / "main.tf").read_text(encoding="utf-8"), encoding="utf-8"
    )
    _git(root, "commit", "-qam", "widen ssh")
    _git(root, "checkout", "-q", "main")
    return root


def _analyze(directory):
    return analyze(build_graph(parse_directory(directory)), str(directory))


# --- Happy path ------------------------------------------------------------
def test_prepare_comparison_materializes_both_refs(repo, tmp_path):
    comparison = gitsource.prepare_comparison(repo, "main", "feature", tmp_path / "work")
    assert comparison.terraform_dir == "infra"
    assert comparison.base_files == ["main.tf"] and comparison.head_files == ["main.tf"]
    assert comparison.base_sha != comparison.head_sha
    assert (comparison.before_dir / "main.tf").exists()
    assert (comparison.after_dir / "main.tf").exists()
    # Non-Terraform files are not materialized.
    assert not (comparison.before_dir / "README.md").exists()


def test_git_analysis_reproduces_the_directory_mode_result(repo, tmp_path):
    comparison = gitsource.prepare_comparison(repo, "main", "feature", tmp_path / "work")
    git_diff = compare(_analyze(comparison.before_dir), _analyze(comparison.after_dir))
    dir_diff = compare(_analyze(SAFE_DIR), _analyze(VULNERABLE_DIR))

    assert decide(git_diff).decision is Decision.BLOCK
    assert len(git_diff.new_critical_paths) == len(dir_diff.new_critical_paths) == 1
    assert git_diff.after.score == dir_diff.after.score
    assert [p.key for p in git_diff.new_critical_paths] == [
        p.key for p in dir_diff.new_critical_paths
    ]


def test_working_tree_is_not_modified(repo, tmp_path):
    before_status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=str(repo), capture_output=True, text=True
    ).stdout
    before_branch = subprocess.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=str(repo), capture_output=True, text=True
    ).stdout

    gitsource.prepare_comparison(repo, "main", "feature", tmp_path / "work")

    after_status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=str(repo), capture_output=True, text=True
    ).stdout
    after_branch = subprocess.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=str(repo), capture_output=True, text=True
    ).stdout
    assert before_status == after_status
    assert before_branch == after_branch == "main\n"


def test_commit_sha_is_accepted_as_a_ref(repo, tmp_path):
    sha = gitsource.resolve_ref(repo, "feature")
    comparison = gitsource.prepare_comparison(repo, "main", sha, tmp_path / "work")
    assert comparison.head_sha == sha


# --- Error handling --------------------------------------------------------
def test_not_a_git_repository(tmp_path):
    (tmp_path / "plain").mkdir()
    with pytest.raises(gitsource.NotAGitRepository):
        gitsource.prepare_comparison(tmp_path / "plain", "main", "feature", tmp_path / "work")


def test_missing_directory_is_reported_as_not_a_repository(tmp_path):
    with pytest.raises(gitsource.NotAGitRepository):
        gitsource.prepare_comparison(tmp_path / "nope", "main", "feature", tmp_path / "work")


def test_unknown_ref(repo, tmp_path):
    with pytest.raises(gitsource.RefNotFound) as error:
        gitsource.prepare_comparison(repo, "main", "does-not-exist", tmp_path / "work")
    assert "does-not-exist" in str(error.value)


def test_repository_without_terraform(tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    _git(tmp_path, "init", "-q", "-b", "main", str(root))
    (root / "app.py").write_text("print('hi')\n", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "no terraform")

    with pytest.raises(gitsource.NoTerraformFiles):
        gitsource.prepare_comparison(root, "main", "main", tmp_path / "work")


def test_terraform_files_removed_in_candidate(repo, tmp_path):
    _git(repo, "checkout", "-q", "-b", "delete-infra")
    _git(repo, "rm", "-q", "infra/main.tf")
    _git(repo, "commit", "-qm", "remove terraform")
    _git(repo, "checkout", "-q", "main")

    removed = gitsource.prepare_comparison(repo, "main", "delete-infra", tmp_path / "work")
    texts = [[path.read_text(encoding="utf-8") for path in sorted(folder.glob("*.tf"))] for folder in (removed.before_dir, removed.after_dir)]
    assert "".join(texts[0]).strip() and texts[1] == [""]   # the project is compared with nothing
    added = gitsource.prepare_comparison(repo, "delete-infra", "main", tmp_path / "other")
    assert [path.read_text(encoding="utf-8") for path in added.before_dir.glob("*.tf")] == [""]


def test_terraform_files_added_in_candidate(repo, tmp_path):
    _git(repo, "checkout", "-q", "-b", "add-file")
    (repo / "infra" / "buckets.tf").write_text(
        'resource "aws_s3_bucket" "extra" {\n  bucket = "extra"\n}\n', encoding="utf-8"
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "add bucket file")
    _git(repo, "checkout", "-q", "main")

    comparison = gitsource.prepare_comparison(repo, "main", "add-file", tmp_path / "work")
    assert comparison.added_files == ["buckets.tf"]
    assert comparison.removed_files == []
    assert "added: buckets.tf" in comparison.summary
    # The new file is part of the analysed configuration.
    assert _analyze(comparison.after_dir).graph.has_node("aws_s3_bucket.extra")


def test_ambiguous_terraform_directories(repo, tmp_path):
    _git(repo, "checkout", "-q", "-b", "two-dirs")
    (repo / "network").mkdir()
    (repo / "network" / "vpc.tf").write_text(
        'resource "aws_s3_bucket" "net" {\n  bucket = "net"\n}\n', encoding="utf-8"
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "second terraform dir")
    _git(repo, "checkout", "-q", "main")

    with pytest.raises(gitsource.AmbiguousTerraformDir) as error:
        gitsource.prepare_comparison(repo, "main", "two-dirs", tmp_path / "work")
    assert "--terraform-dir" in str(error.value)

    # Explicitly choosing one resolves it.
    comparison = gitsource.prepare_comparison(
        repo, "main", "two-dirs", tmp_path / "work2", terraform_dir="infra"
    )
    assert comparison.terraform_dir == "infra"


def test_terraform_directories_listing(repo):
    assert gitsource.terraform_directories(repo, "main") == ["infra"]
    assert gitsource.list_terraform_files(repo, "main") == ["infra/main.tf"]


def test_is_git_repository(repo, tmp_path):
    assert gitsource.is_git_repository(repo)
    assert not gitsource.is_git_repository(tmp_path)


# --- CLI integration -------------------------------------------------------
def test_cli_git_mode_blocks(repo):
    stream = io.StringIO()
    code = run(["--repo", str(repo), "--base", "main", "--head", "feature"], stream=stream)
    output = stream.getvalue()
    assert code == 1
    assert "BLOCK CHANGE" in output
    assert "main -> feature" in output


def test_cli_git_mode_passes_in_reverse(repo):
    stream = io.StringIO()
    code = run(["--repo", str(repo), "--base", "feature", "--head", "main"], stream=stream)
    assert code == 0
    assert "SAFE TO MERGE" in stream.getvalue()


def test_cli_git_mode_requires_all_three_flags(repo):
    stream = io.StringIO()
    code = run(["--repo", str(repo), "--base", "main"], stream=stream)
    assert code == 2
    assert "must be used together" in stream.getvalue()


def test_cli_requires_some_input():
    stream = io.StringIO()
    code = run([], stream=stream)
    assert code == 2
    assert "--before/--after" in stream.getvalue()


def test_cli_git_mode_invalid_ref_exits_usage(repo):
    stream = io.StringIO()
    code = run(["--repo", str(repo), "--base", "main", "--head", "nope"], stream=stream)
    assert code == 2
    assert "Ref not found" in stream.getvalue()


def test_cli_git_mode_pr_format(repo):
    stream = io.StringIO()
    run(
        ["--repo", str(repo), "--base", "main", "--head", "feature", "--format", "pr"],
        stream=stream,
    )
    assert f"{NAME} Security Check" in stream.getvalue()
    assert "FAILED" in stream.getvalue()


def test_cli_git_mode_diagnostics_match_folder_mode(repo, tmp_path):
    coverage = """
module "external" {
  source = "./module"
}

resource "aws_lambda_function" "external" {
  count = 1
}

resource "aws_security_group" "counted" {
  count = 1
  ingress {
    protocol = "tcp"
    from_port = 22
    to_port = 22
    cidr_blocks = ["10.0.0.0/8"]
  }
}
"""
    _git(repo, "checkout", "-q", "main")
    (repo / "infra" / "coverage.tf").write_text(coverage, encoding="utf-8")
    _git(repo, "add", "infra/coverage.tf")
    _git(repo, "commit", "-qm", "add coverage diagnostics")
    _git(repo, "checkout", "-q", "feature")
    _git(repo, "merge", "-q", "main")
    _git(repo, "checkout", "-q", "main")

    git_stream = io.StringIO()
    assert run(
        ["--repo", str(repo), "--base", "main", "--head", "feature", "--format", "json"],
        stream=git_stream,
    ) == 1
    git_payload = json.loads(git_stream.getvalue())

    comparison = gitsource.prepare_comparison(repo, "main", "feature", tmp_path / "work")
    folder_stream = io.StringIO()
    assert run(
        ["--before", str(comparison.before_dir), "--after", str(comparison.after_dir), "--format", "json"],
        stream=folder_stream,
    ) == 1
    folder_payload = json.loads(folder_stream.getvalue())

    diagnostics = git_payload["coverage_diagnostics"]
    keys = [
        tuple(item[field] for field in ("phase", "code", "resource", "attribute", "message"))
        for item in diagnostics
    ]
    assert len(keys) == len(set(keys))
    assert all(
        not item["source_file"] or item["source_file"].startswith("infra/")
        for item in diagnostics
    )
    assert len(diagnostics) == len(folder_payload["coverage_diagnostics"])


MODULE = 'variable "ranges" {}\nresource "aws_security_group" "g" {\n  name = "g"\n}\n'


@pytest.fixture
def modules(tmp_path):
    """A project in `live/prod` with a module beside it, and a change that a test makes."""
    root = tmp_path / "modules-repo"
    (root / "live/prod").mkdir(parents=True)
    (root / "modules/net").mkdir(parents=True)
    (root / "modules/other").mkdir()
    (root / "live/prod/main.tf").write_text(
        'module "net" {\n  source = "../../modules/net"\n  ranges = []\n}\nresource "aws_ecs_service" "s" {\n  name = "s"\n}\n')
    (root / "modules/net/main.tf").write_text(MODULE)
    (root / "modules/net/policy.json").write_text("{}")
    (root / "modules/other/main.tf").write_text(MODULE)
    _git(root, "init", "-q", "-b", "main")

    def commit(name="", text=""):
        if name:
            (root / name).write_text(text)
        _git(root, "add", "-A")
        _git(root, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "x")
    commit()
    return root, commit


@pytest.mark.parametrize(("name", "text", "other_changed", "safe"), [
    ("modules/net/main.tf", MODULE.replace('name = "g"', 'name = "g"\n  tags = { Name = "x" }'), False, True),
    ("modules/net/policy.json", '{"a": 1}', False, True),   # no code reads it
    ("modules/other/main.tf", MODULE.replace('"g"', '"h"'), False, True),
])
def test_modules_beside_the_folder_are_compared(modules, tmp_path, name, text, other_changed, safe):
    root, commit = modules
    commit(name, text)
    comparison = gitsource.prepare_comparison(root, "HEAD~1", "HEAD", tmp_path / "work", "live/prod")
    assert comparison.other_files_changed is other_changed
    assert not (comparison.after_dir / "../modules").exists()
    assert "module.net.aws_security_group.g" in parse_directory(comparison.after_dir).inventory
    out = io.StringIO()
    code = run(["--repo", str(root), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "live/prod",
                 "--format", "json"], out)
    payload = json.loads(out.getvalue())
    assert code == 0 and (payload["decision"] == "SAFE TO MERGE") is safe


POLICY = 'resource "aws_iot_policy" "p" {\n  name = "p"\n  policy = file("${path.module}/%s")\n}\nmodule "net" {\n  source = "../../modules/net"\n  ranges = []\n}\n'


@pytest.mark.parametrize(("policy", "changed", "text", "safe"), [
    ("policy.json", "README.md", "new", True),
    ("policy.json", "docs/how.md", "new", True),
    ("policy.json", "live/prod/README.md", "new", True),
    ("policy.json", "app/code.py", "new", True),    # only the policy is read, by its name
    ("${var.name}.json", "app/code.py", "new", True),
    ("${var.name}", "app/code.py", "new", False),   # any file can be meant
    ("${var.name}.json", "app/data.json", "new", False),
    ("policy.json", "live/prod/policy.json", "[]", False),
    ("policy.md", "live/prod/policy.md", "[]", False),
    ("policy.md", "README.md", "new", True),
    ("${var.name}.md", "README.md", "new", False),
])
def test_a_change_outside_the_terraform_files(modules, policy, changed, text, safe):
    root, commit = modules
    for name in {"README.md", "docs/how.md", "live/prod/README.md", "app/code.py", "app/data.json", f"live/prod/{policy}"}:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("old")
    commit("live/prod/main.tf", POLICY % policy)
    commit(changed, text)
    out = io.StringIO()
    run(["--repo", str(root), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "live/prod", "--format", "json"], out)
    payload = json.loads(out.getvalue())
    assert payload["analysis_complete"] is False
    assert (payload["decision"] == "SAFE TO MERGE") is safe


OPEN = """resource "aws_security_group" "g" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [%s]
  }
}
resource "aws_sqs_queue" "q" {
  delay_seconds = 1
}
"""
LB = """variable "subnets" {}
resource "aws_lb" "x" {
  internal = %s
  subnets  = var.subnets
}
"""


@pytest.mark.parametrize(("before", "changed"), [
    # A file that the analysis reads itself, used as data.
    ({"main.tf": OPEN % 'trimspace(trimprefix(file("range.tf"), "#"))', "range.tf": "#10.0.0.0/8"}, {"range.tf": "#0.0.0.0/0"}),
    ({"main.tf": OPEN % 'trimspace(trimprefix(file("range.tf"), "#"))', "range.tf": "#10.0.0.0/8"},
     {"range.tf": "#0.0.0.0/0", "main.tf": (OPEN % 'trimspace(trimprefix(file("range.tf"), "#"))').replace("delay_seconds = 1", "delay_seconds = 2")}),
    # A document that is found by a pattern, by a name in parts, by a template or through a link.
    ({"main.tf": OPEN % 'trimspace(file(one(fileset(".", "range.*"))))', "range.md": "10.0.0.0/8"}, {"range.md": "0.0.0.0/0"}),
    ({"main.tf": OPEN % 'file("range.${"m"}d")', "range.md": "10.0.0.0/8"}, {"range.md": "0.0.0.0/0"}),
    ({"main.tf": OPEN % 'templatefile("r.tftpl", {})', "r.tftpl": '${file("range.md")}', "range.md": "10.0.0.0/8"}, {"range.md": "0.0.0.0/0"}),
    ({"main.tf": OPEN % 'file("range.txt")', "range.txt": Path("range.md"), "range.md": "10.0.0.0/8"}, {"range.md": "0.0.0.0/0"}),
    ({"main.tf": OPEN % "trimspace(data.local_file.r.content)" + 'data local_file "r" {\n  filename = join("", ["range.", "md"])\n}\n',
      "range.md": "10.0.0.0/8"}, {"range.md": "0.0.0.0/0"}),
    ({"main.tf": OPEN % "data.external.r.result.range" + 'data "external" "r" {\n  program = ["sh", "read.sh"]\n}\n',
      "read.sh": "cat range.md", "range.md": '{"range": "10.0.0.0/8"}'}, {"range.md": '{"range": "0.0.0.0/0"}'}),
    # A program gets a whole folder.
    ({"main.tf": 'data "archive_file" "z" {\n  type = "zip"\n  source_dir = "app"\n  output_path = "z.zip"\n}\n'
                 'resource "aws_iot_policy" "p" {\n  name = "p"\n  policy = data.archive_file.z.output_md5\n}\n',
      "app/range.md": "10.0.0.0/8"}, {"app/range.md": "0.0.0.0/0"}),
    ({"main.tf": 'module "iam" {\n  source = "acme/iam/aws"\n  version = "1.2.3"\n  policy_dir = "policies"\n}\n', "read.md": "a"},
     {"read.md": "b"}),
    ({"main.tf": 'module "iam" {\n  source = "acme/iam/aws"\n  version = "1.2.3"\n  policy_dir = "../../docs"\n}\n', "../../docs/read.md": "a"},
     {"../../docs/read.md": "b"}),
    ({"main.tf": 'module "iam" {\n  source = "acme/iam/aws"\n  version = "1.2.3"\n  policy_dir = "../../docs"\n}\n'
                 'resource "aws_vpc" "v" {\n  tags = { Name = "a" }\n}\n', "../../docs/read.json": "a"},
     {"../../docs/read.json": "b", "main.tf": 'module "iam" {\n  source = "acme/iam/aws"\n  version = "1.2.3"\n  policy_dir = "../../docs"\n}\n'
      'resource "aws_vpc" "v" {\n  tags = { Name = "b" }\n}\n'}),
    ({"main.tf": 'module "iam" {\n  source = "acme/iam/aws"\n  version = "1.2.3"\n  vars_dir = "envs"\n}\n', "envs/prod.tfvars": "open = false\n"},
     {"envs/prod.tfvars": "open = true\n"}),
    ({"main.tf": 'module "iam" {\n  source = "acme/iam/aws"\n  version = "1.2.3"\n  policy = "p"\n}\n', "p/one": "a"}, {"p/one": "b"}),
    # A module of this project that is not put in place.
    ({"main.tf": 'module "m" {\n  source = "./mod"\n  count = var.n\n}\n', "mod/main.tf": OPEN % '"10.0.0.0/8"'},
     {"mod/main.tf": OPEN % '"0.0.0.0/0"'}),
    ({"main.tf": 'module "m" {\n  source = "./mod"\n}\n', "mod/main.tf": LB % "false", "mod/a_override.tf": LB % "true"},
     {"mod/main.tf": LB % "true", "mod/a_override.tf": LB % "false"}),
    # The override file decides, and both files together still hold the same two blocks.
    ({"main.tf": LB % "false", "override.tf": LB % "true"}, {"main.tf": LB % "true", "override.tf": LB % "false"}),
], ids=["terraform-as-data", "terraform-as-data-and-more", "pattern", "name-in-parts", "template", "link", "data-source", "program", "archive", "folder-for-a-module",
        "documents-for-a-module", "folder-outside-and-a-tag", "variable-files-for-a-module", "bare-folder",
        "module-with-count", "module-with-override", "override"])
def test_a_changed_file_that_terraform_can_read(modules, before, changed):
    root, commit = modules
    for name, text in before.items():
        (root / "live/prod" / name).parent.mkdir(exist_ok=True)
        if isinstance(text, Path):
            (root / "live/prod" / name).symlink_to(text)
        else:
            (root / "live/prod" / name).write_text(text)
    commit("notes.txt", "first")
    for name, text in changed.items():
        (root / "live/prod" / name).write_text(text)
    commit("live/prod/README.md", "second")
    out = io.StringIO()
    run(["--repo", str(root), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "live/prod", "--format", "json"], out)
    assert json.loads(out.getvalue())["decision"] == "REVIEW REQUIRED"


@pytest.mark.parametrize(("text", "proven"), [
    ('resource "aws_lb" "external" {}', True),
    ('data aws_iam_role "r" {}', True),
    ('data "archive_file" "z" {}', True),
    ('module "m" {\n  source   = "../net"\n}', True),
    ('x = file("${path.module}/p.json")', True),
    ('x = filebase64sha256("./a/b.zip")', True),
    ('description = "customer data external use"', True),
    ('data local_file "r" {}', False),
    ('\tdata  "external"  "r" {}', False),
    ('/* a\n b */ data "external" "r" {}', False),
    ('data /* a */ "sops_file" "r" {}', False),
    ('data"external" "r" {}', False),
    ('resource "shell_script" "s" {}', False),
    ('  provisioner "local-exec" {}', False),
    ('x = provider::a::b("x")', False),
    ('x = "./policies"', False),
    ('x = f(["../"])', False),
    ('x = "${path.module}/policies"', False),
    ('x = file("range")', False),
    ('x = file(/* a */ var.x)', False),
    ('x = file("main.tf")', False),
    ('x = file("a.MD")', False),
    ('x = file("a\\u002emd")', False),
])
def test_what_proves_that_terraform_reads_no_document(text, proven):
    assert gitsource.reads_other_files_only([text], [("a.tf", "100644")]) is proven


@pytest.mark.parametrize(("path", "mode", "expected"), [
    ("README.md", "100644", True), ("infra/Readme.md", "100644", True), ("docs/how.md", "100644", True),
    ("infra/range.md", "100644", False), ("infra/docs/a.md", "100644", False), ("README.md", "120000", False),
    ("docs/a.json", "100644", False),
])
def test_what_is_a_document(path, mode, expected):
    assert gitsource.is_document(path, mode) is expected


@pytest.mark.parametrize(("text", "proven"), [
    ('provisioner "local-exec" {}', True),
    ('source_dir = "${path.module}/src"', True),
    ('x = templatefile("${path.module}/a.tftpl", { a = 1 })', True),
    ('resource "local_file" "r" {}', True),
    ('x = file("README.md")', True),
    ('x = file("main.tf")', False),
    ('x = file(var.x)', False),
    ('x = templatefile(var.x, {})', False),
    ('x = fileset(".", "*")', False),
    ('data "local_file" "r" {}', False),
])
def test_what_proves_that_no_terraform_file_is_data(text, proven):
    """Enough when no document changes."""
    assert gitsource.reads_other_files_only([text], [("a.tf", "100644")], documents=False) is proven


@pytest.mark.parametrize("folder", ["docs", "docs/policies", ".github"])
def test_a_folder_of_documents_that_is_named(folder):
    text = f'policy_dir = "{folder}"'
    assert not gitsource.reads_other_files_only([text], [("a.tf", "100644")])
    assert gitsource.reads_other_files_only([text], [("a.tf", "100644")], documents=False)


@pytest.mark.parametrize(("text", "remote"), [
    ('source = "acme/iam/aws"', True), ('source = "app.terraform.io/acme/iam/aws"', True), ('"source": "acme/iam/aws"', True),
    ('source = "git::https://example.com/a.git?ref=1"', True), ('source = "github.com/acme/iam?ref=1"', True),
    ('source = "hashicorp/aws"', False), ('source = "registry.terraform.io/hashicorp/aws"', False),
    ('source = "./modules/a"', False), ('source = "../a"', False),
])
def test_a_module_of_somebody_else(text, remote):
    assert gitsource.calls_remote_module([text]) is remote


@pytest.mark.parametrize(("path", "named"), [
    ("infra/terraform.tfvars", False), ("infra/a.auto.tfvars", False), ("infra/a.auto.tfvars.json", False),
    ("infra/terraform.tfvars.json", False), ("infra/terraform.tfvars.prod.tfvars", True), ("infra/envs/a.auto.tfvars.json", True),
    ("infra/main.tf", False), ("infra/prod.tfvars", True), ("infra/envs/terraform.tfvars", True), ("a.auto.tfvars", True),
])
def test_a_variable_file_that_somebody_names(path, named):
    assert gitsource.passed_by_name(path, "infra") is named


@pytest.mark.parametrize("documents", [False, True])
@pytest.mark.parametrize(("text", "path", "mode", "proven"), [
    ("", "AGENTS.md", "120000", True),
    ('x = file("AGENTS.md")', "AGENTS.md", "120000", False),    # it can lead to a Terraform file
    ("", "policy.json", "120000", False),
    ('folder = "docs"', "AGENTS.md", "120000", False),
])
def test_links_and_submodules(documents, text, path, mode, proven):
    assert gitsource.reads_other_files_only([text], [(path, mode)], documents) is proven


def test_a_submodule_holds_no_terraform_file_of_this_repository():
    assert gitsource.reads_other_files_only([""], [("tools", "160000")], documents=False)
    assert not gitsource.reads_other_files_only([""], [("tools", "160000")])


def test_terraform_code_beside_the_documents():
    assert not gitsource.reads_other_files_only(["x"], [("docs/example/main.tf", "100644")])


def test_a_module_that_is_not_put_in_place_and_does_not_change(modules):
    root, commit = modules
    commit("live/prod/main.tf", 'module "net" {\n  source = "../../modules/net"\n  ranges = []\n  count = var.n\n}\n')
    commit("README.md", "new")
    out = io.StringIO()
    run(["--repo", str(root), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "live/prod", "--format", "json"], out)
    assert json.loads(out.getvalue())["decision"] == "SAFE TO MERGE"


def test_a_change_in_a_folder_that_is_not_used_leaves_old_gaps_alone(modules):
    """The project has a part that is never analyzed. The change is in another folder, or in a module that was not read."""
    root, commit = modules
    (root / "live/stage").mkdir()
    gap = 'resource "google_project" "p" {\n  name = var.n\n}\nvariable "n" {}\n'
    commit("live/prod/gap.tf", gap)

    def decision(*named):
        out = io.StringIO()
        run(["--repo", str(root), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "live/prod", "--format", "json"], out)
        result = json.loads(out.getvalue())
        assert [place["address"] for place in result["places_to_look"]] == list(named)
        return result["decision"]
    commit("live/stage/main.tf", gap)
    assert decision() == "SAFE TO MERGE"
    commit("live/stage/main.tf", gap + 'output "x" {\n  value = 1\n}\n')
    assert decision() == "SAFE TO MERGE"
    commit("live/prod/more.tf.json", '{"module": {"s": {"source": "../stage"}}}')   # it is not read, and it uses the other folder
    commit("live/stage/main.tf", gap)
    assert decision("../stage/main.tf") == "REVIEW REQUIRED"
    (root / "live/prod/more.tf.json").unlink()
    commit("live/stage/main.tf", gap + 'output "x" {\n  value = 1\n}\n')
    commit("modules/net/more.tf.json", "{}")   # now the module cannot be read
    commit("modules/net/main.tf", MODULE + "# changed")
    assert decision("../../modules/net/main.tf") == "REVIEW REQUIRED"
    commit("live/stage/main.tf", gap)   # nobody can say what the module uses
    assert decision("../stage/main.tf") == "REVIEW REQUIRED"


def test_a_changed_submodule_is_named(repo):
    """A submodule has no digest. The answer still says what changed beside the harmless edit."""
    code = 'terraform {\n  required_version = ">= 1.%s"\n}\nresource "aws_lb" "front" {\n  name = file("tools/name.txt")\n}\n'
    for version, commit in ((11, "1" * 40), (12, "2" * 40)):
        (repo / "infra/main.tf").write_text(code % version)
        _git(repo, "add", "-A", "infra")
        _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{commit},infra/tools")
        _git(repo, "commit", "-q", "-m", "x")
    out = io.StringIO()
    run(["--repo", str(repo), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "infra", "--format", "json"], out)
    result = json.loads(out.getvalue())
    assert result["decision"] == "REVIEW REQUIRED"
    assert [place["address"] for place in result["places_to_look"]] == ["infra/tools"]


@pytest.mark.parametrize("code, folder, named", [
    ('source_path = "src"', "live/prod/src", True),
    ('source_path = "./src/"', "live/prod/src/inner", True),   # it is packed with the folder that holds it
    ('source_path = "src"', "live/stage", False),
    ('source_path = "../v1.0"', "live/v1.0", True),
    ('source_path = "${path.module}/../lambda.v2"', "live/lambda.v2", True),
    ('source_path = "${path.cwd}/modules/net"', "modules/net", True),
    ('source_path = "${var.base}/net"', "modules/net", True),
    ('source_path = "${lookup(var.m, "a")}/../net"', "modules/net", True),
    ('source_path = "jobs/${each.key}"', "live/prod/jobs/a", True),
    ('source_path = "lambda-${each.key}"', "live/prod/lambda-a", True),
    ('source_path = "../${each.key}-lambda/src"', "live/a-lambda/src", True),
    ('source_path = "${each.key}-lambda/src"', "live/prod/a-lambda/src", True),
    ('source_path = "${lookup(var.m, "a")}-lambda"', "live/prod/a-lambda", True),
    ('source_path = format("lambda-%s", var.x)', "live/prod/lambda-a", True),
    ('source_path = format("%s/lambda", var.x)', "live/prod/a/lambda", True),
    ('tags = { Name = "net" }', "modules/net", False),
    ('name = "${var.name}-net"', "modules/my-net", False),
    ('name = "net-${var.name}"', "modules/net-a", False),
    ('name = "${var.name}"', "live/prod/src", False),
    ('module "n" {\n  source = "../../modules"\n}', "modules/net", False),   # Terraform uses this folder alone
    ('x = "net"', ".", False),
])
def test_a_folder_that_the_code_names(code, folder, named):
    assert gitsource.names_a_folder({"live/prod/main.tf": code}, "live/prod", [folder]) is named


@pytest.mark.parametrize("name", ["src", "../lambda.v2"])
def test_a_module_that_packs_a_folder_uses_its_terraform_files(modules, name):
    """The module is not in the repository, so it is an old gap. Its folder changes."""
    root, commit = modules
    packed = Path("live/prod", name) / "main.tf"
    (root / packed).parent.mkdir()
    commit("live/prod/pack.tf", f'module "f" {{\n  source      = "terraform-aws-modules/lambda/aws"\n  source_path = "{name}"\n}}\n')
    for text in ("locals {}\n", ""):
        commit(str(packed), text)
        out = io.StringIO()
        run(["--repo", str(root), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "live/prod", "--format", "json"], out)
        assert json.loads(out.getvalue())["decision"] == "REVIEW REQUIRED"


def test_a_linked_file_gives_values_to_the_module(modules):
    root, commit = modules
    (root / "shared").mkdir()
    commit("shared/locals.tf", "locals {\n  a = 1\n}\n")
    (root / "live/prod/locals.tf").symlink_to("../../shared/locals.tf")
    commit("shared/more.tf", "")
    commit("shared/more.tf", "locals {}\n")
    assert gitsource.values_file(root, "HEAD~1", "HEAD", "modules/net") == ""
    commit("shared/locals.tf", "locals {\n  a = 2\n}\n")
    assert gitsource.values_file(root, "HEAD~1", "HEAD", "modules/net") == "shared/locals.tf"
    (root / "live/prod/names").symlink_to("../../shared", target_is_directory=True)
    commit("live/prod/names.tf", 'module "names" {\n  source = "./names"\n}\n')
    commit("shared/more.tf", "")
    assert gitsource.values_file(root, "HEAD~1", "HEAD", "modules/net") == "shared/more.tf"


def test_a_module_in_a_folder_below_the_project_that_another_module_calls():
    files = {"live/prod/main.tf": 'module "a" {\n  source = "../shared"\n}\n', "live/shared/main.tf": 'module "b" {\n  source = "../prod/child"\n}\n',
             "live/prod/child/main.tf": "a"}
    assert gitsource.other_code_unused(files)
    assert not gitsource.other_code_unused({**files, "live/prod/x.tf": 'module "c" {\n  source /*' + "a" * 600 + '*/ = "../gone"\n}\n'})
    del files["live/prod/child/main.tf"]
    assert not gitsource.other_code_unused(files)


def test_the_proof_is_fast():
    start = time.process_time()   # not the clock: a busy machine must not fail this
    for text in ("\n", " ", "/*", "data /*", "*/ data ", 'x = "./', "file ", 'file("a', "path . ", ".a", '"${path.module}/a'):
        gitsource.reads_other_files_only([text * (1_000_000 // len(text))], [])
    for text in ("module source = ", "source (", "source=/*", "source = # a\n", "((", 'file("a/${b}'):
        gitsource.other_code_unused({"a.tf": "module " + text * (1_000_000 // len(text))})
        gives_values([{"a/a.tf": 'module "m" { source = "../b" }' + text * (1_000_000 // len(text))}], "b", [])
    assert time.process_time() - start < 10


def test_a_module_that_can_be_read_on_one_side_only(modules, tmp_path):
    root, commit = modules
    (root / "modules/net/link.tf").symlink_to("../other/main.tf")
    commit("modules/net/main.tf", MODULE.replace('"g"', '"h"'))
    comparison = gitsource.prepare_comparison(root, "HEAD~1", "HEAD", tmp_path / "work", "live/prod")
    assert not comparison.same_files


def test_paths_in_a_module_are_named_from_the_repository(modules):
    root, commit = modules
    commit("modules/net/main.tf", MODULE.replace('name = "g"', 'ingress {\n    from_port = 22\n    to_port = 22\n'
           '    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }'))
    out = io.StringIO()
    run(["--repo", str(root), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "live/prod", "--format", "sarif"], out)
    assert '"uri": "modules/net/main.tf"' in out.getvalue() and ".blastradius-above" not in out.getvalue()


def test_a_repository_cannot_bring_its_own_copy_of_a_module(modules, tmp_path):
    """A folder with the name of our helper folder is not read in place of the real module."""
    root, commit = modules
    planted = root / "live/prod/.blastradius-above/2/modules/net"
    planted.mkdir(parents=True)
    (planted / "main.tf").write_text(MODULE)
    main = (root / "live/prod/main.tf").read_text()
    commit("live/prod/main.tf", main + '# source = "./.blastradius-above/2/modules/net"\n')
    rule = '  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
    commit("modules/net/main.tf", MODULE.removesuffix("}\n") + rule)
    comparison = gitsource.prepare_comparison(root, "HEAD~1", "HEAD", tmp_path / "work", "live/prod")
    diff = compare(_analyze(comparison.before_dir), _analyze(comparison.after_dir))
    assert [finding.kind for finding in diff.new_findings] == ["public_admin_port"]


def test_a_folder_that_is_analyzed_directly_cannot_do_it_either(tmp_path):
    planted = tmp_path / ".blastradius-above/1/net"
    planted.mkdir(parents=True)
    (planted / "main.tf").write_text(MODULE)
    (tmp_path / "main.tf").write_text('module "net" {\n  source = "../net"\n  ranges = []\n}\n')
    config = parse_directory(tmp_path)
    assert not config.of_type("aws_security_group")
    assert [d.code for d in config.diagnostics if d.blocks_analysis] == ["UNEXPANDED_MODULE"]


@pytest.mark.parametrize("backend", ["s3", "remote", "gcs", "azurerm"])
def test_remote_state_non_local_literal_backend_keeps_same_files(backend):
    text = f'''
data "terraform_remote_state" "vpc" {{
  workspace = "prod"
  backend   = "{backend}"
  config = {{
    bucket = "tf-state"
    key    = "vpc/terraform.tfstate"
  }}
}}
'''
    assert gitsource.reads_other_files_only([text], [("main.tf", "100644")], documents=False) is True


@pytest.mark.parametrize("body", [
    'backend = "local"\n  config = { path = "../other/terraform.tfstate" }',
    'backend = var.state_backend',
    'backend = local.state_backend',
    'backend = "${var.state_backend}"',
    'backend = "s3-${var.env}"',
    '# backend = "s3"\n  backend = "local"',
])
def test_remote_state_local_variable_or_expression_backend_stays_uncertain(body):
    text = f'''
data "terraform_remote_state" "vpc" {{
  {body}
}}
'''
    assert gitsource.reads_other_files_only([text], [("main.tf", "100644")], documents=False) is False


def test_remote_state_s3_beside_a_file_of_another_provider_stays_uncertain():
    text = '''
data "terraform_remote_state" "vpc" {
  backend = "s3"
  config  = { bucket = "tf-state" }
}
data "sops_file" "script" {
  source_file = var.name
}
'''
    assert gitsource.reads_other_files_only([text], [("main.tf", "100644")], documents=False) is False


def test_module_instances_in_git_and_folders(tmp_path):
    from tests.test_local_modules import repeated_network, write

    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    for name, cidr in (("before", "10.0.0.0/8"), ("after", "0.0.0.0/0")):
        files = repeated_network(cidr)
        write(tmp_path / name, files)
        write(root / "infra", files)
        _git(root, "add", "-A")
        _git(root, "commit", "-qm", name)
    for args in (["--before", str(tmp_path / "before"), "--after", str(tmp_path / "after")],
                 ["--repo", str(root), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "infra"]):
        out = io.StringIO()
        assert run([*args, "--format", "json"], out) == 1
        assert json.loads(out.getvalue())["decision"].startswith("BLOCK")
        assert 'module.network["checkout"].aws_security_group.web' in str(json.loads(out.getvalue()))


def test_upgrade_later_on_the_line_of_init(repo):
    from blastradius.parser.variable_files import MENTIONS_VALUES

    assert ".*" not in MENTIONS_VALUES
    (repo / "deploy").write_text("INIT " + "x" * 150 + " -UPGRADE\n")
    _git(repo, "add", "deploy")
    _git(repo, "commit", "-qm", "upgrade")
    assert gitsource.values_file(repo, "HEAD^", "HEAD", "infra") == "deploy"
