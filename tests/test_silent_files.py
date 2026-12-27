"""Files that Terraform reads, or ignores, beside the `.tf` files, in every way of use.

Terraform ignores hidden files (`.x.tf`), editor backups (`x.tf~`, `#x.tf#`), upper case endings and
folders, and reads a file with a byte order mark. Those it reads but BlastRadius does not model must
never give a SAFE that says nothing: `.tf.json`, OpenTofu's `.tofu`, `terragrunt.hcl`, and the
provider lock file. Every expectation here was measured with Terraform 1.5.7 and 1.17.3 and OpenTofu 1.13.
"""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

import pytest

from blastradius.cli import run
from blastradius.parser.limits import MAX_FILES, MAX_INPUT_BYTES

ROOT = Path(__file__).resolve().parents[1]
SAFE_MAIN = (ROOT / "examples" / "safe" / "main.tf").read_text(encoding="utf-8")
OPEN_MAIN = SAFE_MAIN.replace('cidr_blocks = ["10.0.0.0/24"]', 'cidr_blocks = ["0.0.0.0/0"]', 1)
VARIABLE_MAIN = (SAFE_MAIN.replace('cidr_blocks = ["10.0.0.0/24"]', "cidr_blocks = [var.ssh_cidr]", 1)
                 + 'variable "ssh_cidr" {\n  default = "10.0.0.0/24"\n}\n')
RULE = ('resource "aws_security_group_rule" "open" {\n  type = "ingress"\n  from_port = 22\n  to_port = 22\n'
        '  protocol = "tcp"\n  cidr_blocks = ["0.0.0.0/0"]\n  security_group_id = aws_security_group.web.id\n}\n')
RULE_JSON = json.dumps({"resource": {"aws_security_group_rule": {"open": {
    "type": "ingress", "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"],
    "security_group_id": "${aws_security_group.web.id}"}}}})
OVERRIDE = ('resource "aws_security_group" "web" {\n  ingress {\n    from_port = 22\n    to_port = 22\n'
            '    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')
OPEN_VAR = 'ssh_cidr = "0.0.0.0/0"\n'
LOCK = 'provider "%s" {\n  version     = "%s"\n  constraints = ">= 4.0.0"\n  hashes = [\n    "h1:x=",\n  ]\n}\n'
AWS = "registry.terraform.io/hashicorp/aws"
EVIL = "registry.example.com/someone/aws"
LOCKED = ".terraform.lock.hcl"
MODULE_CALL = 'module "m" {\n  source = "./modules/m"\n  sg = aws_security_group.web.id\n}\n'
MODULE_RULE = RULE.replace("aws_security_group.web.id", "var.sg")
REVIEW, SAFE, BLOCK = "REVIEW REQUIRED", "SAFE TO MERGE", "BLOCK CHANGE"
CORES = SAFE_MAIN + ('resource "aws_instance" "job" {\n  ami = "ami-1"\n  instance_type = "c5.large"\n'
                     '  cpu_options {\n    core_count = %d\n  }\n}\n')
MAINS = {"cores": (CORES % 1, CORES % 2), "variable": (VARIABLE_MAIN, VARIABLE_MAIN), "module": (SAFE_MAIN + MODULE_CALL,) * 2,
         "tf-changed": (SAFE_MAIN, SAFE_MAIN + "# a comment\n")}
WORKFLOW = ("name: deploy\non: push\njobs:\n  plan:\n    runs-on: ubuntu-latest\n    %s    steps:\n"
            "      - run: terraform plan %s\n")

# name: (main, files before, files after, decision, a text that the report has, a code that it has not)
IGNORED = {
    "hidden-tf": (None, {}, {".extra.tf": RULE}, SAFE, None, "UNSUPPORTED"),
    "hidden-tf-json": (None, {}, {".extra.tf.json": RULE_JSON}, SAFE, None, "UNSUPPORTED_HCL_JSON"),
    "backup-tilde": (None, {}, {"extra.tf~": RULE}, SAFE, None, None),
    "backup-hash": (None, {}, {"#extra.tf#": RULE}, SAFE, None, None),
    "upper-case": (None, {}, {"EXTRA.TF": RULE, "x.TF.JSON": RULE_JSON}, SAFE, None, "UNSUPPORTED_HCL_JSON"),
    "hidden-in-module": ("module", {"modules/m/main.tf": 'variable "sg" {}\n'},
                         {"modules/m/main.tf": 'variable "sg" {}\n', "modules/m/.open.tf": MODULE_RULE}, SAFE, None, None),
    "backup-in-module": ("module", {"modules/m/main.tf": 'variable "sg" {}\n'},
                         {"modules/m/main.tf": 'variable "sg" {}\n', "modules/m/open.tf~": MODULE_RULE}, SAFE, None, None),
    "tftest": (None, {}, {"x.tftest.hcl": 'run "x" {\n  command = plan\n}\n'}, SAFE, None, None),
    "tfbackend": (None, {"prod.s3.tfbackend": 'bucket = "a"\n'}, {"prod.s3.tfbackend": 'bucket = "b"\n'}, SAFE, None, None),
}
READ = {
    "bom-tf": (None, {}, {"extra.tf": "\ufeff" + RULE}, BLOCK, None, None),
    "bom-main": (None, {}, {"@main": "\ufeff" + OPEN_MAIN}, BLOCK, None, None),
    "open-in-module": ("module", {"modules/m/main.tf": 'variable "sg" {}\n'},
                       {"modules/m/main.tf": 'variable "sg" {}\n', "modules/m/open.tf": MODULE_RULE}, BLOCK, None, None),
    "tf-json": (None, {}, {"extra.tf.json": RULE_JSON}, REVIEW, "extra.tf.json", None),
    "override-tf-json": (None, {}, {"web_override.tf.json": RULE_JSON}, REVIEW, "web_override.tf.json", None),
    "override-tf": (None, {}, {"web_override.tf": OVERRIDE}, REVIEW, "web_override.tf", None),
    "tool-settings": ("variable", {".gitignore": ".terraform/\n"},
                      {".gitignore": "*.tfvars\n.terraform/\n", "CODEOWNERS": "/terraform/ @a\n",
                       ".tflint.hcl": 'plugin "terraform" {}\n', "ci/.secrets.baseline": '{"terraform": 1}\n'},
                      SAFE, None, "VALUES_CAN_DIFFER"),
    "auto-tfvars": ("variable", {}, {"x.auto.tfvars": OPEN_VAR}, BLOCK, "x.auto.tfvars", None),
    "hidden-auto-tfvars": ("variable", {}, {".x.auto.tfvars": OPEN_VAR}, BLOCK, ".x.auto.tfvars", None),
    "tfvars-json": ("variable", {}, {"terraform.tfvars.json": json.dumps({"ssh_cidr": "0.0.0.0/0"})}, BLOCK,
                    "terraform.tfvars.json", None),
    "bom-tfvars": ("variable", {}, {"terraform.tfvars": "\ufeff" + OPEN_VAR}, BLOCK, "terraform.tfvars", None),
    "tofu-added": (None, {}, {"extra.tofu": RULE}, REVIEW, "extra.tofu", None),
    "tofu-removed": (None, {"extra.tofu": RULE}, {}, REVIEW, "extra.tofu", None),
    "tofu-changed": (None, {"extra.tofu": RULE}, {"extra.tofu": RULE + "# changed\n"}, REVIEW, "extra.tofu", None),
    "tofu-replaces-changed-tf": ("tf-changed", {"main.tofu": SAFE_MAIN}, {"main.tofu": SAFE_MAIN}, REVIEW,
                                 "OpenTofu reads main.tofu in place of the changed main.tf", None),
    "tofu-same": (None, {"extra.tofu": RULE}, {"extra.tofu": RULE}, SAFE, "OpenTofu also reads extra.tofu", None),
    "terragrunt-changed": (None, {"terragrunt.hcl": "inputs = {}\n"},
                           {"terragrunt.hcl": 'inputs = {\n  ssh_cidr = "0.0.0.0/0"\n}\n'}, REVIEW,
                           "This change adds, removes or changes terragrunt.hcl", None),
    "terragrunt-same": (None, {"terragrunt.hcl": "inputs = {}\n"}, {"terragrunt.hcl": "inputs = {}\n"}, SAFE,
                        "Terragrunt reads terragrunt.hcl", None),
    "lock-version": (None, {".terraform.lock.hcl": LOCK % (AWS, "5.100.0")}, {".terraform.lock.hcl": LOCK % (AWS, "6.0.0")},
                     SAFE, f"changes {AWS} from 5.100.0 to 6.0.0", "PROVIDER_SOURCE_CHANGED"),
    "lock-new-provider": (None, {".terraform.lock.hcl": LOCK % (AWS, "5.100.0")},
                          {".terraform.lock.hcl": LOCK % (AWS, "5.100.0") + LOCK % ("registry.terraform.io/acme/tool", "1.0.0")},
                          REVIEW, "registry.terraform.io/acme/tool, which was not there before", None),
    "lock-indented": (None, {}, {LOCKED: "# maintained by init\n" + "".join(
        f"  {line}\n" for line in (LOCK % (EVIL, "1.0.0")).splitlines())}, REVIEW, EVIL, None),
    "lock-one-line": (None, {LOCKED: LOCK % (AWS, "5.100.0")},
                      {LOCKED: LOCK % (AWS, "5.100.0") + 'provider "%s" { version = "1.0.0" }\n' % EVIL},
                      REVIEW, "PROVIDER_SOURCE_CHANGED", None),
    "lock-bom": (None, {LOCKED: LOCK % (AWS, "5.100.0")},
                 {LOCKED: "\ufeff" + LOCK % (EVIL, "1.0.0") + LOCK % (AWS, "5.100.0")}, REVIEW, EVIL, None),
    "lock-comment-only-new-line": (None, {LOCKED: LOCK % (AWS, "5.100.0")}, {LOCKED: "# x\n" + LOCK % (AWS, "5.100.0")},
                                   SAFE, None, "PROVIDER_"),
    "lock-other-checksum": (None, {LOCKED: LOCK % (AWS, "5.100.0")},
                            {LOCKED: (LOCK % (AWS, "5.100.0")).replace("h1:x=", "h1:y=")}, REVIEW, "checksums", None),
    "lock-more-checksums": (None, {LOCKED: LOCK % (AWS, "5.100.0")},
                            {LOCKED: (LOCK % (AWS, "5.100.0")).replace('"h1:x=",', '"h1:w=",\n    "h1:x=",')},
                            SAFE, None, "PROVIDER_"),
    "tofu-in-module": ("module", {"modules/m/main.tf": 'variable "sg" {}\n'},
                       {"modules/m/main.tf": 'variable "sg" {}\n', "modules/m/open.tofu": MODULE_RULE},
                       REVIEW, "modules/m/open.tofu", None),
    "tofu-twin-in-module": ("module", {"modules/m/main.tf": 'variable "sg" {}\n', "modules/m/main.tofu": MODULE_RULE},
                            {"modules/m/main.tf": 'variable "sg" {}\n# other\n', "modules/m/main.tofu": MODULE_RULE},
                            REVIEW, "modules/m/main.tofu", None),
    "tofu-below-a-module": ("module", {"modules/m/main.tf": 'variable "sg" {}\n'},
                            {"modules/m/main.tf": 'variable "sg" {}\n', "modules/m/examples/a.tofu": RULE},
                            SAFE, None, "OPENTOFU_FILE"),
    "tofu-module-of-a-tofu-file": (None, {"more.tofu": MODULE_CALL}, {"more.tofu": MODULE_CALL, "modules/m/a.tofu": MODULE_RULE},
                                   REVIEW, "the OpenTofu file modules/m/a.tofu", None),
    "cores-in-6": ("cores", {LOCKED: LOCK % (AWS, "6.75.0")}, {LOCKED: LOCK % (AWS, "6.75.0")}, SAFE, None, None),
    "cores-in-5": ("cores", {LOCKED: LOCK % (AWS, "5.100.0")}, {LOCKED: LOCK % (AWS, "5.100.0")}, REVIEW, "replaces this server", None),
    "cores": ("cores", {}, {}, REVIEW, "may replace", None),
    "tofu-below-a-tofu-file-of-a-module": (
        "module", {"modules/m/main.tf": 'variable "sg" {}\n', "modules/m/more.tofu": MODULE_CALL, "modules/m/deep/a.tofu": ""},
        {"modules/m/main.tf": 'variable "sg" {}\n', "modules/m/more.tofu": MODULE_CALL, "modules/m/deep/a.tofu": MODULE_RULE},
        REVIEW, "modules/m/deep/a.tofu", None),
    "tofu-elsewhere": (None, {}, {"stacks/other/open.tofu": RULE}, SAFE, None, "OPENTOFU_FILE"),
    "lock-other-source": (None, {".terraform.lock.hcl": LOCK % (AWS, "5.100.0")},
                          {".terraform.lock.hcl": LOCK % ("registry.example.com/hashicorp/aws", "5.100.0")}, REVIEW,
                          f"registry.example.com/hashicorp/aws in place of {AWS}", None),
}
CASES = {**IGNORED, **READ}


def _write(folder: Path, main: str, files: dict) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "main.tf").write_text(files.get("@main", main), encoding="utf-8")
    for name, text in files.items():
        if not name.startswith("@"):
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            (folder / name).write_text(text, encoding="utf-8")


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
                          cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


def _sides(name: str) -> tuple[tuple[str, str], dict, dict]:
    main, old, new = CASES[name][:3]
    return MAINS.get(main or "", (SAFE_MAIN, SAFE_MAIN)), old, new


def _repository(tmp_path: Path, name: str) -> Path:
    mains, old, new = _sides(name)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    for side, (text, files) in enumerate(zip(mains, (old, new))):
        for path in sorted(repo.rglob("*"), reverse=True):
            if ".git" not in path.relative_to(repo).parts:
                path.unlink() if path.is_file() else path.rmdir()
        _write(repo, text, files)
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "--allow-empty", "-m", "change")
        if side == 0:
            _git(repo, "branch", "base")
    return repo


def _json(args: list[str]) -> dict:
    out = io.StringIO()
    code = run([*args, "--format", "json"], stream=out)
    assert code in (0, 1), f"{code} {out.getvalue()}"
    return json.loads(out.getvalue())


def _check(result: dict, name: str) -> None:
    decision, said, absent = CASES[name][3:]
    text = json.dumps(result, ensure_ascii=False)
    assert result["decision"] == decision, text[:3000]
    if said:
        assert said in text
    if absent:
        assert absent not in text
    assert "0.0.0.0/0" not in text or decision != SAFE   # a file that is not read is not shown either


@pytest.mark.parametrize("name", CASES)
def test_folders(tmp_path, name):
    mains, old, new = _sides(name)
    _write(tmp_path / "before", mains[0], old)
    _write(tmp_path / "after", mains[1], new)
    _check(_json(["--before", str(tmp_path / "before"), "--after", str(tmp_path / "after")]), name)


@pytest.mark.parametrize("name", CASES)
def test_git(tmp_path, name):
    _check(_json(["--repo", str(_repository(tmp_path, name)), "--base", "base", "--head", "main", "--terraform-dir", "."]), name)


@pytest.mark.parametrize("name", ["hidden-tf", "override-tf-json", "tofu-added", "lock-version"])
def test_github_action(tmp_path, monkeypatch, name):
    repo = _repository(tmp_path, name)
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"repository": {"full_name": "owner/repo"}, "pull_request": {
        "number": 3, "base": {"sha": _git(repo, "rev-parse", "base"), "repo": {"full_name": "owner/repo"}},
        "head": {"sha": _git(repo, "rev-parse", "main"), "repo": {"full_name": "owner/repo"}}}}))
    for key, value in {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_REPOSITORY": "owner/repo",
                       "GITHUB_WORKSPACE": str(repo), "GITHUB_EVENT_PATH": str(event),
                       "GITHUB_OUTPUT": str(tmp_path / "outputs"), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")}.items():
        monkeypatch.setenv(key, value)
    _check(_json(["--github-action"]), name)


@pytest.mark.parametrize("name", ["hidden-tf", "override-tf-json", "tofu-added", "lock-version"])
def test_mcp(tmp_path, name):
    pytest.importorskip("mcp", reason="requires optional MCP client and server")
    from blastradius.mcp_server import _check as check

    repo = _repository(tmp_path, name)
    _check(check([tmp_path], "git", str(repo), "base", "main", None), name)


def test_a_folder_named_like_a_terraform_file_is_not_read(tmp_path):
    for side in ("before", "after"):
        _write(tmp_path / side, SAFE_MAIN, {})
    (tmp_path / "after" / "x.tf").mkdir()
    assert _json(["--before", str(tmp_path / "before"), "--after", str(tmp_path / "after")])["decision"] == SAFE


def test_the_module_cache_of_terraform_init_is_not_a_terraform_folder_of_its_own(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _write(repo, SAFE_MAIN, {})
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    _git(repo, "branch", "base")
    _write(repo, SAFE_MAIN, {".terraform/modules/m/main.tf": MODULE_RULE})
    _git(repo, "add", "-f", "-A")
    _git(repo, "commit", "-qm", "cache")
    result = _json(["--repo", str(repo), "--base", "base", "--head", "main"])
    assert result["decision"] == SAFE


@pytest.mark.parametrize(("name", "files"), [
    ("variable", {"Makefile": "plan:\n\tterraform plan -var-file=envs/prod.tfvars\n", "envs/prod.tfvars": OPEN_VAR}),
    ("variable", {".github/workflows/deploy.yml": WORKFLOW % ("env:\n      TF_VAR_ssh_cidr: 0.0.0.0/0\n", "")}),
])
def test_a_file_that_can_give_the_variables_other_values_is_named(tmp_path, name, files):
    CASES["@values"] = (name, {}, files, REVIEW, None, None)
    try:
        result = _json(["--repo", str(_repository(tmp_path, "@values")), "--base", "base", "--head", "main"])
    finally:
        del CASES["@values"]
    named = [item["message"] for item in result["coverage_diagnostics"] if item["code"] == "VARIABLE_VALUES_CAN_DIFFER"]
    assert result["decision"] == REVIEW and named
    assert any(path in named[0] for path in files), named


def test_the_version_file_has_its_own_reason(tmp_path):
    def side(version):
        return lambda repo: _write(repo / "infra", VARIABLE_MAIN, {".terraform-version": version})

    result = _commits(tmp_path, side("1.9.8"), side("1.10.0"))
    place, = result["places_to_look"]
    assert (result["decision"], place["topic"], place["text"]) == (REVIEW, "Terraform setup", "changed, and chooses the Terraform version")
    assert "chooses the Terraform version" in json.dumps(result["coverage_diagnostics"]) and "other values" not in json.dumps(result)


def test_terragrunt_can_read_inputs_from_the_settings_of_a_tool(tmp_path):
    def side(value):
        def change(repo):
            _write(repo / "infra", VARIABLE_MAIN, {})
            (repo / "terragrunt.hcl").write_text('inputs = yamldecode(file(".checkov.yaml"))\n')
            (repo / ".checkov.yaml").write_text(value)
        return change

    result = _commits(tmp_path, side("a: 1\n"), side("a: 2\n"))
    assert result["decision"] == REVIEW and ".checkov.yaml" in json.dumps(result["places_to_look"])


def test_a_link_with_the_name_of_a_tool_file_counts(tmp_path):
    def side(link):
        def change(repo):
            _write(repo / "infra", VARIABLE_MAIN, {})
            if link:
                (repo / ".gitignore").symlink_to("values")
        return change

    assert _commits(tmp_path, side(False), side(True))["decision"] == REVIEW


def test_an_upload_says_that_only_the_tf_files_were_read(tmp_path):
    pytest.importorskip("fastapi")
    from blastradius.server.analysis import analyze_input
    from blastradius.server.schemas import AnalysisInput

    (tmp_path / "upload").mkdir()
    result = analyze_input(AnalysisInput(project_id="p", before_files={"main.tf": SAFE_MAIN},
                                         after_files={"main.tf": SAFE_MAIN}), tmp_path / "upload", 1000)
    assert result["decision"] == SAFE
    notes = [item for item in result["diagnostics"] if item["code"] == "ONLY_TF_FILES_READ"]
    assert notes and notes[0]["message"] == "Only the .tf files that you gave were read."
    assert notes[0]["blocks_analysis"] is False


def _commits(tmp_path: Path, *sides) -> dict:
    """The answer for a repository with the folder `infra`, one function for what each commit does."""
    repo = tmp_path / "repo"
    (repo / "infra").mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    _write(repo / "infra", SAFE_MAIN, {})
    for index, change in enumerate(sides):
        change(repo)
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "--allow-empty", "-m", "change")
        if index == 0:
            _git(repo, "branch", "base")
    return _json(["--repo", str(repo), "--base", "base", "--head", "main", "--terraform-dir", "infra"])


def _linked(target: str, text: str = LOCK % (AWS, "5.100.0")):
    def change(repo: Path) -> None:
        (repo / "shared.hcl").write_text(text, encoding="utf-8")
        link = repo / "infra" / LOCKED
        link.unlink(missing_ok=True)
        link.symlink_to(target)
    return change


def _nothing(repo: Path) -> None:
    pass


@pytest.mark.parametrize(("sides", "decision"), [
    ((_nothing, _linked("../shared.hcl")), REVIEW),                                          # a new link
    ((_linked("../shared.hcl"), _nothing), SAFE),                                            # the same link and file
    ((_linked("../shared.hcl"), _linked("../shared.hcl", LOCK % (EVIL, "1.0.0"))), REVIEW),  # the file changed
    ((_linked("../nowhere.hcl"), _nothing), REVIEW),                                         # not known what it is
    ((_linked("/etc/hostname"), _nothing), REVIEW),
    ((_linked("x/../../shared.hcl"), _nothing), REVIEW),
], ids=["new", "same", "target-changed", "missing", "outside", "not-plain"])
def test_a_linked_lock_file(tmp_path, sides, decision):
    result = _commits(tmp_path, *sides)
    assert result["decision"] == decision, result
    assert ("PROVIDER_SOURCE_CHANGED" in json.dumps(result)) == (decision == REVIEW)


def test_a_lock_file_that_is_too_large_is_not_taken_as_absent(tmp_path, monkeypatch):
    monkeypatch.setattr("blastradius.gitsource.MAX_INPUT_BYTES", 6000)

    def change(repo: Path) -> None:
        (repo / "infra" / LOCKED).write_text("# x\n" * 2000 + LOCK % (EVIL, "1.0.0"), encoding="utf-8")
    result = _commits(tmp_path, _nothing, change)
    assert result["decision"] == REVIEW and "PROVIDER_SOURCE_CHANGED" in json.dumps(result)


@pytest.mark.parametrize("name", ["terragrunt.hcl", "extra.tofu"])
@pytest.mark.parametrize("git", [True, False], ids=["git", "folders"])
def test_a_link_is_not_taken_as_unchanged(tmp_path, name, git):
    def link(repo: Path) -> None:
        (repo / "one").write_text("inputs = {}\n", encoding="utf-8")
        (repo / "two").write_text(RULE, encoding="utf-8")
        (repo / "infra" / name).unlink(missing_ok=True)
        (repo / "infra" / name).symlink_to(f"../{next(target)}")
    target = iter(["one", "two"])
    if git:
        result = _commits(tmp_path, link, link)
    else:
        for side in ("before", "after"):
            _write(tmp_path / side / "infra", SAFE_MAIN, {})
            link(tmp_path / side)
        result = _json(["--before", str(tmp_path / "before/infra"), "--after", str(tmp_path / "after/infra")])
    assert result["decision"] == REVIEW
    assert f"{name} changed is not known" in json.dumps(result)


@pytest.mark.parametrize("large", [True, False], ids=["large", "link"])
def test_a_lock_file_in_a_folder_that_is_not_read_asks_for_a_review(tmp_path, large):
    for side in ("before", "after"):
        _write(tmp_path / side, SAFE_MAIN, {})
    lock = tmp_path / "after" / LOCKED
    if large:
        lock.write_text("#" * (MAX_INPUT_BYTES + 1), encoding="utf-8")
    else:
        lock.symlink_to("main.tf")
    result = _json(["--before", str(tmp_path / "before"), "--after", str(tmp_path / "after")])
    assert result["decision"] == REVIEW and "PROVIDER_SOURCE_CHANGED" in json.dumps(result)


def test_a_large_lock_file_is_not_loaded_from_git(tmp_path, monkeypatch):
    from blastradius import gitsource

    asked, original = [], gitsource._run
    monkeypatch.setattr(gitsource, "MAX_INPUT_BYTES", 6000)
    monkeypatch.setattr(gitsource, "_run", lambda repo, args, **rest: asked.append(args) or original(repo, args, **rest))

    def change(repo: Path) -> None:
        (repo / "infra" / LOCKED).write_text("# x\n" * 2000, encoding="utf-8")
    assert _commits(tmp_path, _nothing, change)["decision"] == REVIEW
    assert not [args for args in asked if args[0] == "show" and args[1].endswith(LOCKED)]


def test_many_other_changes_do_not_hide_a_replaced_file():
    from blastradius.parser.other_files import beside_diagnostics
    from blastradius.parser.script_files import FileDigests, changed_only

    same = {"main.tofu": "a", **{f"m{index:03}.tofu": "a" for index in range(300)}}
    old = {**same, "main.tf": "b"}
    new = {**same, "main.tf": "c", **{f"{index:05}.txt": "x" for index in range(5000)}}
    sides = changed_only(FileDigests(old), FileDigests(new))
    assert not sides[1].complete and "main.tf" in sides[1].digests
    notes = beside_diagnostics(dict(sides[0].digests), dict(sides[1].digests))
    assert [note.blocks_analysis for note in notes] == [True] and "in place of the changed main.tf" in notes[0].message


def test_more_opentofu_files_than_can_be_listed_ask_for_a_review():
    from blastradius.parser.other_files import MAX_NAMED, beside_diagnostics
    from blastradius.parser.script_files import FileDigests, changed_only

    old = {"main.tofu": "a", "main.tf": "b"}
    new = {"main.tofu": "a", "main.tf": "c", **{f"a/{index:03}.tofu": "x" for index in range(MAX_NAMED)},
           **{f"{index:05}.txt": "x" for index in range(5000)}}
    sides = changed_only(FileDigests(old), FileDigests(new))
    assert sides[1].cut
    notes = beside_diagnostics(dict(sides[0].digests), dict(sides[1].digests), cut=True)
    assert notes[0].blocks_analysis and "too large to compare" in notes[0].message


def test_as_many_opentofu_files_as_can_be_listed_are_not_too_many():
    from blastradius.parser.other_files import MAX_NAMED
    from blastradius.parser.script_files import FileDigests, changed_only

    same = {f"{index:03}.tofu": "x" for index in range(MAX_NAMED)}
    sides = changed_only(FileDigests(same), FileDigests({**same, **{f"{index:05}.txt": "x" for index in range(5000)}}))
    assert not sides[1].complete and not sides[1].cut


@pytest.mark.parametrize("seen", [4096, 40], ids=["listed", "more-than-looked-at"])
def test_a_folder_with_very_many_files_does_not_hide_a_new_opentofu_file(tmp_path, monkeypatch, seen):
    from blastradius.parser import script_files

    monkeypatch.setattr(script_files, "MAX_LISTED", 30)
    monkeypatch.setattr(script_files, "MAX_SEEN", seen)
    for side in ("before", "after"):
        _write(tmp_path / side, SAFE_MAIN, {f"{index:03}.txt": "x" for index in range(50)})
    args = ["--before", str(tmp_path / "before"), "--after", str(tmp_path / "after")]
    assert _json(args)["decision"] == (SAFE if seen > 50 else REVIEW)
    (tmp_path / "after" / "z.tofu").write_text(RULE, encoding="utf-8")
    result = _json(args)
    assert result["decision"] == REVIEW and "OPENTOFU_FILE" in json.dumps(result)


def test_a_lock_file_that_may_not_be_read_asks_for_a_review(tmp_path, monkeypatch):
    for side in ("before", "after"):
        _write(tmp_path / side, SAFE_MAIN, {LOCKED: LOCK % (AWS, "5.100.0")})
    original = Path.read_text

    def refused(path: Path, *args, **options) -> str:
        if path.name == LOCKED:
            raise PermissionError(path.name)
        return original(path, *args, **options)
    monkeypatch.setattr(Path, "read_text", refused)
    result = _json(["--before", str(tmp_path / "before"), "--after", str(tmp_path / "after")])
    assert result["decision"] == REVIEW and "PROVIDER_SOURCE_CHANGED" in json.dumps(result)


@pytest.mark.parametrize("name", ["evil.tofu", LOCKED])
def test_many_other_changes_do_not_hide_these_files(name):
    from blastradius.parser.other_files import matters
    from blastradius.parser.script_files import FileDigests, changed_only

    new = {f"{index:05}.txt": "x" for index in range(5000)} | {name: "y"}
    old_side, new_side = changed_only(FileDigests({}), FileDigests(new))
    assert matters(name) and not new_side.complete and dict(new_side.digests) == {name: "y"}


def test_too_many_json_files_stop_the_check(tmp_path, capsys):
    def change(repo: Path) -> None:
        for index in range(MAX_FILES + 1):
            (repo / "infra" / f"f_{index}.tf.json").write_text("{}", encoding="utf-8")
    with pytest.raises(AssertionError, match="^2 "):
        _commits(tmp_path, _nothing, change)
    assert f"Input exceeds {MAX_FILES} Terraform files" in capsys.readouterr().err


def test_a_corrected_file_keeps_its_byte_order_mark(tmp_path):
    from blastradius.security.remediation import generate_safer_config, write_plan

    _write(tmp_path / "after", "\ufeff" + OPEN_MAIN, {})
    plan = generate_safer_config(tmp_path / "after")
    assert plan.patched_files["main.tf"].startswith("\ufeff") and plan.diff
    out = write_plan(plan, tmp_path / "out", tmp_path / "after")
    assert (out / "main.tf").read_bytes().startswith(b"\xef\xbb\xbf")


try:
    from tests.test_github_app import BASE, HEAD, drain, harness, run_record, send, settings  # noqa: F401
    _SERVER_APP = True
except ImportError:
    _SERVER_APP = False


@pytest.mark.skipif(not _SERVER_APP, reason="install .[server,dev] for GitHub App tests")
@pytest.mark.parametrize("name", ["hidden-tf", "backup-tilde", "tofu-added", "tofu-same", "terragrunt-changed", "auto-tfvars", "tool-settings",
                                  "lock-version", "lock-new-provider", "lock-indented", "lock-one-line", "lock-bom",
                                  "lock-other-checksum", "lock-more-checksums", "tofu-in-module",
                                  "tofu-twin-in-module", "tofu-elsewhere", "tofu-below-a-module",
                                  "tofu-below-a-tofu-file-of-a-module", "tofu-module-of-a-tofu-file",
                                  "cores", "cores-in-5", "cores-in-6"])
def test_github_app(harness, name):  # noqa: F811
    app, client, provider, _, _ = harness
    mains, old, new = _sides(name)
    more = {BASE: [(path, text.encode()) for path, text in old.items()],
            HEAD: [(path, text.encode()) for path, text in new.items()]}
    provider.files = {BASE: mains[0].encode(), HEAD: mains[1].encode(),
                      **{f"blob-{side}-{path}": text for side, files in more.items() for path, text in files}}
    provider.more = more
    send(harness)
    drain(app)
    record = run_record(app)
    assert record.status == "published", record.error
    result = client.get(f"/api/analyses/{record.analysis_id}").json()
    if name == "auto-tfvars":   # the App sees the filename only
        assert result["decision"] == REVIEW and "x.auto.tfvars" in json.dumps(result)
    else:
        _check(result, name)
    assert sum("/git/trees/" in path for _, path in provider.requests) == 2   # one tree for each commit, as before
