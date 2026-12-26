"""A start script or a command that Terraform reads from another file is checked like one written inline.

`user_data = file("boot.sh")` reads the same in Terraform when only `boot.sh` changes. The same
change written in the Terraform file gives REVIEW (`startup_script_changed`), so this must too:
with two folders, with two Git commits and in the GitHub App. An upload has no other files: there
the file is not seen, which a note says without changing the decision.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
from pathlib import Path

import pytest

from blastradius.cli import run

SERVER = 'resource "aws_instance" "web" {\n  ami = "ami-1"\n  instance_type = "t3.micro"\n  %s\n  tags = { Name = "%s" }\n}\n'
ONE, TWO = "#!/bin/sh\necho first-version\n", "#!/bin/sh\necho second-version\n"
REVIEW, SAFE = "REVIEW REQUIRED", "SAFE TO MERGE"


def _server(setting: str, before: str = "", tag: str = "web") -> str:
    return before + SERVER % (setting, tag)


_CHANGED = {"boot.sh": ONE}, {"boot.sh": TWO}
_MODULE = _server('user_data = file("${path.module}/boot.sh")')
_POLICY = '{"Version":"2012-10-17","Statement":[%s]}'
# name: (main.tf, files before, files after, decision). `@tag` changes a tag of the server.
CASES = {
    "file": (_server('user_data = file("boot.sh")'), *_CHANGED, REVIEW),
    "path-module": (_server('user_data = file("${path.module}/boot.sh")'), *_CHANGED, REVIEW),
    "base64encode": (_server('user_data_base64 = base64encode(file("boot.sh"))'), *_CHANGED, REVIEW),
    "filebase64": (_server('user_data_base64 = filebase64("boot.sh")'), *_CHANGED, REVIEW),
    "templatefile": (_server('user_data = templatefile("boot.tpl", { name = "a" })'),
                     {"boot.tpl": ONE}, {"boot.tpl": TWO}, REVIEW),
    "subfolder": (_server('user_data = file("${path.module}/scripts/boot.sh")'),
                  {"scripts/boot.sh": ONE}, {"scripts/boot.sh": TWO}, REVIEW),
    "local": (_server("user_data = local.script", 'locals {\n  script = file("boot.sh")\n}\n'), *_CHANGED, REVIEW),
    "var-default": (_server("user_data = file(var.f)", 'variable "f" {\n  default = "boot.sh"\n}\n'), *_CHANGED, REVIEW),
    "local-name": (_server('user_data = file("${path.module}/${local.n}.sh")', 'locals {\n  n = "boot"\n}\n'),
                   *_CHANGED, REVIEW),
    "template-file": (_server("user_data = data.template_file.boot.rendered",
                              'data "template_file" "boot" {\n  template = file("boot.sh")\n}\n'), *_CHANGED, REVIEW),
    "local-exec": ('resource "null_resource" "boot" {\n  provisioner "local-exec" {\n    command = "./boot.sh"\n  }\n}\n'
                   + _server('ami_name = "a"'), *_CHANGED, REVIEW),
    "remote-exec": ('resource "null_resource" "boot" {\n  provisioner "remote-exec" {\n'
                    '    script = "${path.module}/boot.sh"\n  }\n}\n'
                    + _server('ami_name = "a"'), *_CHANGED, REVIEW),
    "external": ('data "external" "boot" {\n  program = ["bash", "boot.sh"]\n}\n' + _server('ami_name = "a"'),
                 *_CHANGED, REVIEW),
    "module": ('module "web" {\n  source = "./modules/web"\n}\n',
               {"modules/web/main.tf": _MODULE, "modules/web/boot.sh": ONE},
               {"modules/web/main.tf": _MODULE, "modules/web/boot.sh": TWO}, REVIEW),
    "added": (_server('user_data = file("boot.sh")'), {}, {"boot.sh": TWO}, REVIEW),
    "removed": (_server('user_data = file("boot.sh")'), {"boot.sh": ONE}, {}, REVIEW),
    "link": (_server('user_data = file("boot.sh")'), {"boot.sh": ONE, "other.sh": ONE},
             {"boot.sh": "LINK:other.sh", "other.sh": ONE}, REVIEW),
    "unknown-name": (_server("user_data = file(var.f)", 'variable "f" {}\n'), *_CHANGED, REVIEW),
    "app-py": (_server('user_data = file("boot.sh")'), {"boot.sh": ONE, "app.py": "a = 1\n"},
               {"boot.sh": ONE, "app.py": "a = 2\n"}, SAFE),
    "readme": (_server('user_data = file("boot.sh")'), {"boot.sh": ONE, "README.md": "a\n"},
               {"boot.sh": ONE, "README.md": "b\n"}, SAFE),
    "other-sh": (_server('user_data = file("boot.sh")'), {"boot.sh": ONE, "other.sh": ONE},
                 {"boot.sh": ONE, "other.sh": TWO}, SAFE),
    "tag": (_server('user_data = file("boot.sh")'), {"boot.sh": ONE}, {"boot.sh": ONE, "@tag": "web2"}, SAFE),
    "launch-template": ('resource "aws_launch_template" "web" {\n  name = "web"\n  user_data = filebase64("boot.sh")\n}\n',
                        *_CHANGED, REVIEW),
    "policy-file": ('resource "aws_iam_policy" "p" {\n  name = "p"\n  policy = file("policy.json")\n}\n',
                    {"policy.json": _POLICY % ""},
                    {"policy.json": _POLICY % '{"Effect":"Allow","Action":"*","Resource":"*"}'}, REVIEW),
}
# Only in a repository: a file outside the Terraform folder and its modules.
_OUTSIDE = (_server("user_data = file(var.f)", 'variable "f" {}\n'), {"boot.sh": ONE}, {"boot.sh": ONE})


def _write(folder: Path, main: str, files: dict) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "main.tf").write_text(main.replace('Name = "web"', f'Name = "{files.get("@tag", "web")}"'))
    for name, text in files.items():
        if name.startswith("@"):
            continue
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if text.startswith("LINK:"):
            os.symlink(text[5:], path)
        else:
            path.write_text(text)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
                   cwd=repo, check=True, capture_output=True)


def _repository(tmp_path: Path, main: str, old: dict, new: dict, outside: tuple[str, str] = ("", "")) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    for files, notes in zip((old, new), outside):
        for path in sorted((repo / "infra").rglob("*"), reverse=True) if (repo / "infra").exists() else []:
            path.unlink() if path.is_file() or path.is_symlink() else path.rmdir()
        _write(repo / "infra", main, files)
        if notes:
            (repo / "notes.txt").write_text(notes)
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "--allow-empty", "-m", "change")
        if files is old:
            _git(repo, "branch", "base")
    return repo


def _json(args: list[str], *more: str) -> dict:
    out = io.StringIO()
    run([*args, "--format", "json", *more], stream=out)
    return json.loads(out.getvalue())


def _folders(tmp_path: Path, main: str, old: dict, new: dict) -> list[str]:
    _write(tmp_path / "before", main, old)
    _write(tmp_path / "after", main, new)
    return ["--before", str(tmp_path / "before"), "--after", str(tmp_path / "after")]


@pytest.mark.parametrize("name", CASES)
def test_folders(tmp_path, name):
    main, old, new, decision = CASES[name]
    assert _json(_folders(tmp_path, main, old, new))["decision"] == decision


@pytest.mark.parametrize("name", CASES)
def test_git(tmp_path, name):
    main, old, new, decision = CASES[name]
    repo = _repository(tmp_path, main, old, new)
    args = ["--repo", str(repo), "--base", "base", "--head", "main", "--terraform-dir", "infra"]
    assert _json(args)["decision"] == decision


def test_a_name_that_is_not_known_is_not_every_file_of_the_repository(tmp_path):
    repo = _repository(tmp_path, *_OUTSIDE, outside=("a\n", "b\n"))
    args = ["--repo", str(repo), "--base", "base", "--head", "main", "--terraform-dir", "infra"]
    assert _json(args)["decision"] == SAFE


def test_a_script_outside_the_terraform_folder_is_seen_in_git(tmp_path):
    main = _server('user_data = file("${path.module}/../scripts/boot.sh")')
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    _write(repo / "infra", main, {})
    for text, branch in ((ONE, "base"), (TWO, "")):
        (repo / "scripts/boot.sh").write_text(text)
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "change")
        if branch:
            _git(repo, "branch", branch)
    args = ["--repo", str(repo), "--base", "base", "--head", "main", "--terraform-dir", "infra"]
    assert _json(args)["decision"] == REVIEW


def test_the_message_names_file_and_resource_but_never_the_contents(tmp_path):
    main, old, new, _ = CASES["file"]
    args = _folders(tmp_path, main, old, new)
    result = _json(args)
    titles = [finding["title"] for finding in result["new_findings"]]
    assert any("aws_instance.web" in title and "boot.sh" in title for title in titles), titles
    for form in ("json", "sarif", "pr", "summary"):
        out = io.StringIO()
        run([*args, "--format", form], stream=out)
        assert "first-version" not in out.getvalue() and "second-version" not in out.getvalue()


def test_a_command_names_its_file_too(tmp_path):
    main, old, new, _ = CASES["local-exec"]
    titles = [finding["title"] for finding in _json(_folders(tmp_path, main, old, new))["new_findings"]]
    assert titles == ["null_resource.boot runs a command that uses a changed file: boot.sh"]


def test_an_untrusted_file_name_is_shown_without_control_characters(tmp_path):
    main = _server("user_data = file(var.f)", 'variable "f" {}\n')
    name = "evil\n# *BLOCK*\x1b[31m.sh"
    out = _json(_folders(tmp_path, main, {name: ONE}, {name: TWO}))
    title = next(f["title"] for f in out["new_findings"] if f["kind"] == "startup_script_changed")
    assert "\n" not in title and "\x1b" not in title and title.startswith("aws_instance.web ")
    comment = tmp_path / "comment.md"
    run([*_folders(tmp_path / "again", main, {name: ONE}, {name: TWO}), "--comment-file", str(comment)], stream=io.StringIO())
    text = comment.read_text(encoding="utf-8")
    assert "\x1b" not in text and "\\*BLOCK\\*" in text and "\n# " not in text


def test_a_link_out_of_the_folder_is_not_followed(tmp_path):
    secret = tmp_path / "outside.txt"
    secret.write_text("outside-content\n")
    main = _server('user_data = file("boot.sh")')
    args = _folders(tmp_path, main, {"boot.sh": f"LINK:{secret}"}, {"boot.sh": f"LINK:{secret}"})
    result = _json(args)
    assert result["decision"] == REVIEW   # what the link points to is not known
    assert "outside-content" not in json.dumps(result)


@pytest.mark.parametrize("name", ["file", "local-exec", "module"])
def test_an_upload_does_not_see_the_script_and_says_so(tmp_path, name):
    pytest.importorskip("fastapi")
    from blastradius.server.analysis import analyze_input
    from blastradius.server.schemas import AnalysisInput

    main, old, new, _ = CASES[name]
    files = {"main.tf": main, **{k: v for k, v in old.items() if k.endswith(".tf")}}
    (tmp_path / "upload").mkdir()
    result = analyze_input(AnalysisInput(project_id="p", before_files=files, after_files=files), tmp_path / "upload", 1000)
    assert result["decision"] == SAFE and result["analysis_complete"] is True
    assert "SCRIPT_FILE_NOT_SEEN" in json.dumps(result)


def test_the_app_rule_compares_the_digests_it_is_given(tmp_path):
    pytest.importorskip("fastapi")
    from blastradius.server.analysis import analyze_input
    from blastradius.server.schemas import AnalysisInput

    main = CASES["file"][0]
    for after, decision in (("2", REVIEW), ("1", SAFE)):
        work = tmp_path / after
        work.mkdir()
        payload = AnalysisInput(project_id="p", before_files={"main.tf": main}, after_files={"main.tf": main},
                                before_file_digests={"boot.sh": "100644 1"},
                                after_file_digests={"boot.sh": f"100644 {after}", "app.py": "100644 9"})
        result = analyze_input(payload, work, 1000)
        assert result["decision"] == decision
        assert "SCRIPT_FILE_NOT_SEEN" not in json.dumps(result)


_SERVER_APP = all(importlib.util.find_spec(name) for name in ("fastapi", "sqlalchemy", "authlib"))
if _SERVER_APP:
    from tests.test_github_app import BASE, HEAD, drain, harness, run_record, send, settings  # noqa: F401


@pytest.mark.skipif(not _SERVER_APP, reason="install .[server,dev] for GitHub App tests")
@pytest.mark.parametrize(("more", "decision"), [
    ({BASE if _SERVER_APP else "": [("boot.sh", ONE.encode())], HEAD if _SERVER_APP else "": [("boot.sh", TWO.encode())]}, REVIEW),
    ({BASE if _SERVER_APP else "": [("boot.sh", ONE.encode()), ("app.py", b"1")],
      HEAD if _SERVER_APP else "": [("boot.sh", ONE.encode()), ("app.py", b"2")]}, SAFE),
], ids=["script-changed", "other-file-changed"])
def test_github_app(harness, more, decision):  # noqa: F811
    app, client, provider, _, _ = harness
    main = CASES["file"][0].encode()
    provider.files = {BASE: main, HEAD: main}
    provider.more = more
    send(harness)
    drain(app)
    record = run_record(app)
    assert record.status == "published", record.error
    job = client.get(f"/api/analyses/{record.analysis_id}").json()
    assert job["decision"] == decision
    assert "first-version" not in provider.comments[0]["body"] and "second-version" not in provider.comments[0]["body"]
    assert sum("/git/trees/" in path for _, path in provider.requests) == 2   # one tree for each commit, as before


_MANY = 4500
_KEEP = [(f"assets/static/images/products/catalogue/winter-collection/image-{number:05d}-large.png", b"same")
         for number in range(_MANY)]


@pytest.mark.skipif(not _SERVER_APP, reason="install .[server,dev] for GitHub App tests")
@pytest.mark.parametrize(("base", "head", "decision"), [
    ([*_KEEP, ("boot.sh", ONE.encode())], [*_KEEP, ("boot.sh", TWO.encode())], REVIEW),
    ([*_KEEP, ("boot.sh", ONE.encode())], [*_KEEP, ("boot.sh", ONE.encode())], SAFE),
    # More files differ than can be sent: none is sent, and a script that is read counts as changed.
    ([*_KEEP, ("boot.sh", ONE.encode())], [(path, b"other") for path, _ in _KEEP] + [("boot.sh", ONE.encode())], REVIEW),
], ids=["many-files-script-changed", "many-files-nothing-changed", "too-many-changed-files"])
def test_github_app_with_many_files(harness, base, head, decision):  # noqa: F811
    app, client, provider, _, _ = harness
    main = CASES["file"][0].encode()
    provider.files = {BASE: main, HEAD: main}
    provider.more = {BASE: base, HEAD: head}
    send(harness)
    drain(app)
    record = run_record(app)
    assert record.status == "published", record.error
    assert client.get(f"/api/analyses/{record.analysis_id}").json()["decision"] == decision
    assert sum("/git/trees/" in path for _, path in provider.requests) == 2


def test_only_the_files_that_differ_are_kept():
    from blastradius.parser.script_files import LINK, FileDigests, changed_only

    old = FileDigests({"a.png": "1", "boot.sh": "1", "gone.sh": "1", "link.sh": LINK}, outside=True)
    new = FileDigests({"a.png": "1", "boot.sh": "2", "new.sh": "1", "link.sh": LINK}, outside=True)
    left, right = changed_only(old, new)
    assert left.digests == {"boot.sh": "1", "gone.sh": "1", "link.sh": LINK}
    assert right.digests == {"boot.sh": "2", "new.sh": "1", "link.sh": LINK}
    assert left.complete and right.complete and left.outside
    left, right = changed_only(old, new, limit=10)
    assert left.digests == right.digests == {} and not left.complete and not right.complete
