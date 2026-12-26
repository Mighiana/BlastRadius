"""A `.tf.json` file is not read. In Git mode too, the answer must say so instead of SAFE."""

from __future__ import annotations

import io
import json
import subprocess

import pytest

from blastradius.cli import run as run_cli

GROUP = '''resource "aws_security_group" "a" {
  name = "a"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
'''


def in_json(cidr):
    return json.dumps({"resource": {"aws_security_group": {"b": {"name": "b", "ingress": [
        {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": [cidr]}]}}}})


def variable(cidr):
    return f'variable "c" {{\n  default = "{cidr}"\n}}\n'


INSIDE, WORLD = "10.0.0.0/8", "0.0.0.0/0"

CASES = {
    "new file": ({}, {"infra/b.tf.json": in_json(WORLD)}, "REVIEW REQUIRED"),
    "changed file": ({"infra/b.tf.json": in_json(INSIDE)}, {"infra/b.tf.json": in_json(WORLD)}, "REVIEW REQUIRED"),
    "removed file": ({"infra/b.tf.json": in_json(INSIDE)}, {"infra/b.tf.json": None}, "REVIEW REQUIRED"),
    "override file": ({}, {"infra/override.tf.json": in_json(WORLD)}, "REVIEW REQUIRED"),
    "value that only the file uses": (
        {"infra/b.tf.json": in_json("${var.c}"), "infra/v.tf": variable(INSIDE)},
        {"infra/v.tf": variable(WORLD)}, "REVIEW REQUIRED"),
    "beside a comment": (
        {"infra/b.tf.json": in_json(INSIDE)},
        {"infra/b.tf.json": in_json(WORLD), "infra/a.tf": "# note\n" + GROUP}, "REVIEW REQUIRED"),
    "same file, only a comment changed": (
        {"infra/b.tf.json": in_json(WORLD)}, {"infra/a.tf": "# note\n" + GROUP}, "SAFE TO MERGE"),
    "folder that nothing uses": ({}, {"infra/other/b.tf.json": in_json(WORLD)}, "SAFE TO MERGE"),
}


@pytest.mark.parametrize(("before", "after", "expected"), CASES.values(), ids=CASES)
def test_json_file_in_git_mode(tmp_path, before, after, expected):
    def git(*args):
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
                       cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    for files in ({"infra/a.tf": GROUP, **before}, after):
        for name, text in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if text is None:
                path.unlink()
            else:
                path.write_text(text, encoding="utf-8")
        git("add", "-A")
        git("commit", "-qm", "step")
    out = io.StringIO()
    run_cli(["--repo", str(tmp_path), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "infra",
             "--format", "json"], out)
    assert json.loads(out.getvalue())["decision"] == expected


def test_a_fault_in_the_analyzer_is_never_a_verdict(tmp_path, monkeypatch, capsys):
    def broken(*_args, **_kwargs):
        raise KeyError("customer-name")

    for name in ("before", "after"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(GROUP, encoding="utf-8")
    monkeypatch.setattr("blastradius.cli.compare", broken)
    out = io.StringIO()
    assert run_cli(["--before", str(tmp_path / "before"), "--after", str(tmp_path / "after"), "--format", "json"], out) == 2
    message = capsys.readouterr().err
    assert "KeyError" in message and "no result" in message
    assert "customer-name" not in message and out.getvalue() == ""
