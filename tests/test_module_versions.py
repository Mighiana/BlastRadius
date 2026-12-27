import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.security.decision import Decision, decide

SETTINGS = """
terraform {
  required_version = ">= 1.4"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.1" }
  }
}
resource "aws_lb" "existing" { name = "existing" }
"""


@pytest.mark.parametrize("old,new,safe", [
    ("1.4", "1.5", True),
    ("5.1", "5.2", True),
    ("5.1", "6.1", False),
    ("hashicorp/aws", "other/aws", False),
    ('"~> 5.1"', '"~> 5.2", configuration_aliases = [aws.other]', False),
    ("required_version", 'backend "s3" {}\n required_version', False),
    ("aws =", 'random = { source = "hashicorp/random" }\n aws =', False),
])
def test_module_terraform(tmp_path, old, new, safe):
    child = tmp_path / "child"
    child.mkdir()
    (tmp_path / "main.tf").write_text('module "x" { source = "./child" }')
    sides = []
    for body in (SETTINGS, SETTINGS.replace(old, new)):
        (child / "main.tf").write_text(body)
        sides.append(analyze(build_graph(parse_directory(tmp_path)), str(tmp_path)))
    diff = compare(*sides, same_files=True)
    assert decide(diff).decision == (Decision.SAFE if safe else Decision.REVIEW)
    assert [p.address for p in diff.places] == ([] if safe else ["module.x terraform"])
