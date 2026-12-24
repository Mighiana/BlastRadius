"""Generated patches: they keep good addresses, close IPv6, and are checked again."""
from pathlib import Path

import pytest

from blastradius.security.hcl_edit import restrict_admin_ingress
from blastradius.server.analysis import analyze_input
from blastradius.server.results import validate_result
from blastradius.server.schemas import AnalysisInput

SAFE = Path("examples/safe/main.tf").read_text(encoding="utf-8")
SSH = 'cidr_blocks = ["10.0.0.0/24"]'
OPEN = 'cidr_blocks = ["0.0.0.0/0"]'


def _ssh(line: str) -> str:
    assert SSH in SAFE
    return SAFE.replace(SSH, line, 1)


@pytest.mark.parametrize("line, expected, count", [
    ('cidr_blocks = ["10.1.0.0/16", "0.0.0.0/0"]', 'cidr_blocks = ["10.1.0.0/16"]', 1),
    ('cidr_blocks = ["203.0.113.5/32", "0.0.0.0/0"]', 'cidr_blocks = ["203.0.113.5/32"]', 1),
    ('cidr_blocks = [var.office, "0.0.0.0/0"]', "cidr_blocks = [var.office]", 1),
    ('cidr_blocks = ["8.0.0.0/5", "10.2.0.0/16", "128.0.0.0/1"]', 'cidr_blocks = ["10.2.0.0/16"]', 1),
    ('ipv6_cidr_blocks = ["::/0"]', SSH, 1),
    ('cidr_blocks = ["0.0.0.0/0"]\n    ipv6_cidr_blocks = ["::/0"]', SSH + "\n    ipv6_cidr_blocks = []", 2),
    ('cidr_blocks = ["10.0.0.0/24"]\n    ipv6_cidr_blocks = ["::/0"]', SSH + "\n    ipv6_cidr_blocks = []", 1),
], ids=["private", "office", "variable", "split", "v6", "v4-v6", "v6-extra"])
def test_patch_removes_only_the_open_ranges(line, expected, count):
    fixed, changes = restrict_admin_ingress(_ssh(line))
    assert (fixed, changes) == (_ssh(expected), count)
    assert restrict_admin_ingress(fixed) == (fixed, 0)


@pytest.mark.parametrize("line", [
    'cidr_blocks = [var.offices[0], "0.0.0.0/0"]',
    'cidr_blocks = [cidrhost(var.net, 1), "0.0.0.0/0"]',
    'cidr_blocks = [\n      "0.0.0.0/0", # office, home\n    ]',
], ids=["index", "call", "comment"])
def test_patch_leaves_lists_it_cannot_read(line):
    assert restrict_admin_ingress(_ssh(line)) == (_ssh(line), 0)


def _check(tmp_path, after: str, before: str = SAFE, policy=None) -> tuple[dict, dict | None]:
    files = {"main.tf": after}
    payload = AnalysisInput(project_id="p", before_files={"main.tf": before}, after_files=files)
    result = analyze_input(payload, tmp_path, 1000, policy)
    validate_result(result)
    assert (tmp_path / "after" / "main.tf").read_text(encoding="utf-8").strip() == after.strip()  # input untouched
    return result, result["remediation"]["verification"]


def test_a_patch_that_solves_the_change_is_verified(tmp_path):
    result, check = _check(tmp_path, _ssh(OPEN))
    assert result["decision"] == "BLOCK CHANGE"  # the check never softens the gate
    assert check["status"] == "verified" and check["decision"] == "SAFE TO MERGE"
    assert (check["critical_paths_before"], check["critical_paths_after"]) == (1, 0)


def test_a_second_problem_makes_the_patch_partial(tmp_path):
    database = '''
resource "aws_security_group" "db" {
  name = "db"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_db_instance" "main" {
  engine                 = "postgres"
  publicly_accessible    = true
  vpc_security_group_ids = [aws_security_group.db.id]
}
'''
    _, check = _check(tmp_path, _ssh(OPEN) + database)
    assert check["status"] == "partial" and check["decision"] == "BLOCK CHANGE"
    assert check["critical_paths_after"] == 0


def test_unknown_parts_are_never_verified(tmp_path):
    _, check = _check(tmp_path, _ssh(OPEN) + '\nmodule "network" {\n  source = "./network"\n}\n')
    assert check["status"] == "partial" and check["decision"] == "REVIEW REQUIRED"
    assert check["analysis_complete"] is False


OLD_PATH = SAFE + '''
resource "aws_security_group_rule" "old_ssh" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.web.id
}
'''
PUBLIC_BUCKET = '''
resource "aws_s3_bucket_acl" "old" {
  bucket = aws_s3_bucket.customer_data.id
  acl    = "public-read"
}
'''


def test_an_older_critical_path_is_never_verified(tmp_path):
    """SAFE for the change is not enough while an old critical path stays open."""
    _, check = _check(tmp_path, OLD_PATH + PUBLIC_BUCKET, OLD_PATH)
    assert check["decision"] == "SAFE TO MERGE" and check["critical_paths_after"] == 1
    assert check["status"] == "partial"


def test_the_workspace_policy_applies_to_the_check(tmp_path):
    rules = {"version": 1, "thresholds": {"minimum_security_score": 100}}
    snapshot = {"rules": rules, "source": "workspace", "version": 1}
    _, check = _check(tmp_path, OLD_PATH + PUBLIC_BUCKET, OLD_PATH, snapshot)
    assert check["status"] == "partial" and check["decision"] == "BLOCK CHANGE"


def test_no_patch_means_no_check(tmp_path):
    _, check = _check(tmp_path, SAFE)
    assert check is None


def test_a_false_verified_claim_is_rejected(tmp_path):
    result, check = _check(tmp_path, _ssh(OPEN))
    for change in ({"decision": "REVIEW REQUIRED"}, {"analysis_complete": False}, {"critical_paths_after": 1}):
        result["remediation"]["verification"] = {**check, **change}
        with pytest.raises(ValueError, match="inconsistent_fix_verification"):
            validate_result(result)
