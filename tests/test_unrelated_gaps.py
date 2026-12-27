"""Tests for feat/unrelated-gaps (causes 1, 3, 6, and 7) with dangerous-neighbor guards."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from blastradius import cli, gitsource
from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.terraform_parser import parse_directory
from blastradius.security.decision import Decision, decide


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def _compare_dirs(tmp_path: Path, before_tf: str, after_tf: str):
    bdir, adir = tmp_path / "before", tmp_path / "after"
    bdir.mkdir(parents=True)
    adir.mkdir(parents=True)
    (bdir / "main.tf").write_text(before_tf, encoding="utf-8")
    (adir / "main.tf").write_text(after_tf, encoding="utf-8")
    bc, ac = parse_directory(bdir), parse_directory(adir)
    bg, ag = build_graph(bc), build_graph(ac)
    return decide(compare(analyze(bg, str(bdir)), analyze(ag, str(adir)), same_files=True))


def _run_cli(repo: Path, base: str, head: str, tf_dir: str = ".") -> dict:
    from io import StringIO

    out = StringIO()
    code = cli.run(
        ["--repo", str(repo), "--base", base, "--head", head, "--terraform-dir", tf_dir, "--format", "json"],
        out,
    )
    assert code in (0, 1)
    return json.loads(out.getvalue())


# ---------------------------------------------------------------------------
# Cause 1a: P09 literal-suffix pattern in reads_other_files_only
# ---------------------------------------------------------------------------


def test_cause1_p09_literal_suffix_allows_non_tf_files():
    tf = '''
    locals {
      compose = file("${local.compose_dir}/nodes/app.yml")
      caddy   = file("${local.compose_dir}/Caddyfile")
      tpl     = templatefile("${local.compose_dir}/policy.json.tpl", { env = "prod" })
    }
    '''
    entries = [("main.tf", "100644"), ("nodes/app.yml", "100644")]
    assert gitsource.reads_other_files_only([tf], entries, documents=False) is True


@pytest.mark.parametrize(
    "label,tf,entries",
    [
        ("var_suffix", 'locals { x = file("${local.dir}/${var.name}") }', [("main.tf", "100644")]),
        ("var_ext_suffix", 'locals { x = file("${local.dir}/foo${var.ext}") }', [("main.tf", "100644")]),
        ("fileset_everything", 'locals { x = fileset("${local.dir}", "*") }', [("main.tf", "100644")]),
        ("fileset_terraform", 'locals { x = fileset("${local.dir}", "*.TF") }', [("main.tf", "100644")]),
        ("fileset_pattern", 'locals { x = fileset("${local.dir}", "*.${var.ext}") }', [("main.tf", "100644")]),
        ("fileset_choice", 'locals { x = fileset("${local.dir}", "*.{json,tf}") }', [("main.tf", "100644")]),
        ("folder_with_terraform", 'locals { x = file("${path.module}/env/${var.name}") }', [("env/main.tf", "100644")]),
        ("ending_tf", 'locals { x = file("${var.name}.tf") }', [("main.tf", "100644")]),
        ("comment_in_a_template", 'locals { x = "# ${file(var.name)}" }', [("main.tf", "100644")]),
        ("comment_line_in_a_template", 'locals {\n x = <<EOF\n # ${file(var.name)}\nEOF\n}', [("main.tf", "100644")]),
        ("after_a_hash", 'locals { x = "a # b ${file(var.name)}" }', [("main.tf", "100644")]),
        ("unknown_data", 'data "sops_file" "s" { source_file = var.name }', [("main.tf", "100644")]),
        ("templatefile_folder", 'locals { x = templatefile("${local.dir}/", {}) }', [("main.tf", "100644")]),
        ("tf_tpl_suffix", 'locals { x = file("${local.dir}/x.tf.tpl") }', [("main.tf", "100644")]),
        ("tf_uppercase", 'locals { x = file("${local.dir}/MAIN.TF") }', [("main.tf", "100644")]),
        ("tfvars_uppercase", 'locals { x = file("${local.dir}/PROD.TFVARS.JSON") }', [("main.tf", "100644")]),
        ("tf_tpl_uppercase", 'locals { x = templatefile("${local.dir}/X.TF.TPL", {}) }', [("main.tf", "100644")]),
        (
            "symlink_matching_suffix",
            'locals { x = file("${local.dir}/app.yml") }',
            [("main.tf", "100644"), ("dir/app.yml", "120000")],
        ),
        ("data_external_runs_a_program", 'data "external" "pkg" { program = ["sh", "run.sh"] }', [("main.tf", "100644")]),
        ("data_external_names_terraform", 'data "external" "pkg" { program = ["cat", "main.tf"] }', [("main.tf", "100644")]),
        ("filemd5_var", 'locals { x = filemd5(var.seed_zip_path) }', [("main.tf", "100644")]),
    ],
    ids=lambda x: x if isinstance(x, str) and " " not in x and "{" not in x else "",
)
def test_cause1_p09_dangerous_neighbors_stay_false(label, tf, entries):
    assert gitsource.reads_other_files_only([tf], entries, documents=False) is False


@pytest.mark.parametrize("tf", [
    'locals { x = file("${local.dir}/../app.yml") }',
    'locals { x = fileset("${local.dir}", "*.yml") }',
    'locals { x = [for f in fileset("../rules", "**/*.json") : jsondecode(file("../rules/${f}"))] }',
    'locals { x = file("policies/${var.name}.json") }',
    'data "http" "ip" { url = "https://example.com" }',
    '# the state file (see the notes)\nlocals { x = 1 } # written to a file (daily)',
])
def test_reads_that_cannot_be_a_terraform_file(tf):
    entries = [("infra/main.tf", "100644"), ("rules/a.json", "100644"), ("tools", "160000")]
    assert gitsource.reads_other_files_only([tf], entries, documents=False) is True
    assert gitsource.reads_other_files_only([tf], entries) is False


# ---------------------------------------------------------------------------
# Cause 1b: P08 .tf symlink pattern in reads_other_files_only & Git CLI
# ---------------------------------------------------------------------------


def test_cause1_p08_tf_symlink_noop_is_safe(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "common").mkdir(parents=True)
    (repo / "svc").mkdir(parents=True)
    _git(repo, "init")
    (repo / "common" / "shared.tf").write_text('variable "env" { default = "prod" }\n', encoding="utf-8")
    (repo / "svc" / "common-shared.tf").symlink_to("../common/shared.tf")
    (repo / "svc" / "main.tf").write_text(
        'resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }\n', encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")

    (repo / "svc" / "main.tf").write_text(
        '# comment only\nresource "aws_rds_cluster" "gap" { cluster_identifier = "c" }\n', encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "comment")
    head = _git(repo, "rev-parse", "HEAD")

    report = _run_cli(repo, base, head, "svc")
    assert report["decision"] == "SAFE TO MERGE"


def test_cause1_p08_unfollowed_tf_symlink_stays_review(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "svc").mkdir(parents=True)
    _git(repo, "init")
    (repo / "svc" / "escape.tf").symlink_to("/etc/hosts")
    (repo / "svc" / "main.tf").write_text('resource "aws_s3_bucket" "b" { bucket = "b" }\n', encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")

    (repo / "svc" / "main.tf").write_text('# comment\nresource "aws_s3_bucket" "b" { bucket = "b" }\n', encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "comment")
    head = _git(repo, "rev-parse", "HEAD")

    report = _run_cli(repo, base, head, "svc")
    assert report["decision"] == "REVIEW REQUIRED"


def test_cause1_p08_real_edit_beside_tf_symlink_stays_review(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "common").mkdir(parents=True)
    (repo / "svc").mkdir(parents=True)
    _git(repo, "init")
    (repo / "common" / "shared.tf").write_text('variable "env" { default = "prod" }\n', encoding="utf-8")
    (repo / "svc" / "common-shared.tf").symlink_to("../common/shared.tf")
    (repo / "svc" / "main.tf").write_text(
        'resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }\n', encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")

    (repo / "svc" / "main.tf").write_text(
        'resource "aws_rds_cluster" "gap" { cluster_identifier = "c"\n  skip_final_snapshot = true\n}\n',
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "dangerous")
    head = _git(repo, "rev-parse", "HEAD")

    report = _run_cli(repo, base, head, "svc")
    assert report["decision"] == "REVIEW REQUIRED"


# ---------------------------------------------------------------------------
# Cause 3: aws_kms_key / aws_iam_role description + scoped .description check
# ---------------------------------------------------------------------------


def test_cause3_kms_and_role_description_with_unrelated_description_ref_is_safe(tmp_path: Path):
    base = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_secretsmanager_secret" "other" {
      name        = "other"
      description = "other secret"
    }
    resource "aws_kms_key" "cmk" {
      description = "old cmk literal $${escaped}"
    }
    resource "aws_iam_role" "app" {
      name               = "app"
      description        = "old role literal %%{escaped}"
      assume_role_policy = jsonencode({
        Version = "2012-10-17"
        Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
      })
    }
    output "other_desc" { value = aws_secretsmanager_secret.other.description }
    '''
    after = base.replace("old cmk literal $${escaped}", "new cmk literal $${escaped}").replace(
        "old role literal %%{escaped}",
        "new role literal %%{escaped}",
    )
    diff = _compare_dirs(tmp_path, base, after)
    assert diff.decision == Decision.SAFE


def test_cause1_p08_tf_symlink_mutations_beside_gap_stay_review(tmp_path: Path):
    """Target text change, target file retarget, link added, and link removed must all stay REVIEW."""
    # 1. Link whose target text changes
    repo1 = tmp_path / "r1"
    (repo1 / "common").mkdir(parents=True)
    (repo1 / "svc").mkdir(parents=True)
    _git(repo1, "init")
    (repo1 / "common" / "shared.tf").write_text(
        'resource "aws_security_group" "s" { name = "s" }\n', encoding="utf-8"
    )
    (repo1 / "svc" / "common-shared.tf").symlink_to("../common/shared.tf")
    (repo1 / "svc" / "main.tf").write_text(
        'resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }\n', encoding="utf-8"
    )
    _git(repo1, "add", ".")
    _git(repo1, "commit", "-m", "base")
    b1 = _git(repo1, "rev-parse", "HEAD")
    (repo1 / "common" / "shared.tf").write_text(
        'resource "aws_security_group" "s" {\n  name = "s"\n  description = "changed"\n}\n', encoding="utf-8"
    )
    _git(repo1, "add", ".")
    _git(repo1, "commit", "-m", "edit-target-text")
    h1 = _git(repo1, "rev-parse", "HEAD")
    assert _run_cli(repo1, b1, h1, "svc")["decision"] == "REVIEW REQUIRED"

    # 2. Link whose target file changes
    repo2 = tmp_path / "r2"
    (repo2 / "common").mkdir(parents=True)
    (repo2 / "svc").mkdir(parents=True)
    _git(repo2, "init")
    (repo2 / "common" / "a.tf").write_text('resource "aws_security_group" "a" { name = "a" }\n', encoding="utf-8")
    (repo2 / "common" / "b.tf").write_text('resource "aws_security_group" "b" { name = "b" }\n', encoding="utf-8")
    (repo2 / "svc" / "common-shared.tf").symlink_to("../common/a.tf")
    (repo2 / "svc" / "main.tf").write_text(
        'resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }\n', encoding="utf-8"
    )
    _git(repo2, "add", ".")
    _git(repo2, "commit", "-m", "base")
    b2 = _git(repo2, "rev-parse", "HEAD")
    (repo2 / "svc" / "common-shared.tf").unlink()
    (repo2 / "svc" / "common-shared.tf").symlink_to("../common/b.tf")
    _git(repo2, "add", ".")
    _git(repo2, "commit", "-m", "retarget-link")
    h2 = _git(repo2, "rev-parse", "HEAD")
    assert _run_cli(repo2, b2, h2, "svc")["decision"] == "REVIEW REQUIRED"

    # 3. Link that starts to exist
    repo3 = tmp_path / "r3"
    (repo3 / "common").mkdir(parents=True)
    (repo3 / "svc").mkdir(parents=True)
    _git(repo3, "init")
    (repo3 / "common" / "extra.tf").write_text('resource "aws_security_group" "e" { name = "e" }\n', encoding="utf-8")
    (repo3 / "svc" / "main.tf").write_text(
        'resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }\n', encoding="utf-8"
    )
    _git(repo3, "add", ".")
    _git(repo3, "commit", "-m", "base")
    b3 = _git(repo3, "rev-parse", "HEAD")
    (repo3 / "svc" / "common-extra.tf").symlink_to("../common/extra.tf")
    _git(repo3, "add", ".")
    _git(repo3, "commit", "-m", "add-link")
    h3 = _git(repo3, "rev-parse", "HEAD")
    assert _run_cli(repo3, b3, h3, "svc")["decision"] == "REVIEW REQUIRED"

    # 4. Link that stops to exist
    (repo3 / "svc" / "common-extra.tf").unlink()
    _git(repo3, "add", "-A")
    _git(repo3, "commit", "-m", "remove-link")
    h4 = _git(repo3, "rev-parse", "HEAD")
    assert _run_cli(repo3, h3, h4, "svc")["decision"] == "REVIEW REQUIRED"


def test_cause3_dangerous_neighbor_data_same_type_description_stays_review(tmp_path: Path):
    base = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_kms_key" "cmk" { description = "old" }
    data "aws_kms_key" "by_alias" { key_id = "alias/prod" }
    output "k_desc" { value = data.aws_kms_key.by_alias.description }
    '''
    diff = _compare_dirs(tmp_path, base, base.replace('"old"', '"new"'))
    assert diff.decision == Decision.REVIEW


def test_cause3_dangerous_neighbor_description_read_stays_review(tmp_path: Path):
    base = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_kms_key" "cmk" { description = "old" }
    output "k_desc" { value = aws_kms_key.cmk.description }
    '''
    diff = _compare_dirs(tmp_path, base, base.replace('"old"', '"new"'))
    assert diff.decision == Decision.REVIEW


def test_cause3_dangerous_neighbor_sg_description_stays_review(tmp_path: Path):
    base = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_security_group" "sg" {
      name        = "sg"
      description = "old"
    }
    '''
    diff = _compare_dirs(tmp_path, base, base.replace('"old"', '"new"'))
    assert diff.decision == Decision.REVIEW


def test_cause3_dangerous_neighbor_description_new_resource_ref_stays_review(tmp_path: Path):
    base = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_s3_bucket" "b" { bucket = "b" }
    resource "aws_kms_key" "cmk" { description = "old" }
    '''
    after = base.replace('"old"', '"new ${aws_s3_bucket.b.id}"')
    diff = _compare_dirs(tmp_path, base, after)
    assert diff.decision == Decision.REVIEW


# ---------------------------------------------------------------------------
# Cause 6: aws_alb_target_group health_check (LB_ALIASES)
# ---------------------------------------------------------------------------


def test_cause6_alb_target_group_health_check_is_safe(tmp_path: Path):
    base = '''
    variable "node_port" { default = 8080 }
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_alb_target_group" "main" {
      name     = "tg"
      port     = 80
      protocol = "HTTP"
      vpc_id   = "vpc-123"
      health_check {
        port     = var.node_port
        interval = 30
        path     = "/"
      }
    }
    '''
    diff = _compare_dirs(tmp_path, base, base.replace("interval = 30", "interval = 20"))
    assert diff.decision == Decision.SAFE


def test_cause6_dangerous_neighbor_alb_target_group_port_stays_review(tmp_path: Path):
    base = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_alb_target_group" "main" {
      name     = "tg"
      port     = 80
      protocol = "HTTP"
      vpc_id   = "vpc-123"
    }
    '''
    diff = _compare_dirs(tmp_path, base, base.replace("port     = 80", "port     = 8080"))
    assert diff.decision == Decision.REVIEW


def test_cause6_dangerous_neighbor_alb_internal_stays_review(tmp_path: Path):
    base = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_alb" "main" {
      name     = "alb"
      internal = true
    }
    '''
    diff = _compare_dirs(tmp_path, base, base.replace("internal = true", "internal = false"))
    assert diff.decision == Decision.REVIEW


# ---------------------------------------------------------------------------
# Cause 7: moved block ignored in _reads + var.<setting> ignored in _mentions
# ---------------------------------------------------------------------------


def test_cause7_log_group_retention_with_moved_and_var_is_safe(tmp_path: Path):
    base = '''
    variable "retention_in_days" { default = 30 }
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_cloudwatch_log_group" "logs_exports" {
      name              = "/aws/rds/exports"
      retention_in_days = 3
    }
    resource "aws_cloudwatch_log_group" "other" {
      name              = "/aws/rds/other"
      retention_in_days = var.retention_in_days
    }
    moved {
      from = aws_cloudwatch_log_group.logs_exports[0]
      to   = aws_cloudwatch_log_group.logs_exports
    }
    '''
    diff = _compare_dirs(tmp_path, base, base.replace("retention_in_days = 3", "retention_in_days = 14"))
    assert diff.decision == Decision.SAFE


def test_cause7_dangerous_neighbor_moved_block_added_stays_review(tmp_path: Path):
    base = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_cloudwatch_log_group" "logs_exports" {
      name              = "/aws/rds/exports"
      retention_in_days = 3
    }
    '''
    after = base + '''
    moved {
      from = aws_cloudwatch_log_group.logs_exports[0]
      to   = aws_cloudwatch_log_group.logs_exports
    }
    '''
    diff = _compare_dirs(tmp_path, base, after)
    assert diff.decision == Decision.REVIEW


def test_cause7_dangerous_neighbor_retention_read_or_kms_removed_stays_review(tmp_path: Path):
    base = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_cloudwatch_log_group" "logs_exports" {
      name              = "/aws/rds/exports"
      retention_in_days = 3
      kms_key_id        = "arn:aws:kms:us-east-1:111122223333:key/abc"
    }
    moved {
      from = aws_cloudwatch_log_group.logs_exports[0]
      to   = aws_cloudwatch_log_group.logs_exports
    }
    '''
    # Neighbor 1: removing kms_key_id beside moved block stays REVIEW
    diff1 = _compare_dirs(
        tmp_path / "n1",
        base,
        base.replace('kms_key_id        = "arn:aws:kms:us-east-1:111122223333:key/abc"', ""),
    )
    assert diff1.decision == Decision.REVIEW

    # Neighbor 2: reading logs_exports.retention_in_days stays REVIEW
    with_reader = base + '\noutput "ret" { value = aws_cloudwatch_log_group.logs_exports.retention_in_days }\n'
    diff2 = _compare_dirs(
        tmp_path / "n2",
        with_reader,
        with_reader.replace("retention_in_days = 3", "retention_in_days = 14"),
    )
    assert diff2.decision == Decision.REVIEW


# ---------------------------------------------------------------------------
# Fail-closed review fixes: nested-brace / provider:: descriptions & type aliases
# ---------------------------------------------------------------------------


def test_cause3_dangerous_neighbor_description_quoted_brace_stays_review(tmp_path: Path):
    base = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_kms_key" "cmk" {
      description = "${replace(aws_rds_cluster.gap.cluster_identifier, "}", aws_rds_cluster.gap.id)}"
    }
    '''
    after = base.replace("aws_rds_cluster.gap.id", "aws_rds_cluster.gap.arn")
    diff = _compare_dirs(tmp_path, base, after)
    assert diff.decision == Decision.REVIEW


def test_cause3_dangerous_neighbor_description_any_interpolation_stays_review(tmp_path: Path):
    base = '''
    variable "env" { default = "prod" }
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_kms_key" "cmk" {
      description = "old cmk for ${var.env}"
    }
    '''
    after = base.replace("old cmk for ${var.env}", "new cmk for ${var.env}")
    diff = _compare_dirs(tmp_path, base, after)
    assert diff.decision == Decision.REVIEW


def test_cause3_dangerous_neighbor_description_nested_braces_stays_review(tmp_path: Path):
    base = '''
    resource "aws_api_gateway_rest_api" "gap" { name = "api" }
    resource "aws_kms_key" "cmk" {
      description = "old"
    }
    '''
    after = base.replace(
        'description = "old"',
        'description = "${jsonencode({ x = aws_api_gateway_rest_api.gap.id })}"',
    )
    diff = _compare_dirs(tmp_path, base, after)
    assert diff.decision == Decision.REVIEW


def test_cause3_dangerous_neighbor_description_provider_function_stays_review(tmp_path: Path):
    base = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_kms_key" "cmk" {
      description = "old"
    }
    '''
    after = base.replace(
        'description = "old"',
        'description = "${provider::aws::arn_parse("arn:aws:s3:::b").resource}"',
    )
    diff = _compare_dirs(tmp_path, base, after)
    assert diff.decision == Decision.REVIEW


def test_cause3_dangerous_neighbor_description_template_directive_stays_review(tmp_path: Path):
    base = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_kms_key" "cmk" {
      description = "old"
    }
    '''
    after = base.replace(
        'description = "old"',
        'description = "%{ if true }prod%{ endif }"',
    )
    diff = _compare_dirs(tmp_path, base, after)
    assert diff.decision == Decision.REVIEW


def test_cause6_dangerous_neighbor_data_lb_alb_alias_stays_review(tmp_path: Path):
    # aws_alb_target_group changed, read through data.aws_lb_target_group
    base1 = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_alb_target_group" "main" {
      name     = "tg"
      port     = 80
      protocol = "HTTP"
      vpc_id   = "vpc-123"
      health_check { interval = 30 }
    }
    data "aws_lb_target_group" "lookup" { name = "tg" }
    output "hc" { value = data.aws_lb_target_group.lookup.health_check }
    '''
    diff1 = _compare_dirs(tmp_path / "alb_to_lb", base1, base1.replace("interval = 30", "interval = 20"))
    assert diff1.decision == Decision.REVIEW

    # aws_lb_target_group changed, read through data.aws_alb_target_group
    base2 = base1.replace('resource "aws_alb_target_group"', 'resource "aws_lb_target_group"').replace(
        'data "aws_lb_target_group"', 'data "aws_alb_target_group"'
    ).replace("data.aws_lb_target_group.lookup", "data.aws_alb_target_group.lookup")
    diff2 = _compare_dirs(tmp_path / "lb_to_alb", base2, base2.replace("interval = 30", "interval = 20"))
    assert diff2.decision == Decision.REVIEW

    # aws_alb changed, read through data.aws_lb
    base3 = '''
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_alb" "main" {
      name         = "alb"
      idle_timeout = 60
    }
    data "aws_lb" "lookup" { name = "alb" }
    output "t" { value = data.aws_lb.lookup.idle_timeout }
    '''
    diff3 = _compare_dirs(tmp_path / "alb_idle", base3, base3.replace("idle_timeout = 60", "idle_timeout = 120"))
    assert diff3.decision == Decision.REVIEW


# ---------------------------------------------------------------------------
# Disconnected-gap inheritance (feat/unrelated-gaps-2 Item 1)
# ---------------------------------------------------------------------------


def _compare_dirs_same_files(tmp_path: Path, before_tf: str, after_tf: str, *, same_files: bool = True):
    before_dir = tmp_path / "before"
    after_dir = tmp_path / "after"
    before_dir.mkdir(parents=True)
    after_dir.mkdir(parents=True)
    (before_dir / "main.tf").write_text(before_tf, encoding="utf-8")
    (after_dir / "main.tf").write_text(after_tf, encoding="utf-8")
    before_res = analyze(build_graph(parse_directory(before_dir)), "before")
    after_res = analyze(build_graph(parse_directory(after_dir)), "after")
    diff = compare(before_res, after_res, same_files=same_files)
    return diff, decide(diff)


def test_disconnected_new_resource_beside_live_module_is_safe(tmp_path: Path):
    base = '''
    variable "env" { default = "prod" }
    module "ext" {
      source = "git::https://example.com/mod.git?ref=main"
      env    = var.env
    }
    '''
    after = base + '''
    resource "aws_cloudwatch_log_group" "sidecar" {
      name              = "/app/${var.env}/sidecar"
      retention_in_days = 14
    }
    '''
    _, decision = _compare_dirs_same_files(tmp_path, base, after, same_files=True)
    assert decision.decision == Decision.SAFE


def test_disconnected_new_resource_beside_everything_local_is_safe(tmp_path: Path):
    base = '''
    variable "k" { default = "a" }
    locals {
      m = { a = "x" }
      dyn = local[var.k]
    }
    resource "aws_rds_cluster" "gap" {
      cluster_identifier = local.dyn
    }
    '''
    after = base + '''
    resource "aws_sqs_queue" "dlq" {
      name = "audit-dlq"
    }
    '''
    _, decision = _compare_dirs_same_files(tmp_path, base, after, same_files=True)
    assert decision.decision == Decision.SAFE


def test_disconnected_unused_variable_beside_live_module_is_safe(tmp_path: Path):
    base = '''
    module "ext" {
      source = "git::https://example.com/mod.git?ref=main"
    }
    '''
    after = base + '\nvariable "cluster_owner" { default = "platform" }\n'
    _, decision = _compare_dirs_same_files(tmp_path, base, after, same_files=True)
    assert decision.decision == Decision.SAFE


def test_disconnected_dangerous_neighbor_depends_on_chain_to_module_stays_review(tmp_path: Path):
    # Mirrors P15-H1: aws_kms_key -> aws_eks_cluster -> time_sleep -> module.ng
    base = '''
    resource "aws_kms_key" "eks" { description = "old" }
    resource "aws_eks_cluster" "this" {
      name     = "c"
      role_arn = "arn:aws:iam::111122223333:role/eks"
      encryption_config {
        provider { key_arn = aws_kms_key.eks.arn }
        resources = ["secrets"]
      }
    }
    resource "time_sleep" "wait" { depends_on = [aws_eks_cluster.this] }
    module "ng" {
      source     = "git::https://example.com/ng.git?ref=main"
      depends_on = [time_sleep.wait]
    }
    '''
    _, decision = _compare_dirs_same_files(tmp_path, base, base.replace('"old"', '"new"'), same_files=True)
    assert decision.decision == Decision.REVIEW


def test_disconnected_dangerous_neighbor_var_into_module_stays_review(tmp_path: Path):
    base = '''
    variable "env" { default = "prod" }
    module "ext" {
      source = "git::https://example.com/mod.git?ref=main"
      env    = var.env
    }
    '''
    _, decision = _compare_dirs_same_files(tmp_path, base, base.replace('"prod"', '"staging"'), same_files=True)
    assert decision.decision == Decision.REVIEW


def test_a_new_log_group_after_a_module(tmp_path: Path):
    """The module gets nothing from it, so it answers the same with and without the change."""
    base = '''
    module "ext" {
      source = "git::https://example.com/mod.git?ref=main"
    }
    '''
    after = base + '''
    resource "aws_cloudwatch_log_group" "sidecar" {
      name       = "/app/sidecar"
      depends_on = [module.ext]
    }
    '''
    _, decision = _compare_dirs_same_files(tmp_path, base, after, same_files=True)
    assert decision.decision == Decision.SAFE


def test_disconnected_dangerous_neighbor_var_into_provider_stays_review(tmp_path: Path):
    base = '''
    variable "region" { default = "us-east-1" }
    provider "aws" { region = var.region }
    module "ext" {
      source = "git::https://example.com/mod.git?ref=main"
    }
    '''
    _, decision = _compare_dirs_same_files(tmp_path, base, base.replace('"us-east-1"', '"eu-west-1"'), same_files=True)
    assert decision.decision == Decision.REVIEW


def test_a_harmless_edit_beside_a_module_on_a_branch(tmp_path: Path):
    base = '''
    module "ext" {
      source = "git::https://example.com/mod.git?ref=main"
    }
    resource "aws_kms_key" "cmk" { description = "old" }
    output "k" { value = aws_kms_key.cmk.arn }
    '''
    _, decision = _compare_dirs_same_files(tmp_path, base, base.replace('"old"', '"new"'), same_files=True)
    assert decision.decision == Decision.SAFE


def test_disconnected_dangerous_neighbor_var_beside_everything_local_stays_review(tmp_path: Path):
    base = '''
    variable "k" { default = "a" }
    locals {
      dyn = local[var.k]
    }
    resource "aws_rds_cluster" "gap" {
      cluster_identifier = local.dyn
    }
    '''
    after = base + '\nvariable "extra" { default = "x" }\n'
    _, decision = _compare_dirs_same_files(tmp_path, base, after, same_files=True)
    assert decision.decision == Decision.REVIEW


# ---------------------------------------------------------------------------
# Root variable defaults into local modules (feat/unrelated-gaps-2 Item 2)
# ---------------------------------------------------------------------------


def _write_local_mod_repo(root: Path, root_tf: str, mod_tf: str, tfvars: str | None = None) -> None:
    root.mkdir(parents=True)
    (root / "modules" / "svc").mkdir(parents=True)
    (root / "main.tf").write_text(root_tf, encoding="utf-8")
    (root / "modules" / "svc" / "main.tf").write_text(mod_tf, encoding="utf-8")
    if tfvars is not None:
        (root / "terraform.tfvars").write_text(tfvars, encoding="utf-8")


def test_root_var_defaults_into_local_module_are_safe_with_unseen_note(tmp_path: Path):
    mod_tf = '''
    variable "backup_retention_period" { type = number }
    variable "desired_count" { type = number }
    variable "task_memory" { type = string }
    resource "aws_db_instance" "db" {
      identifier              = "prod"
      engine                  = "postgres"
      instance_class          = "db.t3.micro"
      backup_retention_period = var.backup_retention_period
    }
    resource "aws_ecs_task_definition" "app" {
      family = "app"
      memory = var.task_memory
    }
    resource "aws_ecs_service" "app" {
      name          = "app"
      desired_count = var.desired_count
    }
    '''
    root_before = '''
    variable "backup_retention_period" {
      type    = number
      default = 30
    }
    variable "desired_count" {
      type    = number
      default = 3
    }
    variable "task_memory" {
      type    = string
      default = "1024"
    }
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    module "svc" {
      source                  = "./modules/svc"
      backup_retention_period = var.backup_retention_period
      desired_count           = var.desired_count
      task_memory             = var.task_memory
    }
    '''
    root_after = (
        root_before
        .replace("default = 30", "default = 35")
        .replace("default = 3\n", "default = 4\n")
        .replace('default = "1024"', 'default = "2048"')
    )
    tfvars = 'backup_retention_period = 30\ndesired_count = 3\n'
    _write_local_mod_repo(tmp_path / "before", root_before, mod_tf, tfvars)
    _write_local_mod_repo(tmp_path / "after", root_after, mod_tf, tfvars)
    before_res = analyze(build_graph(parse_directory(tmp_path / "before")), "before")
    after_res = analyze(build_graph(parse_directory(tmp_path / "after")), "after")
    diff = compare(before_res, after_res, same_files=True)
    decision = decide(diff)
    assert decision.decision == Decision.SAFE
    notes = [d.message for d in diff.after.diagnostics if d.code == "VARIABLE_VALUES_TAKEN_AS_UNCHANGED"]
    assert any("-var" in m and ".tfvars" in m for m in notes)


def test_root_var_defaults_dangerous_neighbors_stay_review_or_block(tmp_path: Path):
    mod_tf = '''
    variable "backup_retention_period" { type = number }
    variable "desired_count" { type = number }
    variable "publicly_accessible" { type = bool }
    resource "aws_db_instance" "db" {
      identifier              = "prod"
      engine                  = "postgres"
      instance_class          = "db.t3.micro"
      backup_retention_period = var.backup_retention_period
      publicly_accessible     = var.publicly_accessible
    }
    resource "aws_ecs_service" "app" {
      name          = "app"
      desired_count = var.desired_count
    }
    '''
    root_before = '''
    variable "backup_retention_period" { default = 30 }
    variable "desired_count" { default = 3 }
    variable "publicly_accessible" { default = false }
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    module "svc" {
      source                  = "./modules/svc"
      backup_retention_period = var.backup_retention_period
      desired_count           = var.desired_count
      publicly_accessible     = var.publicly_accessible
    }
    '''
    tfvars = 'backup_retention_period = 30\ndesired_count = 3\n'

    # Neighbor 1: backup_retention_period decreased 30 -> 7
    _write_local_mod_repo(tmp_path / "n1_b", root_before, mod_tf, tfvars)
    _write_local_mod_repo(tmp_path / "n1_a", root_before.replace("default = 30", "default = 7"), mod_tf, tfvars)
    d1 = decide(compare(
        analyze(build_graph(parse_directory(tmp_path / "n1_b")), "b"),
        analyze(build_graph(parse_directory(tmp_path / "n1_a")), "a"),
        same_files=True,
    ))
    assert d1.decision == Decision.REVIEW

    # Neighbor 2: terraform.tfvars changed backup_retention_period 30 -> 0 while default went 30 -> 35
    _write_local_mod_repo(tmp_path / "n2_b", root_before, mod_tf, tfvars)
    _write_local_mod_repo(
        tmp_path / "n2_a",
        root_before.replace("default = 30", "default = 35"),
        mod_tf,
        tfvars.replace("backup_retention_period = 30", "backup_retention_period = 0"),
    )
    d2 = decide(compare(
        analyze(build_graph(parse_directory(tmp_path / "n2_b")), "b"),
        analyze(build_graph(parse_directory(tmp_path / "n2_a")), "a"),
        same_files=True,
    ))
    assert d2.decision == Decision.REVIEW

    # Neighbor 3: desired_count lowered to 0
    _write_local_mod_repo(tmp_path / "n3_b", root_before, mod_tf, tfvars)
    _write_local_mod_repo(tmp_path / "n3_a", root_before.replace("default = 3", "default = 0"), mod_tf, tfvars)
    d3 = decide(compare(
        analyze(build_graph(parse_directory(tmp_path / "n3_b")), "b"),
        analyze(build_graph(parse_directory(tmp_path / "n3_a")), "a"),
        same_files=True,
    ))
    assert d3.decision == Decision.REVIEW

    # Neighbor 4: publicly_accessible flipped false -> true
    _write_local_mod_repo(tmp_path / "n4_b", root_before, mod_tf, tfvars)
    _write_local_mod_repo(tmp_path / "n4_a", root_before.replace("default = false", "default = true"), mod_tf, tfvars)
    d4 = decide(compare(
        analyze(build_graph(parse_directory(tmp_path / "n4_b")), "b"),
        analyze(build_graph(parse_directory(tmp_path / "n4_a")), "a"),
        same_files=True,
    ))
    assert d4.decision != Decision.SAFE


def test_default_requires_same_var_on_both_sides_direct(tmp_path: Path):
    """Default may stand in only when the exact same var.<name> is on both sides."""
    base = '''
    variable "days_a" {
      type    = number
      default = 7
    }
    variable "days_b" {
      type    = number
      default = 14
    }
    variable "count_a" {
      type    = number
      default = 2
    }
    variable "count_b" {
      type    = number
      default = 3
    }
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_db_instance" "db" {
      identifier              = "prod"
      engine                  = "postgres"
      instance_class          = "db.t3.micro"
      backup_retention_period = 7
    }
    resource "aws_cloudwatch_log_group" "lg" {
      name              = "/app/logs"
      retention_in_days = 7
    }
    resource "aws_ecs_service" "svc" {
      name          = "web"
      desired_count = 2
    }
    '''
    # 1. literal -> var (default 14 > 7, but -var/TF_VAR_/.tfvars may set 0)
    assert _compare_dirs(
        tmp_path / "bk_lit_var", base, base.replace("backup_retention_period = 7", "backup_retention_period = var.days_b")
    ).decision == Decision.REVIEW
    assert _compare_dirs(
        tmp_path / "lg_lit_var", base, base.replace("retention_in_days = 7", "retention_in_days = var.days_b")
    ).decision == Decision.REVIEW
    assert _compare_dirs(
        tmp_path / "cnt_lit_var", base, base.replace("desired_count = 2", "desired_count = var.count_b")
    ).decision == Decision.REVIEW

    # 2. var.a -> var.b
    base_va = (
        base.replace("backup_retention_period = 7", "backup_retention_period = var.days_a")
        .replace("retention_in_days = 7", "retention_in_days = var.days_a")
        .replace("desired_count = 2", "desired_count = var.count_a")
    )
    assert _compare_dirs(
        tmp_path / "bk_va_vb", base_va, base_va.replace("backup_retention_period = var.days_a", "backup_retention_period = var.days_b")
    ).decision == Decision.REVIEW
    assert _compare_dirs(
        tmp_path / "lg_va_vb", base_va, base_va.replace("retention_in_days = var.days_a", "retention_in_days = var.days_b")
    ).decision == Decision.REVIEW
    assert _compare_dirs(
        tmp_path / "cnt_va_vb", base_va, base_va.replace("desired_count = var.count_a", "desired_count = var.count_b")
    ).decision == Decision.REVIEW

    # 3. var -> literal
    assert _compare_dirs(
        tmp_path / "bk_var_lit", base_va, base_va.replace("backup_retention_period = var.days_a", "backup_retention_period = 14")
    ).decision == Decision.REVIEW
    assert _compare_dirs(
        tmp_path / "lg_var_lit", base_va, base_va.replace("retention_in_days = var.days_a", "retention_in_days = 30")
    ).decision == Decision.REVIEW
    assert _compare_dirs(
        tmp_path / "cnt_var_lit", base_va, base_va.replace("desired_count = var.count_a", "desired_count = 3")
    ).decision == Decision.REVIEW

    # 4. Through a local wrapping a variable
    base_loc = '''
    variable "days_a" {
      type    = number
      default = 7
    }
    locals {
      bk_days = var.days_a
    }
    resource "aws_db_instance" "db" {
      identifier              = "prod"
      engine                  = "postgres"
      instance_class          = "db.t3.micro"
      backup_retention_period = local.bk_days
    }
    '''
    assert _compare_dirs(
        tmp_path / "loc_var", base_loc, base_loc.replace("default = 7", "default = 14")
    ).decision == Decision.REVIEW

    # 5. Clean repo, exact same var.<name> on both sides -> SAFE with UNSEEN_VALUES note
    clean_base = '''
    variable "days_a" {
      type    = number
      default = 7
    }
    resource "aws_db_instance" "db" {
      identifier              = "prod"
      engine                  = "postgres"
      instance_class          = "db.t3.micro"
      backup_retention_period = var.days_a
    }
    '''
    b_dir, a_dir = tmp_path / "clean_b", tmp_path / "clean_a"
    b_dir.mkdir()
    a_dir.mkdir()
    (b_dir / "main.tf").write_text(clean_base, encoding="utf-8")
    (a_dir / "main.tf").write_text(clean_base.replace("default = 7", "default = 14"), encoding="utf-8")
    gdiff = compare(
        analyze(build_graph(parse_directory(b_dir)), "b"),
        analyze(build_graph(parse_directory(a_dir)), "a"),
        same_files=True,
    )
    assert decide(gdiff).decision == Decision.SAFE
    assert any(
        d.code == "VARIABLE_VALUES_TAKEN_AS_UNCHANGED" and "var.days_a" in d.message
        for d in gdiff.after.diagnostics
    )


def test_default_requires_same_var_on_both_sides_through_local_module(tmp_path: Path):
    """literal -> var, var.a -> var.b, and var -> literal through a local module must all stay REVIEW."""
    mod_tf = '''
    variable "backup_retention_period" { type = number }
    variable "log_retention" { type = number }
    variable "desired_count" { type = number }
    resource "aws_rds_cluster" "gap" { cluster_identifier = "c" }
    resource "aws_db_instance" "db" {
      identifier              = "prod"
      engine                  = "postgres"
      instance_class          = "db.t3.micro"
      backup_retention_period = var.backup_retention_period
    }
    resource "aws_cloudwatch_log_group" "lg" {
      name              = "/app/logs"
      retention_in_days = var.log_retention
    }
    resource "aws_ecs_service" "svc" {
      name          = "web"
      desired_count = var.desired_count
    }
    '''
    root_lit = '''
    variable "days_a" {
      type    = number
      default = 7
    }
    variable "days_b" {
      type    = number
      default = 14
    }
    variable "count_a" {
      type    = number
      default = 2
    }
    variable "count_b" {
      type    = number
      default = 3
    }
    module "svc" {
      source                  = "./modules/svc"
      backup_retention_period = 7
      log_retention           = 7
      desired_count           = 2
    }
    '''
    root_va = (
        root_lit.replace("backup_retention_period = 7", "backup_retention_period = var.days_a")
        .replace("log_retention           = 7", "log_retention           = var.days_a")
        .replace("desired_count           = 2", "desired_count           = var.count_a")
    )
    cases = [
        ("mod_lit_to_var_bk", root_lit, root_lit.replace("backup_retention_period = 7", "backup_retention_period = var.days_b")),
        ("mod_lit_to_var_lg", root_lit, root_lit.replace("log_retention           = 7", "log_retention           = var.days_b")),
        ("mod_lit_to_var_cnt", root_lit, root_lit.replace("desired_count           = 2", "desired_count           = var.count_b")),
        ("mod_va_to_vb_bk", root_va, root_va.replace("backup_retention_period = var.days_a", "backup_retention_period = var.days_b")),
        ("mod_va_to_vb_lg", root_va, root_va.replace("log_retention           = var.days_a", "log_retention           = var.days_b")),
        ("mod_va_to_vb_cnt", root_va, root_va.replace("desired_count           = var.count_a", "desired_count           = var.count_b")),
        ("mod_var_to_lit_bk", root_va, root_va.replace("backup_retention_period = var.days_a", "backup_retention_period = 14")),
        ("mod_var_to_lit_lg", root_va, root_va.replace("log_retention           = var.days_a", "log_retention           = 30")),
        ("mod_var_to_lit_cnt", root_va, root_va.replace("desired_count           = var.count_a", "desired_count           = 3")),
    ]
    for name, before_tf, after_tf in cases:
        _write_local_mod_repo(tmp_path / f"{name}_b", before_tf, mod_tf)
        _write_local_mod_repo(tmp_path / f"{name}_a", after_tf, mod_tf)
        d = decide(compare(
            analyze(build_graph(parse_directory(tmp_path / f"{name}_b")), "b"),
            analyze(build_graph(parse_directory(tmp_path / f"{name}_a")), "a"),
            same_files=True,
        ))
        assert d.decision == Decision.REVIEW, f"{name} unexpectedly returned {d.decision}"





def test_each_default_that_counts_is_named_also_when_one_name_starts_with_the_other(tmp_path: Path):
    before = '''
    variable "days_long" { default = 7 }
    variable "days" { default = 7 }
    resource "aws_cloudwatch_log_group" "a" { retention_in_days = var.days_long }
    resource "aws_cloudwatch_log_group" "b" { retention_in_days = var.days }
    resource "aws_cloudwatch_log_group" "old" { name = "old" }
    '''
    after = before.replace("default = 7", "default = 14").replace(
        'resource "aws_cloudwatch_log_group" "old" { name = "old" }', "")
    diff, _ = _compare_dirs_same_files(tmp_path, before, after)
    named = {d.resource for d in diff.after.diagnostics if d.code == "VALUES_NOT_SEEN" or "default of" in d.message}
    assert named == {"var.days_long", "var.days"}
