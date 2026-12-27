"""Operational edits beside existing coverage gaps must leave access and protection alone."""

import pytest

from blastradius.security.decision import Decision, decide
from tests.test_places import OLD, diff_of

QUEUE = 'resource "aws_batch_job_queue" "jobs" {\n  name = "jobs"\n%s}\n'
LIMIT = '''  job_state_time_limit_action {
    state = "RUNNABLE"
    reason = "MISCONFIGURATION:JOB_RESOURCE_REQUIREMENT"
    action = "CANCEL"
    max_time_seconds = 600
  }
'''
SECOND = LIMIT.replace("JOB_RESOURCE_REQUIREMENT", "COMPUTE_ENVIRONMENT_MAX_RESOURCE")
POOL = '''resource "aws_batch_compute_environment" "pool" {
  type = "MANAGED"
  compute_resources {
    type = "EC2"
    security_group_ids = ["sg-1"]
    instance_role = "profile"
    desired_vcpus = 4
  }
}
'''
CLUSTER = 'resource "aws_rds_cluster" "db" {\n  cluster_identifier = "db"\n%s}\n'


def check(tmp_path, before, after, expected):
    result = decide(diff_of(tmp_path, OLD + before, OLD + after))
    assert result.decision is expected, result.headline


def test_cancel_unschedulable_jobs(tmp_path):
    check(tmp_path, QUEUE % "", QUEUE % (LIMIT + SECOND), Decision.SAFE)
    check(tmp_path, QUEUE % LIMIT, QUEUE % LIMIT.replace("600", "1200"), Decision.SAFE)


@pytest.mark.parametrize("bad", [
    LIMIT.replace("CANCEL", "OTHER"), LIMIT.replace("RUNNABLE", "RUNNING"),
    LIMIT.replace("JOB_RESOURCE_REQUIREMENT", "OTHER"), LIMIT.replace("600", "var.limit"),
    LIMIT.replace("600", "0"), LIMIT.replace("600", "true"), LIMIT.replace("600", "600\n    extra = 1"),
    LIMIT + LIMIT, LIMIT.replace('    action = "CANCEL"\n', ""),
])
def test_unknown_limit_on_either_side(tmp_path, bad):
    check(tmp_path, QUEUE % bad, QUEUE % LIMIT, Decision.REVIEW)
    check(tmp_path, QUEUE % LIMIT, QUEUE % bad, Decision.REVIEW)


def test_only_positive_batch_capacity(tmp_path):
    check(tmp_path, POOL, POOL.replace("= 4", "= 8"), Decision.SAFE)


@pytest.mark.parametrize("bad", [
    POOL.replace("= 4", "= 0"), POOL.replace("= 4", "= var.size"),
    POOL.replace("    desired_vcpus = 4\n", ""), POOL.replace("= 4", "= true"),
    POOL.replace("sg-1", "sg-2"), POOL.replace("profile", "another"),
    POOL.replace("= 4", '= 6\n    subnets = ["other"]'),
])
def test_other_pool_changes(tmp_path, bad):
    larger = POOL.replace("= 4", "= 8")
    check(tmp_path, bad, larger, Decision.REVIEW)
    check(tmp_path, larger, bad, Decision.REVIEW)


def test_role_behind_capacity_change(tmp_path):
    pool = POOL.replace('"profile"', 'var.profile')
    before = 'variable "profile" { default = "one" }\n' + pool
    check(tmp_path, before, before.replace("one", "two").replace("= 4", "= 8"), Decision.REVIEW)


def test_explicit_final_snapshot(tmp_path):
    check(tmp_path, CLUSTER % "", CLUSTER % "  skip_final_snapshot = false\n", Decision.SAFE)
    for value in ("true", "var.skip"):
        check(tmp_path, CLUSTER % "", CLUSTER % f"  skip_final_snapshot = {value}\n", Decision.REVIEW)


@pytest.mark.parametrize("reader", [
    'output "capacity" { value = aws_batch_compute_environment.pool.compute_resources }',
    'locals { capacity = aws_batch_compute_environment.pool.compute_resources[0].desired_vcpus }',
    'module "other" {\n source = "./missing"\n pool = aws_batch_compute_environment.pool\n}',
])
def test_pool_reader(tmp_path, reader):
    check(tmp_path, POOL + reader, POOL.replace("= 4", "= 8") + reader, Decision.REVIEW)


def test_queue_reader(tmp_path):
    reader = 'output "limits" { value = aws_batch_job_queue.jobs.job_state_time_limit_action }'
    check(tmp_path, QUEUE % "" + reader, QUEUE % LIMIT + reader, Decision.REVIEW)


def test_snapshot_reader(tmp_path):
    reader = 'locals { skip = aws_rds_cluster.db.skip_final_snapshot }'
    check(tmp_path, CLUSTER % "" + reader, CLUSTER % "  skip_final_snapshot = false\n" + reader, Decision.REVIEW)


@pytest.mark.parametrize("before, after", [
    ('resource "aws_autoscaling_group" "a" { desired_capacity = 3 }',
     'variable "n" { default = "3" }\nresource "aws_autoscaling_group" "a" { desired_capacity = var.n }'),
    ('output "key" {\n value = "id"\n sensitive = true\n}',
     'output "key" {\n value = "id"\n sensitive = false\n}'),
    ('resource "aws_cloudwatch_metric_alarm" "a" { ok_actions = [var.first] }',
     'resource "aws_cloudwatch_metric_alarm" "a" { ok_actions = [var.second] }'),
    ('module "worker" {\n source = "./missing"\n timeout_seconds = 30\n}',
     'module "worker" {\n source = "./missing"\n timeout_seconds = 60\n}'),
    (QUEUE % '  compute_environment_order { compute_environment = aws_batch_compute_environment.one.arn }\n',
     QUEUE % '  compute_environment_order { compute_environment = aws_batch_compute_environment.two.arn }\n'),
    (CLUSTER % "  skip_final_snapshot = false\n", CLUSTER % "  skip_final_snapshot = true\n"),
], ids=["overridable-count", "exposed-output", "receiver", "unread-module", "different-pool", "skip-snapshot"])
def test_keep_review(tmp_path, before, after):
    check(tmp_path, before, after, Decision.REVIEW)
