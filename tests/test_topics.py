"""What a place to look at is about."""

import pytest

from blastradius.graph.topics import (
    AWS, DATA, FILES, MODULE, NETWORK, ORDER, OUTSIDE, PERMISSIONS, RUNS, SETUP, topic_of,
)
from blastradius.parser.blocks import Block


def block(kind, type_, body=None):
    return Block("x", kind, type_, "main.tf", "f", frozenset(), False, False, body=body or {})


@pytest.mark.parametrize("type_, settings, topic", [
    ("aws_iam_role", (), PERMISSIONS), ("aws_iam_policy_document", (), PERMISSIONS), ("aws_s3_bucket_policy", (), PERMISSIONS),
    ("aws_s3_bucket_acl", (), PERMISSIONS), ("aws_s3_bucket_public_access_block", (), PERMISSIONS),
    ("aws_lambda_permission", (), PERMISSIONS), ("aws_kms_grant", (), PERMISSIONS), ("aws_sqs_queue_policy", (), PERMISSIONS),
    ("aws_ecr_repository_policy", (), PERMISSIONS), ("aws_ecr_lifecycle_policy", (), DATA),
    # Named like a policy or a list of rights, but about something else.
    ("aws_autoscaling_policy", (), RUNS), ("aws_appautoscaling_policy", (), RUNS), ("aws_cloudfront_cache_policy", (), NETWORK),
    ("aws_wafv2_web_acl", (), NETWORK), ("aws_network_acl", (), NETWORK),
    ("aws_security_group", (), NETWORK), ("aws_vpc_security_group_ingress_rule", (), NETWORK), ("aws_lb_listener", (), NETWORK),
    ("aws_alb", (), NETWORK), ("aws_route", (), NETWORK), ("aws_route53_record", (), NETWORK), ("aws_eip", (), NETWORK),
    ("aws_s3_bucket", (), DATA), ("aws_db_instance", (), DATA), ("aws_dynamodb_table", (), DATA),
    ("aws_secretsmanager_secret", (), DATA), ("aws_secretsmanager_secret_policy", (), PERMISSIONS),
    ("aws_instance", (), RUNS), ("aws_lambda_function", (), RUNS), ("aws_ecs_task_definition", (), RUNS), ("aws_batch_job_queue", (), RUNS),
    ("aws_budgets_budget", (), AWS),
    # The setting says more than the type.
    ("aws_lambda_function", ("memory_size", "role"), PERMISSIONS), ("aws_lambda_function", ("vpc_config",), NETWORK),
    ("aws_instance", ("iam_instance_profile",), PERMISSIONS), ("aws_instance", ("vpc_security_group_ids",), NETWORK),
    ("aws_db_instance", ("publicly_accessible",), NETWORK), ("aws_s3_bucket", ("policy",), PERMISSIONS),
    ("aws_iam_role", ("subnet_ids",), PERMISSIONS),
])
def test_the_topic_of_a_resource(type_, settings, topic):
    assert topic_of(block("resource", type_), settings, "") == topic


@pytest.mark.parametrize("source, topic", [
    ('"terraform-aws-modules/eks/aws"', MODULE), ('"github.com/a/b"', MODULE), ('"./net"', SETUP), ('"../net"', SETUP),
    ("${var.source}", MODULE), (None, MODULE),
])
def test_the_topic_of_a_module(source, topic):
    assert topic_of(block("module", "module", {"source": source}), (), "") == topic


def test_the_topic_of_the_rest():
    assert topic_of(block("resource", "fastly_service_vcl"), ("policy",), "fastly") == OUTSIDE
    assert topic_of(block("resource", "null_resource"), (), "") == topic_of(block("data", "external"), (), "") == RUNS
    assert topic_of(block("variable", "variable"), (), "") == topic_of(block("resource", "random_id"), (), "") == SETUP
    assert topic_of(block("other", "module_files"), (), "") == FILES
    assert ORDER[0] == PERMISSIONS and ORDER[-1] == OUTSIDE
