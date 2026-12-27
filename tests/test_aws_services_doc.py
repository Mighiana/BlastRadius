"""Default gate decisions for the public changes in docs/aws-services.md."""

import pytest

from blastradius.security.decision import Decision, decide
from tests.conftest import ROOT, SAFE_DIR, VULNERABLE_DIR
from tests.test_direct_exposure import PRIVATE, PUBLIC, _database, _entry, _hcl_diff, _plan_diff
from tests.test_key_topic_policy import policy


def resource(kind, body):
    return f'resource "aws_{kind}" "x" {{\n  {body}\n}}\n'


def change(kind, body, private, public):
    return tuple(resource(kind, body.replace("@", value)) for value in (private, public))


def policy_change(kind, action, link="", *, unresolved=False):
    owner = resource(kind, 'name = "example"') if link else ""
    target = kind + "_policy" if link else kind
    grant = "var.document" if unresolved else policy('"*"', f'"{action}"')
    return owner or resource(kind, ""), owner + resource(target, link + "policy = " + grant)


safe = (SAFE_DIR / "main.tf").read_text(encoding="utf-8")
opened = (VULNERABLE_DIR / "main.tf").read_text(encoding="utf-8")
bucket = resource("s3_bucket", 'bucket = "customer-data"\n  tags = { Sensitive = "true" }')
paths = {
    "Security groups": (safe, opened, "aws_security_group.web"),
    "EC2": (opened.replace("[aws_security_group.web.id]", "[]"), opened, "aws_instance.web_server"),
    "IAM": (
        opened[: opened.index('resource "aws_iam_role_policy"')]
        + opened[opened.index('resource "aws_s3_bucket"') :],
        opened,
        "aws_iam_role.app",
    ),
    "S3": (
        bucket,
        bucket + resource("s3_bucket_acl", 'bucket = aws_s3_bucket.x.id\n  acl = "public-read"'),
        "aws_s3_bucket.x",
    ),
}
policies = {
    "KMS": ("public_kms_policy", "kms_key", "kms:Decrypt", ""),
    "SNS": ("public_sns_policy", "sns_topic", "sns:Publish", ""),
    "SQS": ("public_sqs_policy", "sqs_queue", "sqs:SendMessage", ""),
    "Secrets Manager": (
        "public_secret_policy",
        "secretsmanager_secret",
        "secretsmanager:GetSecretValue",
        "secret_arn = aws_secretsmanager_secret.x.arn\n  ",
    ),
    "ECR": (
        "public_ecr_policy",
        "ecr_repository",
        "ecr:BatchGetImage",
        "repository = aws_ecr_repository.x.name\n  ",
    ),
}
method = 'http_method = "GET"\n  authorization = "@"'
direct = {
    "VPC and networking": (
        *change("subnet", "map_public_ip_on_launch = @", "false", "true"),
        "internet_path",
    ),
    "ECS": (
        *change("ecs_service", "network_configuration { assign_public_ip = @ }", "false", "true"),
        "internet_path",
    ),
    "Load balancers (ALB/NLB)": (*change("lb", "internal = @", "true", "false"), "internet_path"),
    **{name: (*policy_change(*args), finding) for name, (finding, *args) in policies.items()},
    "RDS": (_database("false", PRIVATE), _database("true", PUBLIC), "public_database"),
    "Lambda": (
        *change("lambda_function_url", 'authorization_type = "@"', "AWS_IAM", "NONE"),
        "public_function",
    ),
    "API Gateway": (*change("api_gateway_method", method, "AWS_IAM", "NONE"), "public_api_route"),
}
unread = {
    "CloudFront": (
        "Viewer access restrictions",
        *change(
            "cloudfront_distribution",
            "default_cache_behavior { trusted_key_groups = @ }",
            '["K123"]',
            "[]",
        ),
    ),
    "DynamoDB": (
        "Table resource policies",
        *change(
            "dynamodb_resource_policy",
            "policy = " + policy('"@"', '"dynamodb:GetItem"'),
            "arn:aws:iam::123456789012:root",
            "*",
        ),
    ),
}


network_limit = (
    "Network ACLs",
    *change("network_acl_rule", 'cidr_block = "0.0.0.0/0"\n  rule_action = "@"', "deny", "allow"),
    Decision.REVIEW,
)


def rows():
    table = (ROOT / "docs/aws-services.md").read_text(encoding="utf-8")
    lines = [line for line in table.splitlines() if line.startswith("|")]
    result = {}
    for line in lines[2:]:
        name, status, reads, limit, worst = map(str.strip, line.strip("|").split("|"))
        assert name not in result and reads and limit
        result[name] = status, worst, limit
    return result


def test_every_service_has_examples():
    assert len(rows()) == 17
    assert rows().keys() == paths.keys() | direct.keys() | unread.keys()
    assert limits.keys() == paths.keys() | direct.keys()


@pytest.mark.parametrize("name", rows())
def test_service(tmp_path, name):
    status, worst, limit = rows()[name]
    if name in paths:
        assert status == "Full path"
        before, after, node = paths[name]
        diff = _hcl_diff(tmp_path, before, after)
        assert any(node in path.nodes for path in diff.new_critical_paths)
    elif name in direct:
        assert status == "Direct check"
        before, after, finding = direct[name]
        diff = _hcl_diff(tmp_path, before, after)
        assert finding in {f.kind for f in diff.new_findings}
        assert not diff.new_attack_paths
    else:
        assert status == "REVIEW for unread changes"
        description, before, after = unread[name]
        assert limit == description
        diff = _hcl_diff(tmp_path, before, after)
        assert any(d.code == "UNSUPPORTED_RESOURCE" for d in diff.after.diagnostics)
        assert not diff.new_findings and not diff.new_attack_paths
    assert decide(diff).decision is (Decision.SAFE if worst == "none" else Decision[worst])


limits = {
    "VPC and networking": network_limit,
    "ECS": (
        "Task definitions",
        *change("ecs_task_definition", 'network_mode = "@"', "awsvpc", "host"),
        Decision.REVIEW,
    ),
    "Load balancers (ALB/NLB)": (
        "Listeners",
        *change("lb_listener", 'protocol = "@"', "HTTPS", "HTTP"),
        Decision.REVIEW,
    ),
    "Security groups": (
        "Outbound rules",
        *change(
            "security_group",
            'egress {\n protocol = "-1"\n from_port = 0\n to_port = 0\n cidr_blocks = ["@"]\n}',
            PRIVATE,
            PUBLIC,
        ),
        Decision.SAFE,
    ),
    "EC2": (
        "Public IP on a new instance",
        "",
        resource("instance", "associate_public_ip_address = true"),
        Decision.SAFE,
    ),
    "IAM": (
        "Unresolved policy expressions",
        safe,
        safe.replace('["s3:GetObject", "s3:ListBucket"]', '"${var.action}"'),
        Decision.REVIEW,
    ),
    "S3": (
        "Explicit ACL grants",
        bucket,
        bucket
        + resource(
            "s3_bucket_acl",
            'bucket = aws_s3_bucket.x.id\n access_control_policy { grant { permission = "READ" } }',
        ),
        Decision.REVIEW,
    ),
    **{
        name: ("Unresolved policies", *policy_change(*args, unresolved=True), Decision.REVIEW)
        for name, (_, *args) in policies.items()
    },
    "RDS": (
        "Cluster-level public flag",
        *change("rds_cluster", "publicly_accessible = @", "false", "true"),
        Decision.REVIEW,
    ),
    "Lambda": (
        "Invocation permissions",
        *change("lambda_permission", 'principal = "@"', "123456789012", "*"),
        Decision.REVIEW,
    ),
    "API Gateway": (
        "OPTIONS methods",
        *change("api_gateway_method", method.replace("GET", "OPTIONS"), "AWS_IAM", "NONE"),
        Decision.REVIEW,
    ),
}


@pytest.mark.parametrize("name", limits)
def test_limit(tmp_path, name):
    description, before, after, expected = limits[name]
    assert rows()[name][2] == description
    diff = _hcl_diff(tmp_path, before, after)
    assert not diff.new_findings and not diff.new_critical_paths
    if expected is Decision.REVIEW:
        code = (
            "RESOURCE_POLICY_UNRESOLVED"
            if name in policies
            else {
                "IAM": "UNRESOLVED_EXPRESSION",
                "S3": "UNSUPPORTED_CONTROL",
            }.get(name, "UNSUPPORTED_RESOURCE")
        )
        assert code in {d.code for d in diff.after.diagnostics}
    assert decide(diff).decision is expected


@pytest.mark.parametrize("port", [80, 443, 8080, 8443, 5432])
def test_public_port_without_attachment(tmp_path, port):
    rule = f"""ingress {{
      protocol = "tcp"
      from_port = {port}
      to_port = {port}
      cidr_blocks = ["@"]
    }}"""
    before, after = change("security_group", rule, PRIVATE, PUBLIC)
    diff = _hcl_diff(tmp_path, before, after)
    assert diff.new_ingress_facts
    assert decide(diff).decision is (Decision.REVIEW if port in (5432, 8080) else Decision.SAFE)
    instance = resource("instance", "vpc_security_group_ids = [aws_security_group.x.id]")
    assert (
        decide(_hcl_diff(tmp_path, before + instance, after + instance)).decision is Decision.REVIEW
    )


def test_single_public_address(tmp_path):
    diff = _hcl_diff(tmp_path, safe, opened.replace(PUBLIC, "8.8.8.8/32", 1))
    assert diff.new_ingress_facts
    assert not diff.new_attack_paths
    assert decide(diff).decision is Decision.SAFE


@pytest.mark.parametrize(
    "kind,body,old,new",
    [
        (
            "route",
            'destination_cidr_block = "0.0.0.0/0"\n route_table_id = "rtb-123"\n @',
            'nat_gateway_id = "nat-123"',
            'gateway_id = "igw-123"',
        ),
        ("instance", "associate_public_ip_address = @", "false", "true"),
        ("eip", "@", "", 'instance = "i-123"'),
    ],
)
def test_network_changes(tmp_path, kind, body, old, new):
    diff = _hcl_diff(tmp_path, *change(kind, body, old, new))
    expected = ["internet_path", "protected_resource_removed"] if kind == "instance" else ["internet_path"]
    assert [f.kind for f in diff.new_findings] == expected
    assert decide(diff).decision is Decision.REVIEW


def test_plan_identifies_public_instance(tmp_path):
    source = resource(
        "lambda_function_url", "count = 2\n  authorization_type = var.auth[count.index]"
    )
    diff = _hcl_diff(tmp_path, direct["Lambda"][0], source)
    assert not diff.new_findings
    assert decide(diff).decision is Decision.REVIEW

    def urls(second):
        entries = []
        for index, auth in enumerate(("AWS_IAM", second)):
            entry = _entry("aws_lambda_function_url", "x", {"authorization_type": auth})
            entry["address"] += f"[{index}]"
            entry["index"] = index
            entries.append(entry)
        return entries

    diff = _plan_diff(urls("AWS_IAM"), urls("NONE"))
    assert [(f.kind, f.resource) for f in diff.new_findings] == [
        ("public_function", "aws_lambda_function_url.x[1]")
    ]
    assert decide(diff).decision is Decision.REVIEW
