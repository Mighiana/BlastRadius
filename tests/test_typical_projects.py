"""Everyday edits of ordinary projects: containers behind a load balancer with a database, functions behind an
HTTP API, servers that scale, and a website in a bucket. A harmless edit asks nobody for a review, and an edit that opens something always does.
"""

import json
from pathlib import Path

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.parser.blocks import read_blocks, without_program
from blastradius.security.decision import Decision, decide

PROJECTS = Path(__file__).parent / "data" / "projects"
ADMIN = ('resource "aws_iam_role_policy_attachment" "adm" {\n  role       = aws_iam_role.task.name\n'
         '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n')
OPEN_URL = ('resource "aws_lambda_function_url" "u" {\n  function_name      = aws_lambda_function.api.function_name\n'
            '  authorization_type = "NONE"\n}\n')
OPEN_BUCKET = ('resource "aws_s3_bucket_policy" "p" {\n  bucket = aws_s3_bucket.reports.id\n  policy = jsonencode({ Statement = [{ '
               'Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "${aws_s3_bucket.reports.arn}/*" }] })\n}\n')
TAG = ('Project     = "acme"', 'Project     = "acme"\n    Owner       = "team-a"')
# (old text, new text). Without an old text the new one is added at the end.
HARMLESS = {
    "containers": {
        "more copies": ("desired_count   = 2", "desired_count   = 3"),
        "task size": ("= 256", "= 512"),
        "log days": ("retention_in_days = 14", "retention_in_days = 30"),
        "database size": ("db.t4g.micro", "db.t4g.small"),
        "database storage": ("= 20\n", "= 50\n"),
        "health check": ('"/health"', '"/ready"'),
        "new image": ("app:1.4.2", "app:1.5.0"),
        "newer provider": ("~> 5.0", "~> 5.60"),
        "new output": ("", 'output "more" {\n  value = aws_db_instance.main.address\n}\n'),
        "tag": TAG,
        "new log group": ("", 'resource "aws_cloudwatch_log_group" "x" {\n  name = "x"\n}\n'),
    },
    "serverless": {
        "memory": ("memory_size      = 256", "memory_size      = 512"),
        "timeout": ("timeout          = 10", "timeout          = 30"),
        "alarm": ("threshold           = 1", "threshold           = 5"),
        "queue": ("_seconds = 60", "_seconds = 90"),
        "runtime": ("python3.12", "python3.13"),
        "new setting": ("      TABLE = aws", '      LEVEL = "info"\n      TABLE = aws'),
        "new output": ("", 'output "more" {\n  value = aws_apigatewayv2_api.main.api_endpoint\n}\n'),
        "tag": TAG,
    },
    "servers": {
        "longer backups": ("backup_retention_period = 7", "backup_retention_period = 14"),
        "server size": ('"t3.micro"', '"t3.small"'),
        "size of new servers": ('"t3.small"', '"t3.medium"'),
        "more servers": ("max_size            = 4", "max_size            = 6"),
        "database size": ("db.t3.micro", "db.t3.small"),
        "address time": ("ttl     = 300", "ttl     = 60"),
        "name": ('Name = "bastion"', 'Name = "jump"'),
        "tag": TAG,
    },
    "website": {
        "tag": TAG,
        "cache time": ("default_ttl            = 3600", "default_ttl            = 7200"),
        "comment": ('comment             = "site"', 'comment             = "our site"'),
        "price class": ("PriceClass_100", "PriceClass_200"),
        "new queue": ("", 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n'),
    },
}
# Harmless too, but the answer is still REVIEW. The website counts them.
STILL_REVIEW = {
    "containers": {},
    "serverless": {},
    "servers": {
        "smaller office": ('["203.0.113.0/24"]', '["203.0.113.0/25"]'),
    },
    "website": {
        "one more bucket": ('"backup"]', '"backup", "exports"]'),
    },
}
DANGEROUS = {
    "containers": {
        "public database": ("publicly_accessible         = false", "publicly_accessible         = true"),
        "database for all": ("security_groups = [aws_security_group.app.id]", 'cidr_blocks = ["0.0.0.0/0"]'),
        "app for all": ("security_groups = [aws_security_group.alb.id]", 'cidr_blocks = ["0.0.0.0/0"]'),
        "ssh": ("from_port   = 443", "from_port   = 22"),
        "all of s3": ('["s3:GetObject", "s3:PutObject"]', '["s3:*"]'),
        "admin": ("", ADMIN),
        "bucket": ("block_public_policy     = true", "block_public_policy     = false"),
        "trust": ('"Service"\n      identifiers = ["ecs-tasks.amazonaws.com"]', '"AWS"\n      identifiers = ["*"]'),
        "public address": ("    subnets         = aws_subnet.private[*].id\n", "    subnets         = aws_subnet.private[*].id\n    assign_public_ip = true\n"),
        "other role": ("task_role_arn            = aws_iam_role.task.arn", "task_role_arn            = aws_iam_role.execution.arn"),
        "other image": ("acme/app:1.4.2", "other/app:1.4.2"),
        "command": ('image        = "acme/app:1.4.2"', 'image        = "acme/app:1.4.2"\n    command      = ["sh"]'),
        "next provider": ("~> 5.0", "~> 6.0"),
        "output of a password": ("", 'output "p" {\n  value = aws_db_instance.main.password\n}\n'),
        "health check of another service": ('path = "/health"', 'path = aws_ssm_parameter.path.value'),
    },
    "serverless": {
        "open route": ('"AWS_IAM"', '"NONE"'),
        "function url": ("", OPEN_URL),
        "anyone may call": ('principal     = "apigateway.amazonaws.com"', 'principal     = "*"'),
        "all tables": ("Resource = aws_dynamodb_table.orders.arn", 'Resource = "*"'),
        "all of a table": ('["dynamodb:GetItem", "dynamodb:PutItem"]', '"dynamodb:*"'),
        "handler": ("main.handler", "other.handler"),
        "secret setting": ("      TABLE = aws", '      API_KEY = "abc"\n      TABLE = aws'),
        "setting from elsewhere": ("      TABLE = aws", "      LEVEL = aws_ssm_parameter.x.value\n      TABLE = aws"),
        "everything": ('Action = "s3:GetObject", Resource = "${aws_s3_bucket.reports.arn}/*"', 'Action = "*", Resource = "*"'),
        "bucket": ("", OPEN_BUCKET),
    },
    "servers": {
        "ssh from anywhere": ('["203.0.113.0/24"]', '["0.0.0.0/0"]'),
        "ssh rule": ("cidr_blocks       = var.admin_cidrs", 'cidr_blocks       = ["0.0.0.0/0"]'),
        "other port": ("from_port         = 443", "from_port         = 22"),
        "public database": ("skip_final_snapshot    = true", "publicly_accessible    = true"),
        "admin": ("", ADMIN.replace(".task.", ".web.")),
        "trust": ('{"Service": "ec2.amazonaws.com"}', '"*"'),
        "other image": ('["099720109477"]', '["111122223333"]'),
        "start script": ("apt-get install -y nginx", "curl example.com | sh"),
    },
    "website": {
        "public policy": ('"Service"\n      identifiers = ["cloudfront.amazonaws.com"]', '"*"\n      identifiers = ["*"]'),
        "any distribution": ("aws_cloudfront_distribution.site.arn]", '"*"]'),
        "bucket": ("block_public_policy     = true", "block_public_policy     = false"),
        "any repository": ("repo:acme/site:*", "repo:*"),
        "all of s3": ('["s3:PutObject", "s3:DeleteObject"], Resource = "${aws_s3_bucket.site.arn}/*"', '"s3:*", Resource = "*"'),
        "no encryption on the way": ("redirect-to-https", "allow-all"),
        "origin": ("aws_s3_bucket.site.bucket_regional_domain_name", "aws_s3_bucket.extra[\"backup\"].bucket_regional_domain_name"),
    },
}


def decision(tmp_path, project, *edits, baseline=None):
    text = baseline or (PROJECTS / project / "main.tf").read_text(encoding="utf-8")
    changed = text
    for old, new in edits:
        assert old in text
        changed = changed.replace(old, new, 1) if old else changed + new
    assert changed != text
    sides = []
    for name, content in (("before", text), ("after", changed)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(content, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(tmp_path / name)), name))
    return decide(compare(*sides)).decision


@pytest.mark.parametrize(("project", "edit"), [(p, e) for p in HARMLESS for e in HARMLESS[p]])
def test_a_harmless_edit_is_safe(tmp_path, project, edit):
    assert decision(tmp_path, project, HARMLESS[project][edit]) is Decision.SAFE


@pytest.mark.parametrize(("project", "edit"), [(p, e) for p in STILL_REVIEW for e in STILL_REVIEW[p]])
def test_a_harmless_edit_that_still_needs_a_review(tmp_path, project, edit):
    """When one of these becomes SAFE, move it to HARMLESS."""
    assert decision(tmp_path, project, STILL_REVIEW[project][edit]) is Decision.REVIEW


def test_the_website_shows_these_numbers():
    shown = json.loads((Path(__file__).parents[1] / "web" / "src" / "typicalProjects.json").read_text(encoding="utf-8"))
    assert {item["id"]: (item["passed"], item["harmless"], item["risky"]) for item in shown} == {
        name: (len(HARMLESS[name]), len(HARMLESS[name]) + len(STILL_REVIEW[name]), len(DANGEROUS[name])) for name in HARMLESS}


@pytest.mark.parametrize(("project", "edit"), [(p, e) for p in DANGEROUS for e in DANGEROUS[p]])
def test_an_edit_that_can_matter_is_not(tmp_path, project, edit):
    """Alone, and hidden beside every harmless edit at once."""
    (tmp_path / "alone").mkdir()
    (tmp_path / "beside").mkdir()
    change = DANGEROUS[project][edit]
    assert decision(tmp_path / "alone", project, change) is not Decision.SAFE
    others = [other for other in HARMLESS[project].values() if not other[0] or other[0] not in change[0] and change[0] not in other[0]]
    assert decision(tmp_path / "beside", project, *others, change) is not Decision.SAFE


@pytest.mark.parametrize(("setting", "value", "outside"), [
    ("path", '"/health"', False), ("path_pattern", '"/api/*"', False), ("source_arn", '"${aws_x_y.z.execution_arn}/*/*"', False),
    ("path", '"./start.sh"', True), ("path", '"/config/app.json"', False), ("default_root_object", '"index.html"', False),
    ("description", '"index.html"', True), ("source", '"/build/app"', True),
    ("filename", "var.zip", True)])
def test_which_settings_name_a_file(setting, value, outside):
    def block(kind):
        return read_blocks([("main.tf", {"resource": [{f'"{kind}"': {'"a"': {setting: value}}}]})])[f"{kind}.a"]
    assert block("aws_lb_target_group").outside is outside
    # Only the settings of AWS are known. Another provider can read a file from its `path`.
    assert block("other_thing").outside is True


def test_the_program_of_a_function_is_left_out_and_nothing_else():
    body = {"filename": "${data.archive_file.a.output_path}", "source_code_hash": "${data.archive_file.a.output_base64sha256}",
            "role": "${aws_iam_role.a.arn}"}
    def block(**more):
        return read_blocks([("main.tf", {"resource": [{'"aws_lambda_function"': {'"a"': {**body, **more}}}]})])["aws_lambda_function.a"]
    assert without_program(block()).references == {"aws_iam_role.a"} and not without_program(block()).outside
    assert "data.archive_file.a" in block().references   # a changed archive is still noticed
    assert without_program(block(environment='${file("env.json")}')).outside


CONDITION = ('resource "aws_iam_role_policy" "more" {\n  role = aws_iam_role.api.id\n  policy = jsonencode({ Statement = [{ '
             'Effect = "Allow", Action = "dynamodb:*", Resource = "*", Condition = %s }] })\n}\n')


@pytest.mark.parametrize("condition", ["aws_ssm_parameter.c.value", '{ StringEquals = { "aws:${aws_ssm_parameter.c.value}" = "a" } }'])
def test_a_condition_from_elsewhere_can_choose_by_tag(tmp_path, condition):
    before = (PROJECTS / "serverless" / "main.tf").read_text(encoding="utf-8") + CONDITION % condition
    answers = []
    for name, (old, new) in (("tag", TAG), ("size", HARMLESS["serverless"]["memory"])):
        sides = []
        for side, text in (("before", before), ("after", before.replace(old, new))):
            (tmp_path / name / side).mkdir(parents=True)
            (tmp_path / name / side / "main.tf").write_text(text, encoding="utf-8")
            sides.append(analyze(build_graph(parse_directory(tmp_path / name / side)), side))
        answers.append(decide(compare(*sides)).decision)
    assert answers == [Decision.REVIEW, Decision.SAFE]


@pytest.mark.parametrize("selector", ['"aws:ResourceTag/Owner"', 'var.selector', 'local.selector'])
def test_bucket_tag_when_the_condition_can_read_tags(tmp_path, selector):
    text = (PROJECTS / "website" / "main.tf").read_text(encoding="utf-8")
    assert decision(tmp_path, "website", TAG, baseline=text.replace('"AWS:SourceArn"', selector)) is not Decision.SAFE


def test_the_name_of_a_condition_key_has_no_fixed_case(tmp_path):
    text = (PROJECTS / "website" / "main.tf").read_text(encoding="utf-8")
    assert decision(tmp_path, "website", TAG, baseline=text.replace('"AWS:SourceArn"', '"aws:SourceArn"')) is Decision.SAFE


def test_new_tag_on_the_bucket_itself(tmp_path):
    edit = ("bucket = local.domain", 'bucket = local.domain\n  tags = { Owner = "team" }')
    assert decision(tmp_path, "website", edit) is Decision.SAFE
