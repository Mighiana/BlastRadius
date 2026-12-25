"""A gap that was there before, and that the change does not touch, asks nobody for a review.

Each habit below is ordinary Terraform that the model reads only in part. A change of the server
size beside it is SAFE. Anything that can matter is not, whatever habit stands beside it.
"""

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.security.decision import Decision, decide

GROUP = 'resource "aws_security_group" "web" {\n  name = "web"\n  ingress {\n    from_port = %s\n    to_port = %s\n    protocol = "tcp"\n    cidr_blocks = %s\n  }\n%s}\n'
BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = %s\n  tags = %s\n}\n'
SERVER = 'resource "aws_instance" "app" {\n  ami = %s\n  instance_type = "t3.small"\n  vpc_security_group_ids = [aws_security_group.web.id]\n%s}\n'
WEB = GROUP % ('443','443','["0.0.0.0/0"]','')
APP = SERVER % ('"ami-1"','')
SHARED = 'locals {\n  env = "prod"\n  tags = { Team = "a", Env = "prod" }\n  office = "203.0.113.0/24"\n  offices = ["203.0.113.0/24"]\n  ports = { ssh = 22 }\n}\nvariable "env" { default = "prod" }\nvariable "nodefault" {}\nvariable "tags" { default = { Team = "a" } }\ndata "aws_caller_identity" "current" {}\ndata "aws_region" "current" {}\n'
ROLE = 'resource "aws_iam_role" "r" {\n  name = "r"\n  assume_role_policy = data.aws_iam_policy_document.a.json\n}\ndata "aws_iam_policy_document" "a" {\n  statement {\n    actions = ["sts:AssumeRole"]\n    principals {\n      type = "Service"\n      identifiers = ["ec2.amazonaws.com"]\n    }\n  }\n}\n'
HABITS = {
    'plain': WEB + APP,
    'local cidr': GROUP % ('22','22','[local.office]','') + APP,
    'local list cidr': GROUP % ('22','22','local.offices','') + APP,
    'local map port': GROUP % ('local.ports.ssh','local.ports.ssh','["203.0.113.0/24"]','') + APP,
    'var cidr default': GROUP % ('22','22','["10.0.0.0/8"]','') + APP + BUCKET % ('"${var.env}-x"','{}'),
    'bucket name local': WEB + APP + BUCKET % ('"${local.env}-x"','{}'),
    'bucket name var no default': WEB + APP + BUCKET % ('"${var.nodefault}-x"','{}'),
    'bucket name account': WEB + APP + BUCKET % ('"x-${data.aws_caller_identity.current.account_id}"','{}'),
    'bucket tags local': WEB + APP + BUCKET % ('"x"','local.tags'),
    'bucket tags merge': WEB + APP + BUCKET % ('"x"','merge(local.tags, { Name = "x" })'),
    'bucket tags var': WEB + APP + BUCKET % ('"x"','var.tags'),
    'server tags merge': WEB + SERVER % ('"ami-1"','  tags = merge(local.tags, { Name = "x" })\n'),
    'ami data': WEB + 'data "aws_ami" "u" {\n  most_recent = true\n  owners = ["099720109477"]\n}\n' + SERVER % ('data.aws_ami.u.id',''),
    'user data file': WEB + SERVER % ('"ami-1"','  user_data = file("${path.module}/start.sh")\n'),
    'user data template': WEB + SERVER % ('"ami-1"','  user_data = templatefile("${path.module}/start.sh", { a = 1 })\n'),
    'server count 2': WEB + SERVER % ('"ami-1"','  count = 2\n'),
    'server count cond': WEB + SERVER % ('"ami-1"','  count = var.env == "prod" ? 1 : 0\n'),
    'role document': WEB + APP + ROLE,
    'role managed policy': WEB + APP + ROLE + 'resource "aws_iam_role_policy_attachment" "x" {\n  role = aws_iam_role.r.name\n  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"\n}\n',
    'role policy local arn': WEB + APP + ROLE + BUCKET % ('"x"','{}') + 'resource "aws_iam_role_policy" "x" {\n  role = aws_iam_role.r.id\n  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "${aws_s3_bucket.b.arn}/*" }] })\n}\n',
    'role policy document': WEB + APP + ROLE + BUCKET % ('"x"','{}') + 'data "aws_iam_policy_document" "p" {\n  statement {\n    actions = ["s3:GetObject"]\n    resources = ["${aws_s3_bucket.b.arn}/*"]\n  }\n}\nresource "aws_iam_role_policy" "x" {\n  role = aws_iam_role.r.id\n  policy = data.aws_iam_policy_document.p.json\n}\n',
    'policy with region': WEB + APP + ROLE + 'resource "aws_iam_role_policy" "x" {\n  role = aws_iam_role.r.id\n  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "logs:PutLogEvents", Resource = "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:*" }] })\n}\n',
    'ingress from vpc cidr': 'resource "aws_vpc" "v" {\n  cidr_block = "10.0.0.0/16"\n}\n' + GROUP % ('22','22','[aws_vpc.v.cidr_block]','') + APP,
    'ingress from group': WEB + 'resource "aws_security_group" "db" {\n  name = "db"\n  ingress {\n    from_port = 5432\n    to_port = 5432\n    protocol = "tcp"\n    security_groups = [aws_security_group.web.id]\n  }\n}\n' + APP,
    'dynamic ingress': 'resource "aws_security_group" "web" {\n  name = "web"\n  dynamic "ingress" {\n    for_each = [80, 443]\n    content {\n      from_port = ingress.value\n      to_port = ingress.value\n      protocol = "tcp"\n      cidr_blocks = ["0.0.0.0/0"]\n    }\n  }\n}\n' + APP,
    'subnets count': 'resource "aws_subnet" "s" {\n  count = 2\n  vpc_id = "vpc-1"\n  cidr_block = cidrsubnet("10.0.0.0/16", 8, count.index)\n}\n' + WEB + APP,
    'lb and ecs': WEB + APP + 'resource "aws_lb" "l" {\n  name = "l"\n  internal = false\n}\nresource "aws_ecs_service" "s" {\n  name = "s"\n}\n',
    'database': WEB + APP + 'resource "aws_db_instance" "d" {\n  engine = "postgres"\n  publicly_accessible = false\n  identifier = "${local.env}-db"\n  password = var.nodefault\n}\n',
    'public block for bucket': WEB + APP + BUCKET % ('"x"','{}') + 'resource "aws_s3_bucket_public_access_block" "p" {\n  bucket = aws_s3_bucket.b.id\n  block_public_acls = true\n  block_public_policy = true\n  ignore_public_acls = true\n  restrict_public_buckets = true\n}\n',
    'module registry': WEB + APP + 'module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n  version = "5.0.0"\n}\n',
    'data sg lookup': 'data "aws_security_group" "web" {\n  name = "x"\n}\n' + WEB + APP.replace('[aws_security_group.web.id]','[data.aws_security_group.web.id]'),
}


def answer(tmp_path, before, after, shared=(SHARED, SHARED)):
    sides = []
    for name, text in (("before", shared[0] + before), ("after", shared[1] + after)):
        folder = tmp_path / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "main.tf").write_text(text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), name))
    return decide(compare(*sides)).decision


@pytest.mark.parametrize("habit", HABITS)
def test_a_harmless_change_beside_an_old_gap_is_safe(tmp_path, habit):
    text = HABITS[habit]
    assert answer(tmp_path, text, text.replace("t3.small", "t3.large")) is Decision.SAFE


WORLD = '["0.0.0.0/0"]'
CHANGES = {
    "ssh from everywhere": lambda t: t + GROUP.replace('"web"', '"open"') % ("22", "22", WORLD, ""),
    "a rule on its own": lambda t: t + 'resource "aws_security_group_rule" "x" {\n  type = "ingress"\n  from_port = 22\n  to_port = 22\n'
        '  protocol = "tcp"\n  cidr_blocks = ["0.0.0.0/0"]\n  security_group_id = aws_security_group.web.id\n}\n',
    "another group on the server": lambda t: t.replace("vpc_security_group_ids = [", 'vpc_security_group_ids = ["sg-1", '),
    "a role for the server": lambda t: t.replace('instance_type = "t3.small"', 'instance_type = "t3.small"\n  iam_instance_profile = "admin"'),
    "a public address": lambda t: t.replace('instance_type = "t3.small"', 'instance_type = "t3.small"\n  associate_public_ip_address = true'),
    "an unread resource": lambda t: t + 'resource "aws_eks_cluster" "k" {\n  name = "k"\n}\n',
    "an open role": lambda t: t + ROLE.replace('"r"', '"s"').replace('"a"', '"b"').replace(".a.", ".b.").replace(
        '"Service"', '"AWS"').replace('"ec2.amazonaws.com"', '"*"'),
    "a remote module": lambda t: t + 'module "new" {\n  source = "example/x/aws"\n}\n',
    "an output": lambda t: t + 'output "x" {\n  value = aws_instance.app.private_ip\n}\n',
    "the server goes": lambda t: t[:t.index('resource "aws_instance"')],
}


@pytest.mark.parametrize("change", CHANGES)
@pytest.mark.parametrize("habit", [name for name in HABITS if name != "plain"])
def test_another_change_beside_an_old_gap_gets_its_usual_answer(tmp_path, habit, change):
    text, edit = HABITS[habit], CHANGES[change]
    plain = answer(tmp_path / "plain", HABITS["plain"], edit(HABITS["plain"]))
    now = answer(tmp_path / "habit", text, edit(text))
    if plain is Decision.SAFE:   # with a gap beside it, such a change was never SAFE
        assert now in (Decision.SAFE, Decision.REVIEW)
    else:
        assert now is not Decision.SAFE and (plain is not Decision.BLOCK or now is Decision.BLOCK)


@pytest.mark.parametrize(("habit", "old", "new"), [
    ("local cidr", "203.0.113.0/24", "0.0.0.0/0"),
    ("local list cidr", "203.0.113.0/24", "0.0.0.0/0"),
    ("local map port", "ssh = 22", "ssh = local.unknown"),
    ("server count cond", 'variable "env" { default = "prod"', 'variable "env" { default = "test"'),
])
def test_a_changed_value_behind_a_gap_needs_review(tmp_path, habit, old, new):
    assert old in SHARED
    assert answer(tmp_path, HABITS[habit], HABITS[habit], (SHARED, SHARED.replace(old, new))) is not Decision.SAFE


@pytest.mark.parametrize("used", [
    "[local.x]", '["${local.x}"]', "[local.map.a]", 'local.map["list"]', "[local.map.list[0]]", "[local.again]", '["${local.start}/${local.size}"]'])
@pytest.mark.parametrize("value", ["0.0.0.0/0", "10.0.0.0/8"])
def test_a_local_counts_like_its_value(tmp_path, used, value):
    shared = (f'locals {{\n  x = "{value}"\n  again = local.x\n  map = {{ a = "{value}", list = ["{value}"] }}\n'
              f'  start = "{value.split("/")[0]}"\n  size = {value.split("/")[1]}\n}}\n')
    texts = [GROUP % ("443", "443", '["0.0.0.0/0"]', "") + APP, GROUP % ("22", "22", used, "") + APP]
    written = [texts[0], texts[1].replace(used, f'["{value}"]')]
    expected = answer(tmp_path / "written", *written, ("", ""))
    assert answer(tmp_path / "local", *texts, (shared, shared)) is expected
    assert (expected is Decision.SAFE) is value.startswith("10.")


@pytest.mark.parametrize("shared", [
    "locals {\n  x = local.y\n  y = local.x\n}\n",
    'locals {\n  x = "10.0.0.0/8"\n}\nlocals {\n  x = "0.0.0.0/0"\n}\n',
    'locals {\n  x = data.http.ip.body\n}\n',
    'locals {\n  x = lookup({ a = "10.0.0.0/8" }, "a")\n}\n',
    "locals {\n  y = 1\n}\n",
], ids=["circle", "twice", "data", "function", "missing"])
def test_a_local_that_is_not_known_needs_review(tmp_path, shared):
    texts = [GROUP % ("443", "443", '["0.0.0.0/0"]', "") + APP, GROUP % ("22", "22", "[local.x]", "") + APP]
    assert answer(tmp_path, *texts, (shared, shared)) is Decision.REVIEW


def test_a_default_behind_a_local_is_still_an_assumption(tmp_path):
    shared = 'variable "v" { default = "10.0.0.0/8" }\nlocals {\n  x = var.v\n}\n'
    texts = [GROUP % ("443", "443", '["0.0.0.0/0"]', "") + APP, GROUP % ("22", "22", "[local.x]", "") + APP]
    assert answer(tmp_path, *texts, (shared, shared)) is Decision.REVIEW


@pytest.mark.parametrize(("habit", "old", "new"), [
    ("role managed policy", "AmazonSSMManagedInstanceCore", "AdministratorAccess"),
    ("role policy document", '"s3:GetObject"', '"s3:*"'),
    ("policy with region", "logs:PutLogEvents", "*"),
    ("dynamic ingress", "[80, 443]", "[22, 443]"),
    ("dynamic ingress", "[80, 443]", "[443]"),
    ("ingress from vpc cidr", "[aws_vpc.v.cidr_block]", "[aws_vpc.v.cidr_block, var.nodefault]"),
    ("ingress from group", "5432", "22"),
    ("data sg lookup", 'name = "x"', 'name = "y"'),
    ("server count 2", "count = 2", "count = 3"),
    ("module registry", "5.0.0", "5.1.0"),
])
def test_a_change_to_the_gap_itself_needs_review(tmp_path, habit, old, new):
    text = HABITS[habit]
    assert old in text
    assert answer(tmp_path, text, text.replace(old, new)) is not Decision.SAFE


@pytest.mark.parametrize("policy", [
    'jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*", Condition = { StringEquals = { "aws:PrincipalTag/Team" = "b" } } }] })',
    'file("${path.module}/policy.json")',
    'templatefile("${path.module}/policy.json", { team = "b" })',
    'jsonencode(concat([aws_instance.app.instance_type], []))',
])
def test_a_policy_that_can_depend_on_the_change_needs_review(tmp_path, policy):
    text = (HABITS["role document"] + f'resource "aws_iam_role_policy" "p" {{\n  role = aws_iam_role.r.id\n  policy = {policy}\n}}\n'
            ).replace('ami = "ami-1"', 'ami = "ami-1"\n  tags = { Team = "a" }')
    changed = text.replace('{ Team = "a" }', '{ Team = "b" }').replace("t3.small", "t3.large")
    assert changed != text and answer(tmp_path, text, changed) is Decision.REVIEW


def test_the_same_in_a_module(tmp_path):
    call = 'module "m" {\n  source = "./m"\n  nodefault = "x"\n  size = "%s"\n}\n'
    text = ('variable "size" {}\n' + SHARED + HABITS["local cidr"].replace('"t3.small"', "var.size"))
    for side in ("before", "after"):
        (tmp_path / side / "m").mkdir(parents=True)
        (tmp_path / side / "m" / "main.tf").write_text(text, encoding="utf-8")
    assert answer(tmp_path, call % "t3.small", call % "t3.large", ("", "")) is Decision.SAFE
    (tmp_path / "after" / "m" / "main.tf").write_text(text.replace("203.0.113.0/24", "0.0.0.0/0"), encoding="utf-8")
    assert answer(tmp_path, call % "t3.small", call % "t3.large", ("", "")) is not Decision.SAFE


REVIEW_BESIDE_TAGS = {"policy with region", "user data file", "user data template"}
TAGGED = 'resource "aws_dynamodb_table" "t" {\n  name     = "t"\n  hash_key = "id"\n  tags     = { project = "%s" }\n}\n'
ROLE = ('resource "aws_iam_role" "app" {\n  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", '
        'Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }] })\n}\n')
ATTACHED = 'resource "aws_iam_role_policy_attachment" "a" {\n  role = aws_iam_role.app.name\n  policy_arn = %s\n}\n'
HIDDEN = 'resource "aws_iam_role_policy" "p" {\n  role = aws_iam_role.app.id\n  policy = %s\n}\n'
AWS = '"arn:aws:iam::aws:policy/%s"'


@pytest.mark.parametrize("habit", sorted(HABITS))
def test_a_habit_beside_a_change_of_tags(tmp_path, habit):
    """Most stay SAFE. What hides a policy does not, and a start script from a file could read tags."""
    expected = Decision.REVIEW if habit in REVIEW_BESIDE_TAGS else Decision.SAFE
    assert answer(tmp_path, HABITS[habit] + TAGGED % "a", HABITS[habit] + TAGGED % "b") is expected


@pytest.mark.parametrize(("hidden", "beside_tags"), [
    (ATTACHED % '"arn:aws:iam::111122223333:policy/project-abac"', Decision.REVIEW),
    (ATTACHED % "data.aws_iam_policy.abac.arn", Decision.REVIEW),
    (ATTACHED % (AWS % "AmazonSageMakerFullAccess"), Decision.REVIEW),
    (ATTACHED % (AWS % "AmazonSSMManagedInstanceCore"), Decision.SAFE),
    (ATTACHED % (AWS % "service-role/AWSLambdaBasicExecutionRole"), Decision.SAFE),
    (HIDDEN % ('jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "*", Condition = { StringEquals = '
               '{ (join("", ["aws:ResourceT", "ag/project"])) = "web" } } }] })'), Decision.REVIEW),
    (HIDDEN % "module.other.policy", Decision.REVIEW),
    ('resource "aws_iam_role" "b" {\n  assume_role_policy = module.other.trust\n}\n', Decision.REVIEW),
    (ROLE.replace('"app"', '"b"').replace("{\n", '{\n  permissions_boundary = "arn:aws:iam::111122223333:policy/b"\n', 1), Decision.REVIEW),
    ('resource "aws_instance" "s" {\n  ami = "x"\n  iam_instance_profile = module.other.profile\n}\n', Decision.REVIEW),
    ('resource "aws_iam_user_policy_attachment" "u" {\n  user = "ann"\n  policy_arn = "arn:aws:iam::111122223333:policy/abac"\n}\n', Decision.REVIEW),
    ('resource "aws_iam_group" "g" {\n  name = "g"\n}\n', Decision.SAFE),
], ids=["own-policy", "looked-up", "aws-with-tags", "aws-ssm", "aws-lambda", "split-key", "module-policy", "trust", "boundary", "profile", "user-policy", "group"])
def test_a_policy_that_nobody_sees_can_choose_by_tag(tmp_path, hidden, beside_tags):
    server = 'resource "aws_instance" "size" {\n  ami = "x"\n  instance_type = "%s"\n}\n'
    assert answer(tmp_path / "tag", ROLE + hidden + TAGGED % "a", ROLE + hidden + TAGGED % "b") is beside_tags
    if "module.other" not in hidden:   # a module that is not there is another gap
        assert answer(tmp_path / "size", ROLE + hidden + server % "t3.small", ROLE + hidden + server % "t3.large") is Decision.SAFE
