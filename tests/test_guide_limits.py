"""What the website says about things that are not checked (web/src/pages/Guide.tsx, section `model`) stays true."""

import pytest

from blastradius.security.decision import Decision, decide
from tests.conftest import ROOT
from tests.test_direct_exposure import _hcl_diff
from tests.test_unchecked_access import priv

GROUP = """resource "aws_security_group" "x" {{
  tags = {{ Team = "{tag}" }}
  ingress {{
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["{range}"]
  }}
  {more}
}}
"""


def resource(kind: str, body: str) -> str:
    return f'resource "{kind}" "x" {{\n  {body}\n}}\n'


def database(password: str) -> str:
    return resource("aws_db_instance", f"publicly_accessible = false\n  password = {password}")


def server(size: str) -> str:
    return resource("aws_instance", f'ami = "ami-1"\n  associate_public_ip_address = false\n  instance_type = "{size}"')


def module(value: str) -> str:
    return f'module "x" {{\n  source  = "acme/thing/aws"\n  version = "1.0.0"\n  open    = {value}\n}}\n'


def function(package: str) -> str:
    return resource("aws_lambda_function", f'function_name = "a"\n  s3_bucket = "code"\n  s3_key = "{package}"')


private = GROUP.format(tag="a", range="10.0.0.0/8", more="")
egress = 'egress {\n    from_port = 0\n    to_port = 0\n    protocol = "-1"\n    cidr_blocks = ["0.0.0.0/0"]\n  }'
public_server = resource("aws_instance", 'ami = "ami-1"\n  associate_public_ip_address = true')
public_network = resource("aws_subnet", 'cidr_block = "10.0.0.0/24"\n  map_public_ip_on_launch = true')

NOT_CHECKED = [
    ("Passwords or keys written into the files.", database("var.password"), database('"hunter2-hunter2"')),
    ("Costs, for example a much larger server.", server("t3.micro"), server("x2idn.32xlarge")),
    ("What your servers may reach on the internet (outgoing traffic).",
     private, GROUP.format(tag="a", range="10.0.0.0/8", more=egress)),
    ("Wider access inside your private network, for example from <code>10.8.0.0/24</code> to <code>10.0.0.0/8</code>.",
     GROUP.format(tag="a", range="10.8.0.0/24", more=""), private),
    ("New public servers and new public networks.", "", public_server),
    ("New public servers and new public networks.", "", public_network),
]
# What is changed, before, after, the reason that the report gives.
NEEDS_A_PERSON = [
    ("CloudFront", *(resource("aws_cloudfront_distribution", f"enabled = {on}") for on in ("false", "true")),
     "UNSUPPORTED_RESOURCE"),
    ("Step Functions", *(resource("aws_sfn_state_machine", f'definition = "{text}"') for text in ("a", "b")),
     "UNSUPPORTED_RESOURCE"),
    ("network ACLs", *(resource("aws_network_acl_rule", f'cidr_block = "{r}"') for r in ("10.0.0.0/8", "0.0.0.0/0")),
     "UNSUPPORTED_RESOURCE"),
    ("other clouds", *(resource("google_storage_bucket", f'location = "{place}"') for place in ("EU", "US")),
     "UNSUPPORTED_RESOURCE"),
    ("Modules from the internet", module("false"), module("true"), "UNEXPANDED_MODULE"),
    ("Values that are not in the files", 'variable "r" {}\n' + private,
     'variable "r" {}\n' + private.replace('"10.0.0.0/8"', "var.r"), "UNRESOLVED_EXPRESSION"),
]


@pytest.fixture(scope="module")
def section() -> str:
    text = (ROOT / "web/src/pages/Guide.tsx").read_text(encoding="utf-8")
    return text.split("{ id: 'model'")[1].split("{ id: 'scripts'")[0]


@pytest.mark.parametrize("sentence, before, after", NOT_CHECKED, ids=[str(i) for i in range(len(NOT_CHECKED))])
def test_a_safe_answer_does_not_cover_it(tmp_path, section, sentence, before, after):
    assert f"<li>{sentence}</li>" in section.split("Check these yourself")[1]
    diff = _hcl_diff(tmp_path, before, after)
    decision = decide(diff)
    assert decision.decision is Decision.SAFE
    # Nothing in the answer says that this needs a look: no note, no lost point, no message about the setting.
    assert decision.policy_notes == [] and diff.score_delta == 0
    # A subnet is not a modeled type, and the coverage list names it. Its public address setting is not mentioned.
    allowed = {"UNSUPPORTED_RESOURCE"} if after is public_network else set()
    known = {(d.code, d.message) for d in diff.before.diagnostics}
    assert {d.code for d in diff.after.diagnostics if (d.code, d.message) not in known} == allowed
    assert not any("map_public_ip" in d.message for d in diff.after.diagnostics)


def test_new_permissions_of_private_servers_are_named_and_not_judged(tmp_path, section):
    assert "<li>New permissions that the report says it did not check, for example of a private server.</li>" in section
    decision = decide(_hcl_diff(tmp_path, priv(None), priv('"dynamodb:*"')))
    assert decision.decision is Decision.SAFE
    assert "Some new permissions were not judged; see the notes." in decision.headline
    assert any("dynamodb:*" in note for note in decision.policy_notes)


def test_what_a_new_program_does_is_named_as_not_checked(tmp_path, section):
    assert "<li>What a new version of your program does with the permissions it has.</li>" in section
    diff = _hcl_diff(tmp_path, function("1.zip"), function("2.zip"))
    decision = decide(diff)
    assert decision.decision is Decision.SAFE
    assert "What the new program does is not checked." in decision.headline


def test_problems_from_before_can_remain_and_count_in_the_score(tmp_path, section):
    assert "Problems from before the change can remain, and the score only counts those that were found." in section
    opened = GROUP.format(tag="a", range="0.0.0.0/0", more="")
    diff = _hcl_diff(tmp_path, opened, opened.replace('"a"', '"b"'))
    assert decide(diff).decision is Decision.SAFE
    assert diff.after.score < 100


@pytest.mark.parametrize("name, before, after, reason", NEEDS_A_PERSON, ids=[case[0] for case in NEEDS_A_PERSON])
def test_a_person_has_to_look(tmp_path, section, name, before, after, reason):
    assert name in section.split("Often needs a person")[1].split("Check these yourself")[0]
    diff = _hcl_diff(tmp_path, before, after)
    assert decide(diff).decision is Decision.REVIEW
    assert reason in {d.code for d in diff.after.diagnostics}


@pytest.mark.parametrize("name, tag, decision", [
    ("logs", "", Decision.REVIEW),
    ("customer-data", "", Decision.REVIEW),
    ("logs", 'tags = { DataClassification = "sensitive" }', Decision.BLOCK),
], ids=["plain", "name", "tag"])
def test_only_the_tag_marks_a_bucket_as_important(tmp_path, section, name, tag, decision):
    assert "Only the tag counts, not the name." in section
    bucket = resource("aws_s3_bucket", f'bucket = "{name}"\n  {tag}')
    opened = bucket + resource("aws_s3_bucket_acl", 'bucket = aws_s3_bucket.x.id\n  acl = "public-read"')
    assert decide(_hcl_diff(tmp_path, bucket, opened)).decision is decision
