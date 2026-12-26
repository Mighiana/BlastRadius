"""What the website says about things that are not checked (web/src/pages/Guide.tsx, section `model`) stays true."""

import pytest

from blastradius.security.decision import Decision, decide
from tests.conftest import ROOT
from tests.test_direct_exposure import _hcl_diff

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


private = GROUP.format(tag="a", range="10.0.0.0/8", more="")
egress = 'egress {\n    from_port = 0\n    to_port = 0\n    protocol = "-1"\n    cidr_blocks = ["0.0.0.0/0"]\n  }'

NOT_CHECKED = {
    "Passwords or keys written into the files.": (database("var.password"), database('"hunter2-hunter2"')),
    "Costs, for example a much larger server.": (server("t3.micro"), server("x2idn.32xlarge")),
    "What your servers may reach on the internet (outgoing traffic).": (
        private, GROUP.format(tag="a", range="10.0.0.0/8", more=egress)),
    "Doors that were already open before the change.": (
        GROUP.format(tag="a", range="0.0.0.0/0", more=""), GROUP.format(tag="b", range="0.0.0.0/0", more="")),
}
NEEDS_A_PERSON = {
    "CloudFront": tuple(resource("aws_cloudfront_distribution", f"enabled = {on}") for on in ("false", "true")),
    "Step Functions": tuple(resource("aws_sfn_state_machine", f'definition = "{text}"') for text in ("a", "b")),
    "network ACLs": tuple(resource("aws_network_acl_rule", f'cidr_block = "{r}"') for r in ("10.0.0.0/8", "0.0.0.0/0")),
    "other clouds": tuple(resource("google_storage_bucket", f'location = "{place}"') for place in ("EU", "US")),
    "Modules from the internet": (module("false"), module("true")),
    "Values that are not in the files": (
        'variable "r" {}\n' + private, 'variable "r" {}\n' + private.replace('"10.0.0.0/8"', "var.r")),
}


@pytest.fixture(scope="module")
def section() -> str:
    text = (ROOT / "web/src/pages/Guide.tsx").read_text(encoding="utf-8")
    return text.split("{ id: 'model'")[1].split("{ id: 'scripts'")[0]


@pytest.mark.parametrize("sentence", NOT_CHECKED)
def test_a_safe_answer_does_not_cover_it(tmp_path, section, sentence):
    assert f"<li>{sentence}</li>" in section.split("Not checked, also when")[1]
    assert decide(_hcl_diff(tmp_path, *NOT_CHECKED[sentence])).decision is Decision.SAFE


@pytest.mark.parametrize("name", NEEDS_A_PERSON)
def test_a_person_has_to_look(tmp_path, section, name):
    assert name in section.split("Cannot be judged")[1].split("Not checked, also when")[0]
    assert decide(_hcl_diff(tmp_path, *NEEDS_A_PERSON[name])).decision is Decision.REVIEW
