"""Equivalent Terraform literals in files, full plans and reduced plans."""

import json

import pytest

from blastradius.parser.protection import SETTINGS, weaker
from blastradius.security.decision import Decision
from tests.test_harmless_changes import decision
from tests.test_indirect_protection import answer
from tests.test_protection_settings import PAIRS, plan_of, resource, settings


@pytest.mark.parametrize("kind,path", [
    (kind, path) for kind, rules in SETTINGS.items() for path, (direction, _) in rules.items()
    if type(PAIRS[direction][0]) in (int, bool)
])
def test_typed_settings(tmp_path, kind, path):
    strong, weak = PAIRS[SETTINGS[kind][path][0]]
    old = settings(kind, path, strong)
    for value, expected in [(strong, Decision.SAFE), (weak, Decision.REVIEW)]:
        new = settings(kind, path, json.dumps(value))
        assert weaker(kind, old, new) == ([] if expected is Decision.SAFE else [path])
        # The plan exporter redacts non-boolean block_public_policy as sensitive.
        if path != "block_public_policy":
            assert decision(plan_of(kind, old, new)) is expected
        # Other rules compare these three as written, so the quoted form still asks for a review in files.
        if (kind, path) not in {("aws_db_instance", "storage_encrypted"), ("aws_ebs_volume", "encrypted"),
                                ("aws_secretsmanager_secret_policy", "block_public_policy")}:
            assert answer(tmp_path, resource(kind, old), resource(kind, new)) is expected


@pytest.mark.parametrize("kind,path,old,new", [
    ("aws_db_instance", "backup_retention_period", 14, "0"),
    ("aws_db_instance", "skip_final_snapshot", False, "true"),
    *(("aws_s3_bucket", "force_destroy", True, v) for v in ("1", "yes", "TRUE", "", " true ", "${var.x}")),
    *(("aws_db_instance", "backup_retention_period", 14, v) for v in ("014", " 14", "14 ", "14e0", "", "${var.x}")),
])
def test_review(tmp_path, kind, path, old, new):
    a, b = (settings(kind, path, v) for v in (old, new))
    assert answer(tmp_path, resource(kind, a), resource(kind, b)) is Decision.REVIEW
    assert decision(plan_of(kind, a, b)) is Decision.REVIEW


@pytest.mark.parametrize("kind,name", [("aws_s3_bucket", "lifecycle_rule"),
                                        ("aws_s3_bucket_lifecycle_configuration", "rule")])
@pytest.mark.parametrize("change", ["rename", "swap", "quotes", "shorter", "scope", "status", "action"])
def test_lifecycle(tmp_path, kind, name, change):
    inline = name == "lifecycle_rule"
    status = {"enabled": True} if inline else {"status": "Enabled"}
    first = {"id": "one", "prefix": "logs/", **status, "expiration": [{"days": 120}]}
    second = {**first, "id": "two", "prefix": "images/"}
    updated = {**first, "id": "new"}
    other = second
    if change == "swap":
        updated["id"] = "two"
        other = {**second, "id": "one"}
    elif change == "quotes":
        updated.update(id="one", expiration=[{"days": "120"}])
        if inline:
            updated["enabled"] = "true"
    elif change == "shorter":
        updated["expiration"] = [{"days": "30"}]
    elif change == "scope":
        updated["prefix"] = ""
    elif change == "status":
        first.update({"enabled": False} if inline else {"status": "Disabled"})
    elif change == "action":
        updated["transition"] = [{"days": 30, "storage_class": "GLACIER"}]

    def hcl(body):
        return "\n".join(f"{k} {{ {hcl(item)} }}" if isinstance(v, list) else f"{k} = {json.dumps(v)}"
                         for k, v in body.items() for item in (v if isinstance(v, list) else [v]))

    old, new = ({"bucket": "example", name: rules} for rules in ([first, second], [updated, other]))
    expected = Decision.SAFE if change in ("rename", "swap", "quotes") else Decision.REVIEW
    assert answer(tmp_path, *(f'resource "{kind}" "x" {{\n{hcl(body)}\n}}' for body in (old, new))) is expected
    assert decision(plan_of(kind, old, new)) is expected


@pytest.mark.parametrize("old,new,expected", [
    (True, "true", Decision.SAFE), ("true", True, Decision.SAFE),
    (False, "false", Decision.SAFE), (False, "true", Decision.REVIEW),
])
def test_force_destroy(tmp_path, old, new, expected):
    kind = "aws_s3_bucket"
    a, b = ({"force_destroy": v} for v in (old, new))
    assert answer(tmp_path, resource(kind, a), resource(kind, b)) is expected
    assert decision(plan_of(kind, a, b)) is expected


@pytest.mark.parametrize("days,expected", [("90", Decision.SAFE), ("30", Decision.REVIEW),
                                           (" 90", Decision.REVIEW), ("${var.days}", Decision.REVIEW)])
def test_expiration_without_rename(tmp_path, days, expected):
    def bucket(value):
        return f'resource "aws_s3_bucket" "x" {{ lifecycle_rule {{ enabled = true expiration {{ days = {json.dumps(value)} }} }} }}'

    def body(value):
        return {"lifecycle_rule": [{"enabled": True, "expiration": [{"days": value}]}]}

    assert answer(tmp_path, bucket(90), bucket(days)) is expected
    assert decision(plan_of("aws_s3_bucket", body(90), body(days))) is expected


_RULES = """
resource "aws_s3_bucket_lifecycle_configuration" "x" {{
  bucket = "logs"
  rule {{
    {0}
    status = "Enabled"
    filter {{ prefix = "a/" }}
    expiration {{ days = 90 }}
  }}
  rule {{
    {1}
    status = "Enabled"
    filter {{ prefix = "b/" }}
    expiration {{ days = 30 }}
  }}
}}
{2}
"""


@pytest.mark.parametrize("first, second, beside, safe", [
    pytest.param('id = "three"', 'id = "two"', "", True, id="new name"),
    pytest.param('id = "two"', 'id = "two"', "", False, id="same name twice"),
    pytest.param('id = ""', 'id = "two"', "", False, id="empty"),
    pytest.param("", 'id = "two"', "", False, id="no name"),
    pytest.param('id = var.name', 'id = "two"', 'variable "name" { default = "z" }', False, id="variable"),
    pytest.param('id = "three"', 'id = "two"', 'output "i" { value = aws_s3_bucket_lifecycle_configuration.x.rule[0].id }', False, id="output"),
    pytest.param('id = "three"', 'id = "two"',
                 'resource "aws_ssm_parameter" "p" {\n  name = "p"\n  type = "String"\n  value = aws_s3_bucket_lifecycle_configuration.x.rule[0].id\n}',
                 False, id="read by another resource"),
])
def test_a_new_rule_name_is_harmless_only_when_nothing_reads_it(tmp_path, first, second, beside, safe):
    result = answer(tmp_path, _RULES.format('id = "one"', 'id = "two"', beside), _RULES.format(first, second, beside))
    assert (result is Decision.SAFE) is safe


@pytest.mark.parametrize("kind, setting, old, new", [
    ("aws_kms_key", "rotation_period_in_days", "365", '"-1"'),
    ("aws_sqs_queue", "message_retention_seconds", "9007199254740992", '"9007199254740993"'),
])
def test_numbers_that_no_setting_takes_need_review(tmp_path, kind, setting, old, new):
    text = 'resource "{0}" "x" {{\n  {1} = {2}\n}}'
    assert answer(tmp_path, text.format(kind, setting, old), text.format(kind, setting, new)) is not Decision.SAFE
