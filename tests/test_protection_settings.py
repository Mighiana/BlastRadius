"""The same change to a resource in files, a saved plan and its reduced copy."""

import copy
import json

import pytest

from blastradius.parser.protection import SETTINGS
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import Decision
from tests.test_harmless_changes import PLAN, added, decision, diff_of, quiet
from tests.test_indirect_protection import answer


def plan_of(kind, old, new, **change):
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    added(plan, kind, old, new, **change)
    for root in (plan["planned_values"], plan["prior_state"]["values"]):
        root["root_module"] = {"resources": root["root_module"]["resources"][-1:]}
    plan["resource_changes"] = plan["resource_changes"][-1:]
    if kind == "aws_secretsmanager_secret_policy":
        added(plan, "aws_secretsmanager_secret", {"arn": "example"}, {"arn": "example"}, actions=["no-op"])
    return plan


def settings(kind, path, value):
    body = {}
    if kind in ("aws_db_instance", "aws_redshift_cluster"):
        body["publicly_accessible"] = False
    if kind == "aws_secretsmanager_secret_policy":
        body["secret_arn"] = "example"
        body["policy"] = json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                                                    "Action": "*", "Resource": "*"}]})
    if kind == "aws_instance":
        body["associate_public_ip_address"] = False
    if value is not None:
        name, _, field = path.partition(".")
        body[name] = [{field: value}] if field else value
    return body


def resource(kind, body):
    prefix = ""
    if kind == "aws_secretsmanager_secret_policy":
        prefix = 'resource "aws_secretsmanager_secret" "x" {}\n'
        body = {**body, "secret_arn": "${aws_secretsmanager_secret.x.arn}"}
    lines = []
    for key, value in body.items():
        if isinstance(value, list) and value and isinstance(value[0], dict):
            field, item = next(iter(value[0].items()))
            lines.append(f"{key} {{ {field} = {json.dumps(item)} }}")
        else:
            lines.append(f"{key} = {json.dumps(value)}")
    return prefix + f'resource "{kind}" "x" {{\n' + "\n".join(lines) + "\n}\n"


PAIRS = {"key": ("private-key-value", None), "review": ("private-key-value", None), "bool_review": (True, False),
         "logs": (["audit", "error"], ["error"]), "IMMUTABLE": ("IMMUTABLE", "MUTABLE"), "KMS": ("KMS", "AES256"),
         "SecureString": ("SecureString", "String"), "longer": (30, 7), "shorter": (90, 365), "retention": (30, 7),
         "backups": (14, 7), "rotation": (90, 365), "kms_window": (30, 7), "hops": (2, 5), "sqs_retention": (600, 60),
         "secret_window": (30, 7), "redshift_days": (14, 7), True: (True, False), False: (False, True)}
_REVIEW_PAIRS = {
    ("aws_ecr_repository", "encryption_configuration.encryption_type"): ("KMS", "AES256"),
    ("aws_ssm_parameter", "type"): ("SecureString", "String"),
}


@pytest.mark.parametrize("kind,path", [(kind, path) for kind, rules in SETTINGS.items() for path in rules])
def test_directions(tmp_path, kind, path):
    direction, default = SETTINGS[kind][path]
    strong, weak = [settings(kind, path, v) for v in _REVIEW_PAIRS.get((kind, path), PAIRS[direction])]
    both_review = direction in ("review", "bool_review")
    cases = [(strong, weak, Decision.REVIEW), (weak, strong, Decision.REVIEW if both_review else Decision.SAFE),
             (strong, {**strong, "tags": {"Name": "new"}}, Decision.SAFE)]
    if isinstance(default, (bool, int, str, list)):
        cases.append((settings(kind, path, None), settings(kind, path, default), Decision.SAFE))
    for old, new, expected in cases:
        # In HCL files, writing a ForceNew attribute explicitly (even its default) is flagged as replacement.
        replaces_in_files = (kind, path) in {
            ("aws_db_instance", "kms_key_id"), ("aws_ebs_volume", "kms_key_id"),
            ("aws_ecr_repository", "encryption_configuration.encryption_type"),
            ("aws_ecr_repository", "encryption_configuration.kms_key"),
            ("aws_instance", "root_block_device.kms_key_id"),
        } and expected is Decision.SAFE and old != new and "tags" not in new
        assert answer(tmp_path, resource(kind, old), resource(kind, new)) is (
            Decision.REVIEW if replaces_in_files else expected
        )
        plan = plan_of(kind, old, new)
        assert decision(plan) is expected
        assert "private-key-value" not in json.dumps(reduce_plan(plan))


@pytest.mark.parametrize("head,value", [
    ("variable \"on\" { default = FLAG }\n", "var.on"),
    ("locals { on = FLAG }\n", "local.on"),
    ("for_each = { prod = FLAG }", "each.value"),
    ("count = FLAG ? 1 : 2", "count.index == 0"),
])
def test_indirect(tmp_path, head, value):
    body = 'resource "aws_kms_key" "x" {\n'
    text = (head + body if head.endswith("\n") else body + head) + f"\nenable_key_rotation = {value}\n}}"
    old = text.replace("FLAG", "true")
    assert answer(tmp_path, old, text.replace("FLAG", "false")) is Decision.REVIEW
    assert answer(tmp_path, old, old.replace("enable_key", 'description = "new"\nenable_key')) is Decision.SAFE


def test_moved_into_module(tmp_path):
    folder = tmp_path / "after" / "keys"
    folder.mkdir(parents=True)
    (folder / "main.tf").write_text('resource "aws_kms_key" "y" { is_enabled = false }')
    new = 'module "keys" { source = "./keys" }\nmoved {\n from = aws_kms_key.x\n to = module.keys.aws_kms_key.y\n}'
    assert answer(tmp_path, 'resource "aws_kms_key" "x" { is_enabled = true }', new) is Decision.REVIEW


def test_replacement_and_unknown():
    old = {"kms_key_id": "private-key-value"}
    plan = plan_of("aws_ebs_volume", old, {"kms_key_id": "other"}, actions=["delete", "create"])
    assert decision(plan) is Decision.REVIEW
    assert "private-key-value" not in json.dumps(reduce_plan(plan))
    for item in (plan, reduce_plan(plan)):
        assert any("aws_ebs_volume.x" in d.message and "KMS key id" in d.message for d in diff_of(item).after.diagnostics)
    for field, expected in (("encrypted", Decision.REVIEW), ("size", Decision.SAFE)):
        mask = {"root_block_device": [{field: True}]}
        assert decision(plan_of("aws_instance", {}, {}, after_unknown=mask)) is expected


def test_disk_order_and_unknown_default(tmp_path):
    def disk(name, encrypted):
        return f'ebs_block_device {{\n device_name = "{name}"\n encrypted = {encrypted}\n}}\n'

    def instance(body):
        return 'resource "aws_instance" "x" {\n associate_public_ip_address = false\n' + body + '}'

    left, right = disk("a", "true"), disk("b", "false")
    assert answer(tmp_path, instance(left + right), instance(right + left)) is Decision.SAFE
    assert answer(tmp_path, instance(left + right), instance(right + disk("a", "false"))) is Decision.REVIEW
    # aws_ebs_volume.encrypted is ForceNew: any change (including None -> True) requires review.
    for old, new, expected in ((None, False, Decision.REVIEW), (None, True, Decision.REVIEW), (True, None, Decision.REVIEW)):
        old, new = ({} if value is None else {"encrypted": value} for value in (old, new))
        assert decision(plan_of("aws_ebs_volume", old, new)) is expected


def test_only_changes_to_the_input_matter(tmp_path):
    old = '''variable "on" { default = true }
variable "size" { default = 10 }
locals { encrypt = var.on }
resource "aws_instance" "x" {
  associate_public_ip_address = false
  root_block_device {
    encrypted = local.encrypt
    volume_size = var.size
  }
}'''
    assert answer(tmp_path, old, old.replace("10", "20")) is Decision.SAFE
    assert answer(tmp_path, old, old.replace("true", "false")) is Decision.REVIEW


def test_duplicate_and_renamed(tmp_path):
    old = 'resource "aws_kms_key" "x" { enable_key_rotation = true }\n'
    weak = old.replace("true", "false")
    assert answer(tmp_path, old + old, weak + old) is Decision.REVIEW
    move = 'moved {\n from = aws_kms_key.x\n to = aws_kms_key.y\n}\n'
    assert answer(tmp_path, old, move + weak.replace('"x"', '"y"')) is Decision.REVIEW


def test_unknown_in_proposed_values():
    plan = plan_of("aws_kms_key", {}, {})
    plan["proposed_unknown"] = copy.deepcopy(plan["planned_values"])
    plan["proposed_unknown"]["root_module"]["resources"][0]["values"] = {"is_enabled": True}
    assert decision(plan) is Decision.REVIEW


def test_no_review_for_a_new_or_removed_resource():
    for actions in (["create"], ["delete"]):
        plan = plan_of("aws_kms_key", {"is_enabled": True}, {"is_enabled": False}, actions=actions)
        assert "blastradius_protection_review" not in json.dumps(reduce_plan(plan))


def test_retention_defaults(tmp_path):
    text = '''variable "days" { default = 14 }
resource "aws_cloudwatch_log_group" "x" { retention_in_days = var.days }'''
    assert answer(tmp_path, text, text.replace("14", "30")) is Decision.SAFE
    assert answer(tmp_path, text, text.replace("14", "7")) is Decision.REVIEW
    assert decision(plan_of("aws_cloudwatch_log_group", {}, {"retention_in_days": 30})) is Decision.REVIEW


def test_a_key_reference_requires_review_on_existing_topic(tmp_path):
    old = 'resource "aws_kms_key" "k" {}\nresource "aws_sns_topic" "x" {}'
    new = old[:-1] + ' kms_master_key_id = aws_kms_key.k.id }'
    assert answer(tmp_path, old, new) is Decision.REVIEW
    assert answer(tmp_path, new, old) is Decision.REVIEW


def test_queue_switches_to_kms():
    old = {"sqs_managed_sse_enabled": True}
    new = {"sqs_managed_sse_enabled": False, "kms_master_key_id": "alias/queue"}
    assert decision(plan_of("aws_sqs_queue", old, new)) is Decision.REVIEW
    assert decision(plan_of("aws_sqs_queue", new, old)) is Decision.REVIEW


def test_recovery_of_a_table_that_is_not_read(tmp_path):
    def table(on, days=""):
        return f'resource "aws_dynamodb_table" "x" {{\n  name = "x"\n  point_in_time_recovery {{\n    enabled = {on}\n{days}  }}\n}}\n'
    assert answer(tmp_path, table("false"), table("true")) is Decision.SAFE
    assert answer(tmp_path, table("true"), table("false")) is Decision.REVIEW
    assert answer(tmp_path, table("true", "    recovery_period_in_days = 30\n"), table("true", "    recovery_period_in_days = 2\n")) is Decision.REVIEW


KEY = "aws_kms_key.k"
OF_THE_KEY = {"references": [f"{KEY}.arn", KEY]}


@pytest.mark.parametrize("old, expression, expected", [
    ({}, OF_THE_KEY, Decision.SAFE),
    ({"kms_key_id": ""}, OF_THE_KEY, Decision.SAFE),
    ({"kms_key_id": "another"}, OF_THE_KEY, Decision.REVIEW),
    ({}, {"references": ["var.encrypt", *OF_THE_KEY["references"]]}, Decision.REVIEW),   # it can end up without one
    ({}, {"references": ["data.external.k.result"]}, Decision.REVIEW),
    ({}, {}, Decision.REVIEW),
    ({}, {"references": [f"{KEY}.is_enabled", *OF_THE_KEY["references"]]}, Decision.REVIEW),
    ({}, {"references": [f"{KEY}.description", KEY]}, Decision.REVIEW),
    ({}, {"references": [f"{KEY}[0].arn", f"{KEY}[0]", KEY]}, Decision.SAFE),   # length(key) > 0 ? key[0].arn : null
], ids=["first", "empty", "another", "condition", "other-source", "not-told", "asks-the-key", "no-name", "length"])
@pytest.mark.parametrize("kind", ["aws_redshift_cluster"])
def test_a_first_key_made_in_the_same_plan(kind, old, expression, expected):
    base = {"name": "x", "publicly_accessible": False}
    plan = plan_of(kind, {**base, **old}, base, after_unknown={"kms_key_id": True})
    added(plan, "aws_kms_key", None, {"enable_key_rotation": True}, actions=["create"], after_unknown={"arn": True})
    plan["resource_changes"][-1].update(address=KEY, name="k")
    plan["planned_values"]["root_module"]["resources"][-1].update(address=KEY, name="k")
    plan["prior_state"]["values"]["root_module"]["resources"].pop()
    plan["configuration"]["root_module"] = {"resources": [
        {"address": f"{kind}.x", "mode": "managed", "type": kind, "name": "x", "expressions": {"kms_key_id": expression}},
        {"address": KEY, "mode": "managed", "type": "aws_kms_key", "name": "k", "expressions": {}}]}
    assert decision(plan) is expected
    assert decision(reduce_plan(plan)) is expected
    assert decision(reduce_plan(reduce_plan(plan))) is expected


@pytest.mark.parametrize("kind", ["aws_cloudwatch_log_group", "aws_secretsmanager_secret"])
def test_first_key_on_existing_log_group_or_secret_requires_review(kind):
    plan = plan_of(kind, {"name": "x"}, {"name": "x"}, after_unknown={"kms_key_id": True})
    added(plan, "aws_kms_key", None, {"enable_key_rotation": True}, actions=["create"], after_unknown={"arn": True})
    plan["resource_changes"][-1].update(address=KEY, name="k")
    plan["planned_values"]["root_module"]["resources"][-1].update(address=KEY, name="k")
    plan["prior_state"]["values"]["root_module"]["resources"].pop()
    plan["configuration"]["root_module"] = {"resources": [
        {"address": f"{kind}.x", "mode": "managed", "type": kind, "name": "x", "expressions": {"kms_key_id": OF_THE_KEY}},
        {"address": KEY, "mode": "managed", "type": "aws_kms_key", "name": "k", "expressions": {}}]}
    assert decision(plan) is Decision.REVIEW
    assert decision(reduce_plan(plan)) is Decision.REVIEW


def test_weaker_protection_aggregates_per_resource_and_explains_plainly(tmp_path):
    from blastradius.cli import json_payload
    from blastradius.graph.attack_paths import analyze
    from blastradius.graph.diff_engine import compare
    from blastradius.graph.graph_builder import build_graph
    from blastradius.parser.terraform_parser import parse_directory
    from blastradius.report import build_pr_comment
    from blastradius.security.decision import decide
    from blastradius.security.exposures import WEAKER_PROTECTION

    before = (
        'resource "aws_db_instance" "orders" {\n'
        '  publicly_accessible = false\n'
        '  backup_retention_period = 7\n'
        '  deletion_protection = true\n'
        '}\n'
    )
    after = (
        'resource "aws_db_instance" "orders" {\n'
        '  publicly_accessible = false\n'
        '  backup_retention_period = 0\n'
        '  deletion_protection = false\n'
        '}\n'
    )
    sides = []
    for name, text in (("before", before), ("after", after)):
        folder = tmp_path / name
        folder.mkdir()
        (folder / "main.tf").write_text(text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), name))
    diff = compare(*sides)
    res = decide(diff)
    assert res.decision is Decision.REVIEW
    weaker = [f for f in diff.new_findings if f.kind == WEAKER_PROTECTION]
    assert len(weaker) == 1
    assert weaker[0].resource == "aws_db_instance.orders"
    assert "automatic backups are switched off (before: 7)" in weaker[0].title
    assert "deletion protection is switched off" in weaker[0].title
    comment = build_pr_comment(diff, res)
    assert "automatic backups are switched off (before: 7)" in comment
    assert "only for what could be checked" in comment
    assert "[UNREAD_SETTING_CHANGED]" not in comment and diff.complete
    assert "resolve coverage diagnostics" not in comment.lower()
    payload = json_payload(diff, res)
    assert any(f["kind"] == WEAKER_PROTECTION for f in payload["new_findings"])


def test_preexisting_weaker_protection_is_not_a_new_finding(tmp_path):
    from blastradius.graph.attack_paths import analyze
    from blastradius.graph.diff_engine import compare
    from blastradius.graph.graph_builder import build_graph
    from blastradius.parser.terraform_parser import parse_directory
    from blastradius.security.decision import decide
    from blastradius.security.exposures import WEAKER_PROTECTION

    before = (
        'resource "aws_db_instance" "orders" {\n'
        '  publicly_accessible = false\n'
        '  backup_retention_period = 0\n'
        '  tags = { Env = "prod" }\n'
        '}\n'
    )
    after = before.replace('Env = "prod"', 'Env = "prod", Owner = "team"')
    sides = []
    for name, text in (("before", before), ("after", after)):
        folder = tmp_path / name
        folder.mkdir()
        (folder / "main.tf").write_text(text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), name))
    diff = compare(*sides)
    assert not any(f.kind == WEAKER_PROTECTION for f in diff.new_findings)
    assert decide(diff).decision is Decision.SAFE


def _files(tmp_path, before: str, after: str):
    from blastradius.graph.attack_paths import analyze
    from blastradius.graph.diff_engine import compare
    from blastradius.graph.graph_builder import build_graph
    from blastradius.parser.terraform_parser import parse_directory

    sides = []
    for name, text in (("before", before), ("after", after)):
        folder = tmp_path / name
        folder.mkdir()
        (folder / "main.tf").write_text(text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), name))
    return compare(*sides)


LOGS = 'resource "aws_cloudwatch_log_group" "l" {{\n  name = "l"\n  {}\n}}\n'


@pytest.mark.parametrize("before, after, says", [
    ("retention_in_days = 30", "retention_in_days = 7", "logs are kept for a shorter time (before 30, now 7)"),
    ("retention_in_days = 0", "retention_in_days = 7", "now 7, before without an end"),
    ("skip_destroy = true", "skip_destroy = false", "Terraform can now delete the log group"),
])
def test_a_known_weaker_value_is_a_finding(tmp_path, before, after, says):
    from blastradius.security.exposures import WEAKER_PROTECTION

    diff = _files(tmp_path, LOGS.format(before), LOGS.format(after))
    found = [f for f in diff.new_findings if f.kind == WEAKER_PROTECTION]
    assert len(found) == 1 and says in found[0].title
    assert diff.complete and diff.verdict.value == "SECURITY REGRESSION"


@pytest.mark.parametrize("before, after", [
    ("retention_in_days = 30", "retention_in_days = var.days"),   # the value is not known
    ("retention_in_days = 30", ""),                                 # the provider may keep the last value
    ("retention_in_days = 30", "retention_in_days = 0"),            # kept without an end, not shorter
    ('kms_key_id = "a"', 'kms_key_id = "b"'),
])
def test_an_unknown_effect_is_never_told_as_a_fact(tmp_path, before, after):
    from blastradius.security.decision import decide
    from blastradius.security.exposures import WEAKER_PROTECTION

    variable = 'variable "days" {}\n'
    diff = _files(tmp_path, variable + LOGS.format(before), variable + LOGS.format(after))
    assert decide(diff).decision is Decision.REVIEW and not diff.complete
    assert not any(f.kind == WEAKER_PROTECTION for f in diff.new_findings)
    assert any("may lose protection" in d.message for d in diff.after.diagnostics)
    from blastradius.report import build_pr_comment
    line = next(text for text in build_pr_comment(diff).splitlines() if "may lose protection" in text)
    assert line.count("aws\\_cloudwatch\\_log\\_group.l") == 1 and line.endswith("[UNREAD_SETTING_CHANGED]")


def test_a_plan_tells_the_same_as_the_files_and_a_reduced_plan_less(tmp_path):
    plan = plan_of("aws_db_instance", {"deletion_protection": True}, {"deletion_protection": False})
    assert any("deletion protection is switched off" in f.title for f in diff_of(plan).new_findings)
    reduced = diff_of(reduce_plan(plan))
    assert not reduced.complete and any("may lose protection" in d.message for d in reduced.after.diagnostics)
    unknown = plan_of("aws_db_instance", {"deletion_protection": True}, {}, after_unknown={"deletion_protection": True})
    assert any("may lose protection" in d.message for d in diff_of(unknown).after.diagnostics)


def test_every_setting_with_a_known_direction_has_plain_words():
    from blastradius.parser.protection import PLAIN, SETTINGS, protects_less

    values = [True, False, *range(0, 100, 7), "MUTABLE", "IMMUTABLE", "KMS", "AES256", "SecureString", "String", [], ["audit"]]
    for kind, rules in SETTINGS.items():
        for path, rule in rules.items():
            if any(protects_less(rule, a, b) for a in values for b in values):
                assert path in PLAIN, (kind, path)
                assert not any(protects_less(rule, a, b) and protects_less(rule, b, a) for a in values for b in values)


DISKS = 'resource "aws_instance" "x" {{\n  associate_public_ip_address = false\n{}}}\n'


def _disk(name, encrypted=""):
    return f'  ebs_block_device {{\n    device_name = "{name}"\n{encrypted}  }}\n'


def test_a_certain_loss_does_not_hide_an_open_point_of_another_disk(tmp_path):
    on, off = "    encrypted = true\n", "    encrypted = false\n"
    diff = _files(tmp_path, DISKS.format(_disk("a", on) + _disk("b", on)), DISKS.format(_disk("a", off) + _disk("b")))
    assert any("encryption of a disk is switched off" in f.title for f in diff.new_findings)
    assert not diff.complete and any("may lose protection" in d.message for d in diff.after.diagnostics)


def test_a_certain_loss_does_not_hide_the_variable_of_another_disk(tmp_path):
    def files(first, default):
        return (f'variable "enc" {{\n  default = {default}\n}}\n'
                + DISKS.format(_disk("a", f"    encrypted = {first}\n") + _disk("b", "    encrypted = var.enc\n")))

    diff = _files(tmp_path, files("true", "true"), files("false", "false"))
    assert any("encryption of a disk is switched off" in f.title for f in diff.new_findings)
    assert not diff.complete and any("may lose protection" in d.message for d in diff.after.diagnostics)


def test_a_local_with_a_plain_number_is_a_certain_value(tmp_path):
    text = "locals {{\n  days = {}\n}}\n" + LOGS.format("retention_in_days = local.days").replace("{", "{{").replace("}", "}}")
    diff = _files(tmp_path, text.format(30), text.format(7))
    assert diff.complete and any("before 30, now 7" in f.title for f in diff.new_findings)


def test_a_reduced_plan_never_calls_a_weaker_value_certain():
    hops = [{"metadata_options": [{"http_put_response_hop_limit": n, "http_tokens": "required"}]} for n in (2, 5)]
    plan = plan_of("aws_instance", *hops)
    assert any("credentials of its role" in f.title for f in diff_of(plan).new_findings)
    reduced = diff_of(reduce_plan(plan))
    assert not reduced.complete and not any(f.kind == "weaker_protection" for f in reduced.new_findings)


def test_the_default_of_a_variable_is_no_certain_value(tmp_path):
    text = 'variable "days" {{ default = {} }}\n' + LOGS.format("retention_in_days = var.days").replace("{", "{{").replace("}", "}}")
    diff = _files(tmp_path, text.format(30), text.format(7))
    assert not diff.complete and not any(f.kind == "weaker_protection" for f in diff.new_findings)
    assert any("may lose protection" in d.message for d in diff.after.diagnostics)


def test_sarif_names_the_verdict_and_a_weaker_setting_beside_a_critical_path(tmp_path):
    from pathlib import Path

    from blastradius.sarif import build_sarif

    examples = Path(__file__).resolve().parent.parent / "examples"
    safe, risky = ((examples / side / "main.tf").read_text(encoding="utf-8") for side in ("safe", "vulnerable"))
    start = 'resource "aws_instance" "web_server" {\n'
    assert start in safe
    options = "  metadata_options {{\n    http_put_response_hop_limit = {}\n  }}\n"
    diff = _files(tmp_path, safe.replace(start, start + options.format(1)), risky.replace(start, start + options.format(2)))
    run = build_sarif(diff)["runs"][0]
    assert run["properties"]["verdict"] == "SECURITY REGRESSION" and run["properties"]["decision"] == "BLOCK CHANGE"
    assert any(result["properties"].get("kind") == "weaker_protection" for result in run["results"])
