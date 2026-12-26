"""A type that opens nothing is quiet when new or untouched; a changed one needs review."""

import copy
from typing import Any

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.graph.diff_engine import CHANGED_SETTING
from blastradius.parser.coverage import INERT_TYPES, PLAN_INERT_TYPES
from blastradius.parser.plan_defaults import settled_by_files
from blastradius.parser.plan_parser import parse_plan
from blastradius.parser.tracked import SECRET_TYPES, TRACKED_SETTINGS
from blastradius.parser.terraform_parser import parse_directory
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import Decision, decide

BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "blast-b"\n}\n'


def block(kind: str, body: str) -> str:
    return f'resource "{kind}" "x" {{\n{body}\n}}\n'


TABLE = 'name = "t"\nbilling_mode = "PAY_PER_REQUEST"\nhash_key = "id"\nattribute {\n  name = "id"\n  type = "S"\n}\n'
VERSIONING = 'bucket = aws_s3_bucket.b.id\nversioning_configuration {\n  status = "%s"\n}'
EXPIRY = ('bucket = aws_s3_bucket.b.id\nrule {\n  id = "a"\n  status = "Enabled"\n  filter {}\n'
          '  expiration {\n    days = %s\n  }\n}')
def result(tmp_path, before: str, after: str):
    sides = []
    for name, text in (("before", before), ("after", after)):
        folder = tmp_path / name
        folder.mkdir()
        (folder / "main.tf").write_text(text, "utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), name))
    diff = compare(*sides)
    return decide(diff).decision, [d.resource for d in diff.after.diagnostics if d.code == CHANGED_SETTING]


SECRET = 'resource "aws_secretsmanager_secret" "s" {\n  name = "s"\n}\n'
VERSION = "aws_secretsmanager_secret_version"


def test_a_reduced_plan_holds_nothing_of_a_secret():
    row = {"address": f"{VERSION}.x", "mode": "managed", "type": VERSION, "name": "x"}
    values = {"secret_id": "arn:aws:secretsmanager:eu-central-1:1:secret:s", "secret_string": "hunter2"}
    side = {"root_module": {"resources": [{**row, "values": values, "sensitive_values": {"secret_string": True}}]}}
    changes = [{**row, "change": {"actions": ["update"], "before": values, "after": values}}]
    once = reduce_plan({"format_version": "1.2", "planned_values": side, "prior_state": {"values": side}, "resource_changes": changes})
    kept = once["planned_values"]["root_module"]["resources"][0]["values"]
    assert kept == {"secret_id": values["secret_id"]} and "hunter2" not in str(once) and TRACKED_SETTINGS not in str(once)
    marked = {"secret_id": True, "secret_string": True}
    side["root_module"]["resources"][0]["sensitive_values"] = marked
    changes[0]["change"].update(before_sensitive=marked, after_sensitive=marked)
    again = reduce_plan({"format_version": "1.2", "planned_values": side, "prior_state": {"values": side}, "resource_changes": changes})
    assert "arn:aws" not in str(again) and "hunter2" not in str(again)


FILE_CASES = {
    "aws_dynamodb_table": TABLE, "aws_ecs_cluster": 'name = "c"', "aws_s3_bucket_versioning": VERSIONING % "Enabled",
    "aws_s3_bucket_lifecycle_configuration": EXPIRY % 365, VERSION: 'secret_id = "prod/db"\nsecret_string = "x"'}


@pytest.mark.parametrize("kind", FILE_CASES)
def test_files_do_not_say_what_happens_to_a_resource(tmp_path, kind):
    """So only tags and a new resource that is empty are quiet there, as for every type that is not read."""
    text = BUCKET + block(kind, FILE_CASES[kind]) + 'resource "aws_sns_topic" "t" {\n  name = "t"\n}\n'
    queue = 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n'
    open_queue = queue.replace('"q"\n}', '"q"\n  policy = "{}"\n}')
    # Versioning that is switched on only protects data, whichever bucket it is for (tests/test_stronger_settings.py).
    # A new table that is empty and private holds nothing yet (tests/test_fewer_reviews.py).
    cases = [(BUCKET, text, Decision.SAFE if kind in ("aws_s3_bucket_versioning", "aws_dynamodb_table") else Decision.REVIEW), (text, text + queue, Decision.SAFE), (text, text + open_queue, Decision.REVIEW), (text, BUCKET, Decision.REVIEW),
             (text, text.replace('name = "t"\n}', 'name = "t"\n  tags = {\n    A = "a"\n  }\n}'), Decision.SAFE)]
    for number, (before, after, expected) in enumerate(cases):
        (tmp_path / str(number)).mkdir()
        assert result(tmp_path / str(number), before, after)[0] is expected, number


def test_every_type_has_one_place():
    assert not PLAN_INERT_TYPES & INERT_TYPES
    assert {"aws_s3_bucket_versioning", "random_uuid", VERSION} <= PLAN_INERT_TYPES


def test_a_command_that_runs_more_often(tmp_path):
    def text(names):
        return 'resource "terraform_data" "m" {\n  for_each = toset([%s])\n  provisioner "local-exec" {\n    command = "./migrate.sh ${each.key}"\n  }\n}\n' % names

    assert result(tmp_path, BUCKET + text('"staging"'), BUCKET + text('"staging", "production"'))[0] is not Decision.SAFE


@pytest.mark.parametrize("empty", [False, True])
@pytest.mark.parametrize("change", [{"actions": ["no-op"], "importing": {"id": "t"}}, {"actions": ["update"], "importing": {"id": "t"}}])
def test_an_imported_table_in_a_plan(change, empty):
    row = {"address": "aws_dynamodb_table.x", "mode": "managed", "type": "aws_dynamodb_table", "name": "x"}
    queue = {"address": "aws_sqs_queue.q", "mode": "managed", "type": "aws_sqs_queue", "name": "q", "values": {"name": "q"}}
    values = {"name": "t", "point_in_time_recovery": [{"enabled": False}]}
    plan = {"format_version": "1.2", "complete": True, "prior_state": {"values": {"root_module": {"resources": [queue]}}},
            "planned_values": {"root_module": {"resources": [queue, {**row, "values": values}]}},
            "resource_changes": [{**row, "change": {**change, "before": values, "after": values}}]}
    if empty:   # nothing is managed yet, so there is no prior state
        del plan["prior_state"]
        plan["planned_values"]["root_module"]["resources"].pop(0)
    for data in (plan, reduce_plan(plan)):
        diff = compare(*(analyze(build_graph(parse_plan(copy.deepcopy(data), s)), s) for s in ("before", "after")))
        assert [d.resource for d in diff.after.diagnostics if d.code == CHANGED_SETTING] == ["aws_dynamodb_table.x"]


def test_an_unread_bucket_expression_that_changes(tmp_path):
    def text(bucket):
        return ('variable "other" {\n  default = null\n}\n' + BUCKET + BUCKET.replace('"b"', '"c"').replace("blast-b", "blast-c")
                + 'resource "aws_kms_key" "k" {}\n' + block(
            "aws_s3_bucket_server_side_encryption_configuration",
            f"bucket = coalesce(var.other, aws_s3_bucket.{bucket}.id)\nrule {{\n  apply_server_side_encryption_by_default {{\n"
            '    sse_algorithm = "aws:kms"\n    kms_master_key_id = aws_kms_key.k.arn\n  }\n}'))

    assert result(tmp_path, text("b"), text("c"))[0] is Decision.REVIEW
    (tmp_path / "again").mkdir()
    assert result(tmp_path / "again", text("b"), text("b") + 'resource "aws_sqs_queue" "q" {\n  name = "q"\n}\n')[0] is Decision.SAFE


VALUES: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {
    "aws_dynamodb_table": ({"point_in_time_recovery": [{"enabled": True}]}, {"point_in_time_recovery": [{"enabled": False}]}),
    "aws_kinesis_stream": ({"encryption_type": "KMS"}, {"encryption_type": "NONE"}),
    "aws_s3_bucket_versioning": ({"versioning_configuration": [{"status": "Enabled"}]},
                                 {"versioning_configuration": [{"status": "Suspended"}]}),
    "aws_s3_bucket_logging": ({"target_bucket": "a"}, {"target_bucket": "b"}),
    "aws_s3_bucket_lifecycle_configuration": ({"rule": [{"expiration": [{"days": 365}]}]},
                                              {"rule": [{"expiration": [{"days": 1}]}]}),
}


def plan_decision(kind: str, before: dict[str, Any], after: dict[str, Any], sensitive: Any = None,
                  actions: tuple[str, ...] = ("update",)) -> Decision:
    address = f'module.m.{kind}.x["a"]'
    row = {"address": address, "mode": "managed", "type": kind, "name": "x", "index": "a"}

    def side(values):
        return {"root_module": {"child_modules": [{"address": "module.m", "resources": [
            {**row, "values": values, "sensitive_values": sensitive or {}}]}]}}

    plan = {"format_version": "1.2", "complete": True, "planned_values": side(after), "prior_state": {"values": side(before)},
            "resource_changes": [{**row, "change": {"actions": list(actions), "before": before, "after": after}}]}

    def look(data):
        return decide(compare(*(analyze(build_graph(parse_plan(copy.deepcopy(data), s)), s) for s in ("before", "after")))).decision

    assert look(plan) is look(reduce_plan(plan)) or sensitive
    return look(reduce_plan(plan))


def test_the_reduced_plan_holds_a_digest_and_no_settings():
    row = {"address": "aws_dynamodb_table.x", "mode": "managed", "type": "aws_dynamodb_table", "name": "x"}
    values = {"name": "internal-orders", "replica": [{"region_name": "us-west-2"}]}
    side = {"root_module": {"resources": [{**row, "values": values}]}}
    once = reduce_plan({"format_version": "1.2", "planned_values": side, "prior_state": {"values": side}, "resource_changes": []})
    assert list(once["planned_values"]["root_module"]["resources"][0]["values"]) == [TRACKED_SETTINGS]
    assert "internal-orders" not in str(once) and reduce_plan(once) == once


@pytest.mark.parametrize("kind", sorted(PLAN_INERT_TYPES))
def test_in_a_plan(kind):
    old, new = VALUES.get(kind, ({"name": "a", "parameter": [{"value": "1"}]}, {"name": "a", "parameter": [{"value": "0"}]}))
    assert plan_decision(kind, old, new) is Decision.REVIEW
    assert plan_decision(kind, {**old, "tags": {"a": "1"}}, {**old, "tags": {"a": "2"}}) is Decision.REVIEW
    only_capacity = plan_decision(kind, {**old, "read_capacity": 1}, {**old, "read_capacity": 2})
    assert only_capacity is (Decision.REVIEW if kind in SECRET_TYPES else Decision.SAFE)
    assert plan_decision(kind, old, old, actions=("no-op",)) is Decision.SAFE
    assert plan_decision(kind, old, old, actions=("delete", "create")) is Decision.REVIEW
    assert plan_decision(kind, old, old, actions=("create", "delete")) is Decision.REVIEW
    # An older `plan_export` left these settings out, and a hidden one cannot be compared.
    assert plan_decision(kind, {}, {}) is Decision.REVIEW
    assert plan_decision(kind, old, new, sensitive=dict.fromkeys(old, True)) is Decision.REVIEW


KIND = "aws_s3_bucket_lifecycle_configuration"
PARTS = {"aws_s3_bucket": (KIND, "bucket", "bucket"), "aws_secretsmanager_secret": (VERSION, "secret_id", "id")}


def new_part(tmp_path, parent: str, named, written: str, others=(), **detail) -> bool:
    """Whether a new setting of a new bucket or secret asks for review, with a plan and its files."""
    kind, setting, identity = PARTS[parent]

    def row(kind, name, values):
        return {"address": f"{kind}.{name}", "mode": "managed", "type": kind, "name": name, "values": values}

    old = [row("aws_sqs_queue", "q", {"name": "q"}), *(row(parent, name, {identity: f"blast-{name}"}) for name in others)]
    new = [row(parent, "b", {identity: "blast-new"}), row(kind, "x", {"rule": 1, **({setting: named} if named else {})})]
    plan = {"format_version": "1.2", "complete": True, "planned_values": {"root_module": {"resources": [*old, *new]}},
            "prior_state": {"values": {"root_module": {"resources": old}}},
            "resource_changes": [{**{k: v for k, v in r.items() if k != "values"}, "change": {
                "actions": ["create"], "before": None, "after": r["values"], "after_unknown": {}, **(detail if r is new[0] else {})}}
                for r in new]}
    (tmp_path / "main.tf").write_text(f'resource "{parent}" "b" {{}}\n' + block(kind, f"{setting} = {written}"), "utf-8")
    answers = set()
    for data in (plan, reduce_plan(plan)):
        before, after = parse_plan(copy.deepcopy(data), "before"), parse_plan(copy.deepcopy(data), "after")
        diff = compare(analyze(build_graph(before)), analyze(build_graph(settled_by_files(after, parse_directory(tmp_path)))))
        answers.add(any(d.code == CHANGED_SETTING for d in diff.after.diagnostics))
    assert len(answers) == 1
    return answers.pop()


@pytest.mark.parametrize("parent", PARTS)
def test_a_new_setting_belongs_to_what_the_plan_makes(tmp_path, parent):
    own = f"{parent}.b.id"
    assert new_part(tmp_path, parent, "blast-new", own) is False
    assert new_part(tmp_path, parent, None, own) is False
    assert new_part(tmp_path, parent, "somewhere-else", '"somewhere-else"') is True
    for doubt in (f"data.{parent}.d.id", f"coalesce(var.other, {own})", f'replace({own}, "new", "old")', "var.other"):
        assert new_part(tmp_path, parent, None, doubt) is True, doubt
    assert new_part(tmp_path, parent, None, own, others=("c",)) is True            # another one exists
    assert new_part(tmp_path, parent, "blast-new", own, importing={"id": "a"}) is True   # it exists already


@pytest.mark.parametrize("written, expected", [
    ("aws_iam_policy.app.arn", []), ('replace(aws_iam_policy.app.arn, "app", "admin")', ["policy_arn"])])
def test_a_link_that_the_plan_does_not_show_in_full(tmp_path, written, expected):
    def row(kind, name, values):
        return {"address": f"{kind}.{name}", "mode": "managed", "type": kind, "name": name, "values": values}

    document = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"arn:aws:sqs:eu-central-1:1:q"}]}'
    trust = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"ec2.amazonaws.com"}}]}'
    kept = [row("aws_iam_role", "app", {"name": "app", "assume_role_policy": trust}), row("aws_sqs_queue", "q", {"name": "q"})]
    policy, attached = row("aws_iam_policy", "app", {"name": "app", "policy": document}), row(
        "aws_iam_role_policy_attachment", "app", {"role": "app"})
    plan = {"format_version": "1.2", "complete": True, "planned_values": {"root_module": {"resources": [*kept, policy, attached]}},
            "prior_state": {"values": {"root_module": {"resources": kept}}},
            "configuration": {"root_module": {"resources": [
                {**{k: v for k, v in r.items() if k != "values"}, "expressions": {} if r is not attached else {
                    "role": {"references": ["aws_iam_role.app.name", "aws_iam_role.app"]},
                    "policy_arn": {"references": ["aws_iam_policy.app.arn", "aws_iam_policy.app"]}}} for r in [*kept, policy, attached]]}},
            "resource_changes": [{**{k: v for k, v in r.items() if k != "values"}, "change": {
                "actions": ["create"], "before": None, "after": r["values"],
                "after_unknown": {"policy_arn": True} if r is attached else {"arn": True}}} for r in (policy, attached)]}
    (tmp_path / "main.tf").write_text('resource "aws_iam_role_policy_attachment" "app" {\n  role = aws_iam_role.app.name\n'
                                      f'  policy_arn = {written}\n}}\n', "utf-8")
    after = settled_by_files(parse_plan(plan, "after"), parse_directory(tmp_path))
    diff = compare(analyze(build_graph(parse_plan(plan, "before"))), analyze(build_graph(after)))
    assert [d.attribute for d in diff.after.diagnostics if d.blocks_analysis] == expected
    assert decide(diff).decision is Decision.REVIEW   # the new permission itself


@pytest.mark.parametrize("written, expected", [
    ("aws_security_group.app.id", []), ('sort([aws_security_group.app.id, "sg-0123456789abcdef0"])[0]', ["security_group_id"])])
@pytest.mark.parametrize("kind", ["aws_vpc_security_group_ingress_rule", "aws_security_group_rule"])
def test_a_rule_for_a_group_that_the_plan_does_not_show_in_full(tmp_path, kind, written, expected):
    group = {"address": "aws_security_group.app", "mode": "managed", "type": "aws_security_group", "name": "app"}
    rule = {"address": f"{kind}.app", "mode": "managed", "type": kind, "name": "app"}
    ports = {"from_port": 5432, "to_port": 5432}
    values = {**ports, "ip_protocol": "tcp", "cidr_ipv4": "10.0.0.0/8"} if "vpc" in kind else {
        **ports, "type": "ingress", "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"]}
    plan = {"format_version": "1.2", "terraform_version": "1.9.0", "complete": True, "planned_values": {"root_module": {"resources": [
                {**group, "values": {"name": "app"}}, {**rule, "values": values}]}},
            "configuration": {"root_module": {"resources": [{**group, "expressions": {}}, {**rule, "expressions": {
                "security_group_id": {"references": ["aws_security_group.app.id", "aws_security_group.app"]}}}]}},
            "resource_changes": [
                {**group, "change": {"actions": ["create"], "before": None, "after": {"name": "app"}, "after_unknown": {"id": True, "ingress": True}}},
                {**rule, "change": {"actions": ["create"], "before": None, "after": values, "after_unknown": {"security_group_id": True}}}]}
    (tmp_path / "main.tf").write_text(f'resource "{kind}" "app" {{\n  security_group_id = {written}\n}}\n', "utf-8")
    for data in (plan, reduce_plan(plan)):
        after = analyze(build_graph(settled_by_files(parse_plan(copy.deepcopy(data), "after"), parse_directory(tmp_path))))
        assert [d.attribute for d in after.diagnostics if d.blocks_analysis] == expected


def new_resource(kind, values, sensitive=None, unknown=None) -> list[bool]:
    """Whether a new resource asks for review, with a full and a reduced plan."""
    row = {"address": f"{kind}.x", "mode": "managed", "type": kind, "name": "x"}
    marked = sensitive or {}
    plan = {"format_version": "1.2", "complete": True, "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {"root_module": {"resources": [{**row, "values": values, "sensitive_values": marked}]}},
            "resource_changes": [{**row, "change": {"actions": ["create"], "before": None, "after": values, "after_unknown": unknown or {},
                                                    "after_sensitive": marked}}]}
    found = []
    for data in (plan, reduce_plan(plan)):
        diff = compare(*(analyze(build_graph(parse_plan(copy.deepcopy(data), s)), s) for s in ("before", "after")))
        found.append(any(d.code == CHANGED_SETTING for d in diff.after.diagnostics))
    return found


@pytest.mark.parametrize("source, expected", [
    ({"restore_source_name": None, "import_table": []}, False), ({"restore_source_name": "prod", "restore_to_latest_time": True}, True),
    ({"import_table": [{"input_format": "CSV"}]}, True)])
def test_a_new_table_with_data_that_exists(source, expected):
    assert new_resource("aws_dynamodb_table", {"name": "t", **source}) == [expected, expected]
    if expected:   # the reduced plan leaves a hidden setting out, and may not call the table empty then
        assert new_resource("aws_dynamodb_table", {"name": "t", **source}, dict.fromkeys(source, True)) == [True, True]


def test_a_new_table_with_a_source_that_is_not_known_yet():
    assert new_resource("aws_dynamodb_table", {"name": "t"}, unknown={"restore_source_name": True, "arn": True}) == [True, True]
    assert new_resource("aws_dynamodb_table", {"name": "t"}, unknown={"arn": True, "import_table": []}) == [False, False]


def test_which_new_types_are_quiet():
    """The others act on what exists, belong to something, or write over one with the same name."""
    quiet = {kind for kind in PLAN_INERT_TYPES if new_resource(kind, {"name": "t"}) == [False, False]}
    assert {kind for kind in quiet if kind.startswith("aws_")} == {
        "aws_dynamodb_table", "aws_kinesis_stream", "aws_ecs_cluster", "aws_cloudwatch_log_stream",
        "aws_elasticache_subnet_group", "aws_elasticache_parameter_group", "aws_rds_cluster_parameter_group",
        "aws_redshift_subnet_group", "aws_resourcegroups_group"}
