"""Plans written by real Terraform, see `data/real_plans/README.md`. Hand-written plans miss what Terraform really writes."""

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from blastradius.plan_export import reduce_plan
from blastradius.security.decision import Decision, decide
from tests.test_harmless_changes import diff_of

DATA = Path(__file__).parent / "data" / "real_plans"
PLANS = sorted(path.stem for path in DATA.glob("*.json"))
EXPECTED = {
    "bucket_replaced_p6": Decision.REVIEW,
    "bucket_replaced_p5": Decision.REVIEW,
    "db_replaced_p6": Decision.REVIEW,
    "db_class_p5": Decision.SAFE,
    "moved_into_module_p6": Decision.SAFE,
    "removed_destroy_p5": Decision.REVIEW,
    "db_removed_p6": Decision.REVIEW,
    # Tags of `for_each`, `count` and module resources: the plan lists every instance.
    "tag_for_each_p6": Decision.SAFE,
    "tag_module_p5": Decision.SAFE,
    "tag_for_each_condition_p6": Decision.REVIEW,
    "tag_count_and_open_p5": Decision.REVIEW,
    # `removed` with `destroy = false`: the resource stays in AWS.
    "forget_sg_p6": Decision.SAFE,
    "forget_db_p5": Decision.REVIEW,
    "forget_and_open_p6": Decision.REVIEW,
    # `import` of an existing resource.
    "import_noop_p5": Decision.SAFE,
    "import_changed_p6": Decision.REVIEW,
    "import_and_public_p5": Decision.REVIEW,
    # A replaced security group holds no data: a note.
    "group_description_p6": Decision.SAFE,
    "group_vpc_p5": Decision.SAFE,
    "group_description_and_open_p6": Decision.REVIEW,
}


def load(name):
    return json.loads((DATA / f"{name}.json").read_text("utf-8"))


def cli(plan, tmp_path, output="json"):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    return subprocess.run([sys.executable, "-m", "blastradius.cli", "--plan", str(path), "--format", output],
                          capture_output=True, text=True, timeout=300)


def test_the_test_data_is_small_and_has_no_credentials():
    texts = [path.read_text("utf-8") for path in DATA.glob("*.json")]
    assert sum(map(len, texts)) < 300_000
    assert not any(word in text for text in texts for word in ("access_key", "secret_key", "/home/"))


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_answer(name):
    plan = load(name)
    assert decide(diff_of(plan)).decision is EXPECTED[name]
    assert decide(diff_of(reduce_plan(copy.deepcopy(plan)))).decision is EXPECTED[name]


@pytest.mark.parametrize("version", ["p5", "p6"])
def test_a_replaced_bucket_with_unknown_nested_settings(version, tmp_path):
    plan = load(f"bucket_replaced_{version}")
    change = next(c for c in plan["resource_changes"] if c["address"] == "aws_s3_bucket.cust")["change"]
    assert change["actions"] == ["delete", "create"] and change["after_unknown"]["lifecycle_rule"] is True
    result = cli(plan, tmp_path)
    assert result.returncode == 0, result.stderr[-2000:]
    report = json.loads(result.stdout)
    assert report["decision"] == Decision.REVIEW.value
    assert "aws_s3_bucket.cust is replaced" in [f["title"] for f in report["new_findings"]]


def test_a_new_region_of_the_provider_is_not_in_the_plan():
    """`docs/cli.md`: only the files show it, so git mode with `--plan` is needed."""
    plan = load("region_changed_p6")
    assert {tuple(c["change"]["actions"]) for c in plan["resource_changes"]} == {("no-op",)}


@pytest.mark.parametrize("output", ["json", "pr", "sarif"])
@pytest.mark.parametrize("name", ["sensitive_tag_p6", "db_replaced_p6", "forget_db_p5"])
def test_sensitive_values_reach_no_report(name, output, tmp_path):
    plan = load(name)
    assert "placeholder-sensitive" in json.dumps(plan)
    assert "placeholder-sensitive" not in json.dumps(reduce_plan(copy.deepcopy(plan)))
    result = cli(plan, tmp_path, output)
    assert result.returncode in (0, 1), result.stderr[-2000:]
    assert "placeholder-sensitive" not in result.stdout + result.stderr


def _unknown_blocks(plan):
    """The plan again, with each nested block not known: the whole block, its first element, one setting in it."""
    for i, entry in enumerate(plan["resource_changes"]):
        after = entry["change"].get("after")
        for name, value in (after or {}).items():
            if not (isinstance(value, list) and value and all(isinstance(item, dict) for item in value)):
                continue
            for how in ("block", "element", "setting"):
                changed = copy.deepcopy(plan)
                change = changed["resource_changes"][i]["change"]
                unknown = change["after_unknown"] = dict(change.get("after_unknown") or {})
                rest: list[dict] = [{} for _ in value[1:]]
                if how == "block":
                    del change["after"][name]
                    unknown[name] = True
                elif how == "element":
                    change["after"][name][0] = None
                    unknown[name] = [True, *rest]
                elif value[0]:
                    key = sorted(value[0])[0]
                    del change["after"][name][0][key]
                    unknown[name] = [{key: True}, *rest]
                yield f"{entry['address']}.{name}:{how}", changed


@pytest.mark.parametrize("name", PLANS)
def test_unknown_nested_blocks_never_stop_the_check(name):
    for label, plan in _unknown_blocks(load(name)):
        for side in (plan, reduce_plan(copy.deepcopy(plan))):
            assert decide(diff_of(side)).decision in Decision, label


def notes(name):
    return {(d.code, d.resource, d.blocks_analysis) for d in diff_of(load(name)).after.diagnostics
            if d.code in ("NO_LONGER_MANAGED", "IMPORTED_UNCHANGED", "UNREAD_SETTING_CHANGED", "GROUP_REPLACED")}


@pytest.mark.parametrize(("name", "expected"), [
    ("forget_sg_p6", {("NO_LONGER_MANAGED", "aws_security_group.adm", False)}),
    ("forget_db_p5", {("NO_LONGER_MANAGED", "aws_db_instance.db", True)}),
    ("forget_and_open_p6", {("NO_LONGER_MANAGED", "aws_cloudwatch_log_group.g", True)}),
    ("import_noop_p5", {("IMPORTED_UNCHANGED", "aws_cloudwatch_log_group.imp", False)}),
    ("import_changed_p6", {("UNREAD_SETTING_CHANGED", "aws_cloudwatch_log_group.imp", True)}),
    ("group_description_p6", {("GROUP_REPLACED", "aws_security_group.adm", False)}),
    ("group_vpc_p5", {("GROUP_REPLACED", "aws_security_group.adm", False)}),
])
def test_a_note_names_the_resource(name, expected):
    assert notes(name) == expected


def test_a_resource_that_terraform_forgets_still_exists_in_aws():
    diff = diff_of(load("forget_sg_p6"))
    assert "aws_security_group.adm" in diff.after.graph
    assert not diff.new_findings


def test_an_open_group_beside_a_forgotten_one_is_still_found():
    assert any("aws_security_group.adm" in f.resource for f in diff_of(load("forget_and_open_p6")).new_findings)


def test_the_note_on_a_replaced_group_names_the_setting():
    [note] = [d for d in diff_of(load("group_vpc_p5")).after.diagnostics if d.code == "GROUP_REPLACED"]
    assert note.message == ("aws_security_group.adm is replaced because its vpc_id changed. "
                            "Deleting the old group fails or waits while servers still use it.")


def _import(change):
    plan = load("import_noop_p5")
    change(plan, plan["resource_changes"][0])
    return plan


@pytest.mark.parametrize("change", [
    lambda plan, entry: entry["change"]["importing"].pop("id"),
    lambda plan, entry: entry["change"]["importing"].update(id=None),
    lambda plan, entry: entry["change"]["importing"].update(id=7),
    lambda plan, entry: plan.update(deferred_changes=[{"reason": "resource_config_unknown", "resource_change": {}}]),
    lambda plan, entry: entry["change"]["after"].update(retention_in_days=30),
    lambda plan, entry: entry["change"].pop("before"),
    lambda plan, entry: entry["change"].update(after_unknown={"arn": True}),
    lambda plan, entry: entry["change"].update(after_unknown={"tags": {"Team": True}}),
    lambda plan, entry: entry.update(previous_address="aws_cloudwatch_log_group.old"),
    lambda plan, entry: plan.update(applyable=False),
    lambda plan, entry: plan.update(complete=False),
    lambda plan, entry: plan.pop("complete"),
], ids=["no-id", "null-id", "number-id", "deferred", "before-not-after", "no-before", "after-unknown",
        "nested-after-unknown", "previous-address", "not-applyable", "not-complete", "no-complete"])
def test_an_import_is_unchanged_only_when_every_fact_proves_it(change):
    plan = _import(change)
    for side in (plan, reduce_plan(copy.deepcopy(plan))):
        diff = diff_of(side)
        codes = {d.code for d in diff.after.diagnostics}
        assert "IMPORTED_UNCHANGED" not in codes
        assert decide(diff).decision is Decision.REVIEW


def test_the_import_note_says_the_settings_were_not_judged():
    [note] = [d for d in diff_of(load("import_noop_p5")).after.diagnostics if d.code == "IMPORTED_UNCHANGED"]
    assert note.message == ("aws_cloudwatch_log_group.imp existed in AWS before and is only imported: the plan shows that "
                            "Terraform does not change it. Its present settings were not judged as if they were new.")


@pytest.mark.parametrize("name", ["tag_for_each_p6", "group_vpc_p5", "import_noop_p5"])
def test_a_plan_with_deferred_changes_is_never_safe(name):
    plan = load(name)
    assert decide(diff_of(plan)).decision is Decision.SAFE
    plan["deferred_changes"] = [{"reason": "provider_config_unknown", "resource_change": {"address": "aws_sqs_queue.later"}}]
    for side in (plan, reduce_plan(copy.deepcopy(plan))):
        assert decide(diff_of(side)).decision is Decision.REVIEW


@pytest.mark.parametrize("value", [["bad"], [None], "bad", {"reason": "x"}, 1, {}, False, 0, ""])
def test_deferred_changes_in_another_form_are_not_safe(value):
    plan = {**load("group_vpc_p5"), "deferred_changes": value}
    for side in (plan, reduce_plan(copy.deepcopy(plan))):
        assert decide(diff_of(side)).decision is Decision.REVIEW


def _forget(kind):
    text = (DATA / "forget_sg_p6.json").read_text("utf-8")
    return json.loads(text.replace('"aws_security_group.adm"', f'"{kind}.adm"').replace('"aws_security_group"', f'"{kind}"'))


@pytest.mark.parametrize(("kind", "expected"), [
    ("aws_security_group", Decision.SAFE),
    ("aws_iam_role", Decision.SAFE),
    ("aws_subnet", Decision.SAFE),
    ("aws_route_table", Decision.SAFE),
    ("aws_instance", Decision.REVIEW),
    ("aws_s3_bucket_versioning", Decision.REVIEW),
    ("aws_route53_zone", Decision.REVIEW),
    ("aws_kms_key", Decision.REVIEW),
    ("aws_lambda_function", Decision.REVIEW),
])
def test_only_a_type_that_holds_nothing_may_stop_being_managed_without_review(kind, expected):
    plan = _forget(kind)
    for side in (plan, reduce_plan(copy.deepcopy(plan))):
        diff = diff_of(side)
        [note] = [d for d in diff.after.diagnostics if d.code == "NO_LONGER_MANAGED"]
        assert note.resource == f"{kind}.adm" and note.blocks_analysis is (expected is Decision.REVIEW)
        assert decide(diff).decision is expected


def test_an_old_object_that_stops_being_managed_needs_review():
    plan = load("forget_sg_p6")
    plan["resource_changes"][0]["deposed"] = "00000001"
    for side in (plan, reduce_plan(copy.deepcopy(plan))):
        diff = diff_of(side)
        assert [d.blocks_analysis for d in diff.after.diagnostics if d.code == "NO_LONGER_MANAGED"] == [True]
        assert decide(diff).decision is Decision.REVIEW
