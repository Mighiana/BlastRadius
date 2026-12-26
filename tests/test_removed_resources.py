"""Empty input and removed resources: an absent resource is not a safe one."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blastradius import cli
from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import Verdict, compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.plan_parser import parse_plan
from blastradius.parser.terraform_parser import parse_directory
from blastradius.report import build_pr_comment, build_report
from blastradius.security.decision import Decision, decide

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
BUCKET = 'resource "aws_s3_bucket" "data" {\n  tags = { Sensitive = "true" }\n}\n'
PLAIN_BUCKET = 'resource "aws_s3_bucket" "logs" {}\n'
DATABASE = 'resource "aws_db_instance" "main" {\n  publicly_accessible = false\n}\n'
KEY = 'resource "aws_kms_key" "main" {}\n'
OTHER = 'resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}\n'


def _diff(tmp_path, before: str, after: str):
    results = []
    for name, text in (("before", before), ("after", after)):
        directory = tmp_path / name
        directory.mkdir(exist_ok=True)
        (directory / "main.tf").write_text(text, encoding="utf-8")
        results.append(analyze(build_graph(parse_directory(directory))))
    return compare(*results)


def _kinds(diff) -> list[str]:
    return [f.kind for f in diff.new_findings]


@pytest.mark.parametrize("text", [
    'variable "region" {\n  default = "eu-west-1"\n}\n',
    'locals {\n  a = 1\n}\n',
    'output "x" {\n  value = 1\n}\n',
    'provider "aws" {\n  region = "eu-west-1"\n}\n',
    'data "aws_caller_identity" "current" {}\n',
    "# only a comment\n",
], ids=["variable", "locals", "output", "provider", "data", "comment"])
def test_non_resources_do_not_count(tmp_path, text):
    diff = _diff(tmp_path, text, text)
    decision = decide(diff)
    assert decision.decision is Decision.REVIEW and not diff.complete
    assert diff.nothing_to_analyze and "Nothing to analyze" in decision.headline
    assert "nothing was analyzed" in build_report(diff, decision)
    assert "nothing was analyzed" in build_pr_comment(diff, decision)


@pytest.mark.parametrize("text", [
    'resource "aws_cloudwatch_log_group" "x" {}\n',
    'resource "aws_made_up_thing" "x" {}\n',
    'module "net" {\n  source = "./net"\n}\n',
], ids=["inert", "unsupported", "module"])
def test_unmodelled_resources_and_modules_count(tmp_path, text):
    diff = _diff(tmp_path, text, text)
    assert not diff.nothing_to_analyze
    removed = _diff(tmp_path, text, "# empty\n")
    assert "all_resources_removed" in _kinds(removed)


def test_empty_baseline_is_a_note(tmp_path):
    diff = _diff(tmp_path, "# empty\n", OTHER)
    notes = [d for d in diff.before.diagnostics if d.code == "EMPTY_BASELINE"]
    assert len(notes) == 1 and not notes[0].blocks_analysis
    assert diff.complete and decide(diff).decision is Decision.SAFE


def test_empty_baseline_still_blocks_an_open_path(tmp_path):
    diff = _diff(tmp_path, "# empty\n", (EXAMPLES / "vulnerable" / "main.tf").read_text(encoding="utf-8"))
    assert decide(diff).decision is Decision.BLOCK


def test_removing_everything_is_not_an_improvement(tmp_path):
    diff = _diff(tmp_path, (EXAMPLES / "vulnerable" / "main.tf").read_text(encoding="utf-8"), "# empty\n")
    decision = decide(diff)
    assert decision.decision is Decision.REVIEW and diff.complete
    assert diff.verdict is Verdict.REGRESSION
    assert diff.removed_critical_paths, "removed paths are still listed"
    assert "removed and no new exposure" not in decision.headline
    assert "resources were removed" in decision.headline
    report = build_report(diff, decision)
    assert "removes an existing attack path" not in report
    assert "the score says nothing about safety" in report
    assert "reduced the blast radius" not in diff.summary


@pytest.mark.parametrize("text,address", [
    (BUCKET, "aws_s3_bucket.data"), (DATABASE, "aws_db_instance.main"), (KEY, "aws_kms_key.main"),
], ids=["bucket", "database", "key"])
def test_protected_resource_removed(tmp_path, text, address):
    diff = _diff(tmp_path, OTHER + text, OTHER)
    found = [f for f in diff.new_findings if f.kind == "protected_resource_removed"]
    assert [f.resource for f in found] == [address]
    assert decide(diff).decision is Decision.REVIEW and diff.complete


def test_removing_an_ordinary_resource_is_safe(tmp_path):
    extra_sg = 'resource "aws_security_group" "extra" {\n  name = "extra"\n}\n'
    diff = _diff(tmp_path, OTHER + extra_sg, OTHER)
    assert not diff.new_findings and decide(diff).decision is Decision.SAFE
    plain_diff = _diff(tmp_path, OTHER + PLAIN_BUCKET, OTHER)
    assert [f.resource for f in plain_diff.new_findings] == ["aws_s3_bucket.logs"]
    assert decide(plain_diff).decision is Decision.REVIEW


def test_moved_block_to_an_existing_address_is_a_rename(tmp_path):
    renamed = BUCKET.replace('"data"', '"renamed"')
    moved = "moved {\n  from = aws_s3_bucket.data\n  to   = aws_s3_bucket.renamed\n}\n"
    assert "protected_resource_removed" in _kinds(_diff(tmp_path, OTHER + BUCKET, OTHER + renamed))
    assert "protected_resource_removed" not in _kinds(_diff(tmp_path, OTHER + BUCKET, OTHER + renamed + moved))


@pytest.mark.parametrize("moved", [
    "moved {\n  from = aws_s3_bucket.data\n  to   = aws_s3_bucket.missing\n}\n",
    "moved {\n  from = aws_s3_bucket.data\n  to   = aws_vpc.main\n}\n",
    "moved {\n  from = aws_s3_bucket.other\n  to   = aws_s3_bucket.renamed\n}\n",
], ids=["missing-target", "other-type", "other-source"])
def test_moved_block_that_does_not_match_is_ignored(tmp_path, moved):
    renamed = BUCKET.replace('"data"', '"renamed"')
    assert "protected_resource_removed" in _kinds(_diff(tmp_path, OTHER + BUCKET, OTHER + renamed + moved))


def test_removed_block_that_keeps_the_resource_still_needs_review(tmp_path):
    block = "removed {\n  from = aws_db_instance.main\n  lifecycle {\n    destroy = false\n  }\n}\n"
    diff = _diff(tmp_path, OTHER + DATABASE, OTHER + block)
    assert "protected_resource_removed" in _kinds(diff)
    assert decide(diff).decision is Decision.REVIEW


def _plan(before: list[dict], after: list[dict]) -> dict:
    def state(entries):
        return {"values": {"root_module": {"resources": entries}}}
    return {"format_version": "1.2", "terraform_version": "1.9.0", "prior_state": state(before),
            "planned_values": state(after)["values"], "resource_changes": [], "configuration": {"root_module": {}}}


def _entry(kind: str, name: str, mode: str = "managed", **values) -> dict:
    prefix = "data." if mode == "data" else ""
    return {"address": f"{prefix}{kind}.{name}", "mode": mode, "type": kind, "name": name, "values": values}


def _plan_diff(before: list[dict], after: list[dict]):
    data = _plan(before, after)
    return compare(analyze(build_graph(parse_plan(data, "before"))), analyze(build_graph(parse_plan(data, "after"))))


def test_plan_counts_only_managed_resources():
    data_only = [_entry("aws_caller_identity", "current", mode="data")]
    assert _plan_diff(data_only, data_only).nothing_to_analyze
    key = [_entry("aws_kms_key", "main")]
    assert _kinds(_plan_diff(key, [])) == ["all_resources_removed", "protected_resource_removed"]
    assert _kinds(_plan_diff([*key, _entry("aws_vpc", "main")], [_entry("aws_vpc", "main")])) == [
        "protected_resource_removed"]


def test_json_lists_the_new_keys(tmp_path, capsys):
    for name, text in (("before", OTHER + KEY), ("after", OTHER)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(text, encoding="utf-8")
    code = cli.run(["--before", str(tmp_path / "before"), "--after", str(tmp_path / "after"), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0 and payload["nothing_to_analyze"] is False
    assert [f["kind"] for f in payload["new_findings"]] == ["protected_resource_removed"]


def test_tf_json_only_directory_keeps_its_diagnostic(tmp_path):
    for name in ("before", "after"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text("# empty\n", encoding="utf-8")
        (tmp_path / name / "main.tf.json").write_text("{}", encoding="utf-8")
    diff = compare(*(analyze(build_graph(parse_directory(tmp_path / n))) for n in ("before", "after")))
    codes = {d.code for d in diff.after.diagnostics}
    assert {"UNSUPPORTED_HCL_JSON", "NOTHING_TO_ANALYZE"} <= codes


SAFE = (EXAMPLES / "safe" / "main.tf").read_text(encoding="utf-8")


def _bucket(name: str, sensitive: bool = True, extra: str = "") -> str:
    tags = '  tags = { Sensitive = "true" }\n' if sensitive else ""
    return f'resource "aws_s3_bucket" "{name}" {{\n{tags}{extra}}}\n'


def _moved(source: str, target: str) -> str:
    return f"moved {{\n  from = aws_s3_bucket.{source}\n  to   = aws_s3_bucket.{target}\n}}\n"


def test_moved_to_a_resource_that_already_existed_is_a_removal(tmp_path):
    diff = _diff(tmp_path, SAFE + _bucket("a") + _bucket("b"), SAFE + _bucket("b") + _moved("a", "b"))
    assert [f.resource for f in diff.new_findings if f.kind == "protected_resource_removed"] == ["aws_s3_bucket.a"]
    assert decide(diff).decision is Decision.REVIEW


def test_two_sources_moved_to_one_target_exempt_neither(tmp_path):
    diff = _diff(tmp_path, SAFE + _bucket("a") + _bucket("b"),
                 SAFE + _bucket("c") + _moved("a", "c") + _moved("b", "c"))
    assert [f.resource for f in diff.new_findings if f.kind == "protected_resource_removed"] == [
        "aws_s3_bucket.a", "aws_s3_bucket.b"]
    assert decide(diff).decision is Decision.REVIEW


def test_rename_does_not_hide_a_dropped_sensitive_tag(tmp_path):
    diff = _diff(tmp_path, SAFE + _bucket("a"), SAFE + _bucket("c", sensitive=False) + _moved("a", "c"))
    assert [(f.kind, f.resource) for f in diff.new_findings] == [("sensitive_marker_removed", "aws_s3_bucket.c")]
    assert decide(diff).decision is Decision.REVIEW


def test_renamed_bucket_made_public_without_its_tag_is_blocked(tmp_path):
    diff = _diff(tmp_path, SAFE + _bucket("a"),
                 SAFE + _bucket("c", sensitive=False, extra='  acl = "public-read"\n') + _moved("a", "c"))
    assert "aws_s3_bucket.c" in diff.newly_reachable_sensitive
    assert decide(diff).decision is Decision.BLOCK


def test_valid_rename_that_keeps_the_tag_is_safe(tmp_path):
    diff = _diff(tmp_path, SAFE + _bucket("a"), SAFE + _bucket("c") + _moved("a", "c"))
    assert not diff.new_findings and decide(diff).decision is Decision.SAFE


def test_resources_behind_tf_json_are_not_reported_as_removed(tmp_path):
    for name, text in (("before", OTHER + KEY), ("after", OTHER)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(text, encoding="utf-8")
    (tmp_path / "after" / "keys.tf.json").write_text("{}", encoding="utf-8")
    diff = compare(*(analyze(build_graph(parse_directory(tmp_path / n))) for n in ("before", "after")))
    assert not diff.new_findings and not diff.complete
    assert decide(diff).decision is Decision.REVIEW


def test_plan_module_bucket_marked_sensitive_is_protected():
    bucket = {"address": "module.data.aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b",
              "values": {"bucket": "b", "tags": {"Sensitive": "true"}}}
    vpc = _entry("aws_vpc", "main")
    diff = _plan_diff([bucket, vpc], [vpc])
    assert [f.resource for f in diff.new_findings if f.kind == "protected_resource_removed"] == [
        "module.data.aws_s3_bucket.b"]


def test_destroy_plan_that_keeps_module_declarations_is_not_safe():
    vpc = _entry("aws_vpc", "main")
    data = _plan([vpc], [])
    data["configuration"]["root_module"]["module_calls"] = {"net": {"source": "./net"}}
    diff = compare(analyze(build_graph(parse_plan(data, "before"))), analyze(build_graph(parse_plan(data, "after"))))
    assert diff.all_removed and decide(diff).decision is Decision.REVIEW


def test_renamed_bucket_that_was_already_public_is_review_not_block(tmp_path):
    public = '  acl = "public-read"\n'
    diff = _diff(tmp_path, SAFE + _bucket("a", extra=public),
                 SAFE + _bucket("c", sensitive=False, extra=public) + _moved("a", "c"))
    assert "sensitive_marker_removed" in [f.kind for f in diff.new_findings]
    assert decide(diff).decision is Decision.REVIEW
