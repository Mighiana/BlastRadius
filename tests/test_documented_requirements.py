"""Keep short excerpts of the public contract tied to executable examples."""

import io
import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from blastradius.cli import run
from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.policy import load_policy_data
from blastradius.security.decision import Decision, decide
from tests.conftest import ROOT
from tests.test_gitsource import repo as repo


@dataclass(frozen=True)
class Change:
    before: str
    after: str
    decision: Decision
    policy: dict[str, object] | None = None
    finding: str | None = None
    diagnostic: str | None = None
    complete: bool | None = None
    change_complete: bool | None = None
    tfvars: tuple[str, str] | None = None


@dataclass(frozen=True)
class Command:
    args: tuple[str, ...]
    exit_code: int
    decision: Decision | None = None
    verdict: str | None = None


@dataclass(frozen=True)
class Case:
    id: str
    document: str
    quote: str
    example: Change | Command


COVERAGE = "docs/coverage.md"
CLI = "docs/cli.md"
SECURITY = "docs/security-model.md"
REPORTS = "docs/reports.md"
GROUP = 'resource "aws_security_group" "desk" {}\n'
BUCKET = 'resource "aws_s3_bucket" "archive" { tags = { Sensitive = "true" } }\n'
GAP = 'resource "aws_lb" "portal" { internal = true }\n'
KEY = 'resource "aws_kms_key" "backup" { description = "weekly" }\n'


def ingress(ranges: str, port: int = 3389) -> str:
    return f'''resource "aws_security_group" "desk" {{
  ingress {{
    protocol = "tcp"
    from_port = {port}
    to_port = {port}
    cidr_blocks = [{ranges}]
  }}
}}
'''


PUBLIC = ingress('"0.0.0.0/0"')
OFFICE = ingress('"12.62.8.0/24"')
DEFAULT = 'variable "office" { default = "172.19.0.0/16" }\n' + ingress("var.office")
DATABASE = '''resource "aws_db_instance" "ledger" {
  publicly_accessible = true
  port = 3306
  vpc_security_group_ids = [aws_security_group.desk.id]
}
'''
OPEN_DB = ingress('"0.0.0.0/0"', 3306) + DATABASE
RULE = '''  security_group_id = aws_security_group.desk.id
  from_port = 3389
  to_port = 3389
'''
CLASSIC = 'resource "aws_security_group_rule" "remote" {\n' + RULE + '''  type = "ingress"
  protocol = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
'''
VPC = 'resource "aws_vpc_security_group_ingress_rule" "remote" {\n' + RULE + '''  ip_protocol = "tcp"
  cidr_ipv6 = "::/0"
}
'''
GRANT = """jsonencode({
    Statement = [{ Effect = "Allow", Principal = "*", Action = "kms:Decrypt", Resource = "*" }]
  })"""
UNREAD = 'variable "document" {}\n'
UNREAD_KEY = UNREAD + 'resource "aws_kms_key" "vault" { policy = var.document }\n'
UNREAD_TOPIC = UNREAD + 'resource "aws_sns_topic" "events" { policy = var.document }\n'
STORE = 'resource "aws_s3_bucket" "store" { bucket = "store" }\n'
VERSIONS = '''resource "aws_s3_bucket_versioning" "keep" {
  bucket = aws_s3_bucket.store.id
  versioning_configuration { status = "Enabled" }
}
'''
OTHER_VERSIONS = VERSIONS.replace('"keep"', '"older"').replace("aws_s3_bucket.store.id", '"another"')
ROLE = '''resource "aws_iam_role" "worker" {
  assume_role_policy = jsonencode({
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  tags = { team = "reports" }
}
'''
DEMO = ("--before", "examples/safe", "--after", "examples/vulnerable")
REVIEW = ("--before", "before", "--after", "after", "--format", "json")

CASES = [
    Case("private", REPORTS, "SAFE means no new modeled blocking findings under the selected policy.",
         Change(GROUP, ingress('"192.168.5.0/24"'), Decision.SAFE, complete=True)),
    Case("public-acl", SECURITY, "`public-read` and `public-read-write` ACLs permit anonymous reads",
         Change(BUCKET, BUCKET + '''resource "aws_s3_bucket_acl" "publish" {
  bucket = aws_s3_bucket.archive.id
  acl = "public-read-write"
}
''', Decision.BLOCK)),
    Case("public-key", COVERAGE, "`public_kms_policy`, critical, BLOCK",
         Change(KEY, f'resource "aws_kms_key" "backup" {{ policy = {GRANT} }}',
                Decision.BLOCK, finding="public_kms_policy")),
    Case("public-topic", COVERAGE, "`public_sns_policy`, high, REVIEW",
         Change(KEY, KEY + 'resource "aws_sns_topic" "events" { policy = '
                + GRANT.replace("kms:Decrypt", "sns:Subscribe") + ' }',
                Decision.REVIEW, finding="public_sns_policy")),
    Case("public-role", COVERAGE, "`public_role_trust`, critical, BLOCK",
         Change(KEY, KEY + 'resource "aws_iam_role" "export" { assume_role_policy = '
                + GRANT.replace("kms:Decrypt", "sts:AssumeRole").replace(', Resource = "*"', '') + ' }',
                Decision.BLOCK, finding="public_role_trust")),
    Case("unknown", "docs/limitations.md", "Unknowns and truncation require review",
         Change(GROUP, ingress("var.unset"), Decision.REVIEW, complete=False)),
    Case("empty", COVERAGE, "`NOTHING_TO_ANALYZE` blocking diagnostic, REVIEW, `complete = false`",
         Change("# reserved", 'output "region" { value = "west" }', Decision.REVIEW,
                diagnostic="NOTHING_TO_ANALYZE", complete=False)),
    Case("unsupported", REPORTS, "Incomplete/unknown coverage requires review independently of score or path count.",
         Change(KEY, KEY + GAP, Decision.REVIEW, diagnostic="UNSUPPORTED_RESOURCE", complete=False)),
    Case("inherited", COVERAGE, "`analysis_complete` stays `false`; `change_analysis_complete` is `true`",
         Change(KEY + GAP, KEY.replace("weekly", "daily") + GAP, Decision.SAFE,
                diagnostic="UNSUPPORTED_RESOURCE", complete=False, change_complete=True)),
    Case("strict", CLI, "REVIEW whenever anything is outside coverage, even unchanged parts",
         Change(KEY + GAP, KEY.replace("weekly", "daily") + GAP, Decision.REVIEW,
                {"gate": {"strict_coverage": True}}, complete=False)),
    Case("removed-key", COVERAGE, "`protected_resource_removed` (HIGH, REVIEW)",
         Change(KEY + GROUP, GROUP, Decision.REVIEW, finding="protected_resource_removed")),
    Case("public-db", COVERAGE, "Database open to the internet | `publicly_accessible = true` plus an attached security group open to the internet on the database port | BLOCK",
         Change(GROUP + DATABASE, OPEN_DB, Decision.BLOCK, finding="public_database")),
    Case("db-policy", COVERAGE, "`block_new_sensitive_exposure: false` changes the database block to a review.",
         Change(GROUP + DATABASE, OPEN_DB, Decision.REVIEW,
                {"gate": {"block_new_sensitive_exposure": False}}, finding="public_database")),
    Case("lambda", COVERAGE, 'Lambda URL without sign-in | `aws_lambda_function_url` with `authorization_type = "NONE"` | REVIEW',
         Change(KEY, KEY + 'resource "aws_lambda_function_url" "health" { authorization_type = "NONE" }',
                Decision.REVIEW, finding="public_function")),
    Case("classic", COVERAGE, "SSH/RDP open to the internet | inline ingress, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule` | REVIEW",
         Change(GROUP, GROUP + CLASSIC, Decision.REVIEW, finding="public_admin_port", complete=True)),
    Case("ipv6", "docs/policy.md", "Explicit `{}` uses supported policy defaults, including standalone public administrative-port blocking.",
         Change(GROUP, GROUP + VPC, Decision.BLOCK, {}, finding="public_admin_port", complete=True)),
    Case("default", COVERAGE, "A dangerous default is judged like a written value, so it can BLOCK.",
         Change(DEFAULT, DEFAULT.replace("172.19.0.0/16", "0.0.0.0/0"), Decision.BLOCK, {},
                finding="public_admin_port", diagnostic="VARIABLE_DEFAULT_ASSUMED")),
    Case("same-vars", COVERAGE, "unless the resource and the default are the same on both sides and the change adds no node or link",
         Change(DEFAULT, DEFAULT, Decision.SAFE, {}, tfvars=("10.2.0.0/16", "10.2.0.0/16"))),
    Case("changed-vars", COVERAGE, "A change to what `.tfvars` or `.tfvars.json` files set for such a variable also needs review.",
         Change(DEFAULT, DEFAULT, Decision.REVIEW, {}, tfvars=("10.2.0.0/16", "0.0.0.0/0"))),
    Case("office", CLI, "one new `/24` office range stays SAFE",
         Change(GROUP, OFFICE, Decision.SAFE)),
    Case("merged", CLI, "two adjacent `/24` ranges need review",
         Change(GROUP, ingress('"12.62.9.0/24", "12.62.8.0/24"'), Decision.REVIEW)),
    Case("trusted-block", CLI, "`trusted_cidrs` are taken out of the review count only, never the block count.",
         Change(GROUP, OFFICE, Decision.BLOCK, {"network": {
             "trusted_cidrs": ["12.62.8.0/24"], "block_public_ipv4_prefix": 24,
             "review_public_ipv4_prefix": 24}})),
    Case("review-ipv4", COVERAGE, "A new one still asks for review from 512 public IPv4 addresses (a /23)",
         Change(GROUP, ingress('"12.62.8.0/23"'), Decision.REVIEW, complete=True)),
    Case("review-ipv6", COVERAGE, "or a /47 of IPv6 by default",
         Change(GROUP, ingress('"2600:1f00::/47"').replace("cidr_blocks", "ipv6_cidr_blocks"), Decision.REVIEW, complete=True)),
    Case("small-ipv6", COVERAGE, "Smaller public ranges are not counted as public.",
         Change(GROUP, ingress('"2600:1f00::/48"').replace("cidr_blocks", "ipv6_cidr_blocks"), Decision.SAFE, complete=True)),
    Case("unread-key-new", COVERAGE, "An unreadable key or topic policy needs review when it is new",
         Change(KEY, KEY + UNREAD_KEY, Decision.REVIEW, diagnostic="RESOURCE_POLICY_UNRESOLVED", complete=False)),
    Case("unread-key-old", COVERAGE, "the answer is SAFE for this change and the policy is listed as not read",
         Change(KEY + UNREAD_KEY, KEY.replace("weekly", "daily") + UNREAD_KEY, Decision.SAFE,
                diagnostic="RESOURCE_POLICY_UNRESOLVED", complete=False, change_complete=True)),
    Case("unread-topic-old", COVERAGE, "Beside a neutral change that leaves it alone it is an",
         Change(KEY + UNREAD_TOPIC, KEY.replace("weekly", "daily") + UNREAD_TOPIC, Decision.SAFE,
                diagnostic="RESOURCE_POLICY_UNRESOLVED", complete=False, change_complete=True)),
    Case("unread-key-matters", COVERAGE, "or when the change could matter to it",
         Change(UNREAD_KEY + 'resource "aws_sqs_queue" "jobs" { tags = { team = "a" } }\n',
                UNREAD_KEY + 'resource "aws_sqs_queue" "jobs" { tags = { team = "b" } }\n', Decision.REVIEW, complete=False)),
    Case("versioning-on", COVERAGE, "it needs no review, whichever bucket it is for",
         Change(STORE, STORE + VERSIONS, Decision.SAFE)),
    Case("versioning-off", COVERAGE, "a status that is not `Enabled`",
         Change(STORE, STORE + VERSIONS.replace("Enabled", "Suspended"), Decision.REVIEW)),
    Case("versioning-second", COVERAGE, "In Terraform files it is quiet only while every resource of the type is new",
         Change(STORE + OTHER_VERSIONS, STORE + OTHER_VERSIONS + VERSIONS, Decision.REVIEW)),
    Case("role-tag", "docs/limitations.md", "A changed tag on an IAM role is SAFE when no policy in the input reads that tag",
         Change(ROLE, ROLE.replace("reports", "admin"), Decision.SAFE, complete=True)),
    Case("demo", "AGENTS.md", "`compare(safe, vulnerable)` → `Verdict.REGRESSION`, `Decision.BLOCK`",
         Command((*DEMO, "--format", "json"), 1, Decision.BLOCK, "SECURITY REGRESSION")),
    Case("json", CLI, "JSON/SARIF stdout is one parseable document.",
         Command((*DEMO, "--format", "json", "--fail-on-review"), 1, Decision.BLOCK)),
    Case("sarif", REPORTS, "JSON and SARIF stdout are a single parseable document.",
         Command((*DEMO, "--format", "sarif"), 1)),
    Case("review", SECURITY, "REVIEW exits 0 by default", Command(REVIEW, 0, Decision.REVIEW)),
    Case("fail-review", SECURITY, "`--fail-on-review` makes it exit 1",
         Command((*REVIEW, "--fail-on-review"), 1, Decision.REVIEW)),
    Case("missing", "AGENTS.md", "2 = usage error",
         Command(("--before", "before", "--after", "missing"), 2)),
    Case("git", CLI, "reads snapshots without switching the working tree, and ignores uncommitted changes",
         Command(("--repo", "repo", "--base", "main", "--head", "feature",
                  "--terraform-dir", "infra", "--format", "json"), 1, Decision.BLOCK)),
]


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.id)
def test_document_quote(case: Case) -> None:
    source = (ROOT / case.document).read_text(encoding="utf-8")
    assert " ".join(case.quote.split()) in " ".join(source.split()), (
        f"Review case {case.id} after the change to {case.document}: {case.quote}"
    )


def write_root(folder: Path, text: str) -> None:
    folder.mkdir()
    (folder / "main.tf").write_text(text, encoding="utf-8")


def check_change(change: Change, root: Path) -> None:
    results = []
    for i, text in enumerate((change.before, change.after)):
        folder = root / str(i)
        write_root(folder, text)
        if change.tfvars:
            (folder / "env").mkdir()
            (folder / "env/desk.tfvars").write_text(
                f'office = "{change.tfvars[i]}"\n', encoding="utf-8")
        results.append(analyze(build_graph(parse_directory(folder))))
    diff = compare(results[0], results[1])
    assert decide(diff, load_policy_data(change.policy)).decision is change.decision
    if change.finding:
        assert change.finding in {f.kind for f in diff.new_findings}
    if change.diagnostic:
        assert change.diagnostic in {d.code for d in diff.after.diagnostics}
    if change.complete is not None:
        assert diff.complete is change.complete
    if change.change_complete is not None:
        assert diff.change_complete is change.change_complete
        assert diff.inherited_diagnostics


def git_state(folder: Path) -> tuple[bytes, ...]:
    return tuple(subprocess.check_output(["git", *args], cwd=folder) for args in (
        ("symbolic-ref", "HEAD"), ("rev-parse", "HEAD"), ("status", "--porcelain"), ("diff", "HEAD")
    ))


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.id)
def test_documented_requirement(case: Case, tmp_path: Path, request: pytest.FixtureRequest,
                                monkeypatch: pytest.MonkeyPatch) -> None:
    example = case.example
    if isinstance(example, Change):
        check_change(example, tmp_path)
        return

    monkeypatch.chdir(tmp_path)
    if "--repo" in example.args:
        # Keep disposable fixture commits independent of the developer's signing agent.
        with monkeypatch.context() as git_env:
            index = int(os.environ.get("GIT_CONFIG_COUNT", "0"))
            git_env.setenv("GIT_CONFIG_COUNT", str(index + 1))
            git_env.setenv(f"GIT_CONFIG_KEY_{index}", "commit.gpgSign")
            git_env.setenv(f"GIT_CONFIG_VALUE_{index}", "false")
            folder = request.getfixturevalue("repo")
        (folder / "infra/main.tf").write_text("unfinished {", encoding="utf-8")
        state = git_state(folder)
    elif "before" in example.args:
        write_root(tmp_path / "before", GROUP)
        write_root(tmp_path / "after", PUBLIC)

    args = [str(ROOT / arg) if arg.startswith("examples/") else arg for arg in example.args]
    out = io.StringIO()
    assert run(args, stream=out) == example.exit_code, out.getvalue()
    if "--repo" in args:
        assert git_state(folder) == state
    if "--format" in args:
        report = json.loads(out.getvalue())
        if example.decision:
            assert report["decision"] == example.decision.value
            if example.verdict:
                assert report["verdict"] == example.verdict
        else:
            assert report["version"] == "2.1.0"
            assert report["runs"][0]["results"]


@pytest.mark.parametrize("status, expected", [("Enabled", Decision.SAFE), ("Suspended", Decision.REVIEW)])
def test_new_versioning_in_a_saved_plan_for_a_bucket_that_stays(status: str, expected: Decision) -> None:
    """`docs/coverage.md`: "it needs no review, whichever bucket it is for", here in a plan whose buckets all exist."""
    from tests import test_harmless_new_resources as plans

    plan = plans.copy.deepcopy(plans.PLAN)
    plans.quiet(plan)
    assert plans.decision(plan) is Decision.SAFE
    assert not any(c["type"] == "aws_s3_bucket" and c["change"]["actions"] != ["no-op"] for c in plan["resource_changes"])
    plans.create(plan, plans.VERSIONING, {"bucket": plans.named("aws_s3_bucket.used"), "versioning_configuration": {}},
                 versioning_configuration=[{"status": status, "mfa_delete": None}])
    assert plans.decision(plan) is expected
