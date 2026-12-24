"""Baseline of results that are wrong today (accuracy specification, section 0).

Every row of the observed-baseline table is one ``Case``.  A case declares
the before and after input, the required decision, the required
``diff.complete`` and the finding or diagnostic code that must explain the
result.  Rows the engine gets wrong today are strict ``xfail``: the suite
fails as soon as a fix lands without removing the mark.

Codes that are not plain finding kinds or diagnostic codes:

* ``note:CODE``       a diagnostic that does not block analysis
* ``inherited:CODE``  a diagnostic marked as inherited (section 5)
* ``existing:KIND``   a finding present on both sides (not new)
* ``new_critical_path`` / ``ingress_fact``  a new critical path / a new
  public-ingress fact (section 3)
"""
from __future__ import annotations

import copy
import io
import json
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from blastradius.cli import run as cli_run
from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.parser.coverage import INERT_TYPES
from blastradius.parser.plan_parser import parse_plan_pair
from blastradius.security.decision import decide

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
SAFE_DIR = EXAMPLES / "safe"
SAFE = (SAFE_DIR / "main.tf").read_text(encoding="utf-8")
PLAN = json.loads((EXAMPLES / "plans" / "ssh_open_plan.json").read_text(encoding="utf-8"))
PLAN_SAFE = PLAN["prior_state"]["values"]["root_module"]["resources"]
OTHER = "111122223333"
OWN = "123456789012"

SSH_HCL = 'cidr_blocks = ["10.0.0.0/24"]'
EC2_HCL = '"Principal": { "Service": "ec2.amazonaws.com" }'
TAG_HCL = 'Name = "web-server"'
assert SSH_HCL in SAFE and EC2_HCL in SAFE and TAG_HCL in SAFE


# --------------------------------------------------------------------------
# Input builders: one description, rendered as HCL and as plan JSON
# --------------------------------------------------------------------------
class Raw(str):
    """An HCL expression written out verbatim (HCL only)."""


def _hcl(value) -> str:
    if isinstance(value, Raw):
        return str(value)
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{json.dumps(k)} = {_hcl(v)}" for k, v in value.items()) + " }"
    if isinstance(value, list):
        return "[" + ", ".join(_hcl(v) for v in value) + "]"
    return json.dumps(value)


POLICY_KEYS = ("policy", "assume_role_policy")
BLOCK_KEYS = ("ingress",)


def res(kind: str, name: str, /, **values) -> dict:
    return {"type": kind, "name": name, "values": values}


def _address(resource: dict) -> str:
    prefix = resource.get("module", "")
    return f"{prefix + '.' if prefix else ''}{resource['type']}.{resource['name']}"


def render(resources: list[dict]) -> str:
    out = []
    for resource in resources:
        lines = [f'resource "{resource["type"]}" "{resource["name"]}" {{']
        for key, value in resource["values"].items():
            if key in ("id",) or (key == "arn" and resource["type"] != "aws_sns_topic_policy"):
                continue  # computed in HCL
            if key in BLOCK_KEYS:
                for block in value:
                    lines.append(f"  {key} {{")
                    lines.extend(f"    {k} = {_hcl(v)}" for k, v in block.items())
                    lines.append("  }")
            elif key in POLICY_KEYS and isinstance(value, dict):
                lines.append(f"  {key} = jsonencode({_hcl(value)})")
            else:
                lines.append(f"  {key} = {_hcl(value)}")
        lines.append("}")
        out.append("\n".join(lines))
    return "\n\n".join(out) + "\n"


def _plan_values(resource: dict) -> dict:
    values = {}
    for key, value in resource["values"].items():
        if isinstance(value, Raw):
            value = resource.get("plan", {}).get(key)
            if value is None:
                continue
        if key in POLICY_KEYS and isinstance(value, dict):
            value = json.dumps(value)
        values[key] = value
    return values


def plan_entries(resources: list[dict]) -> list[dict]:
    return [
        {"address": _address(r), "mode": "managed", "type": r["type"], "name": r["name"],
         "module": r.get("module", ""), "values": _plan_values(r),
         "unknown": r.get("unknown", {})}
        for r in resources
    ]


@dataclass(frozen=True)
class Side:
    files: dict[str, str]
    plan: list[dict] | None = None  # None: no plan form for this input

    def plus(self, *resources: dict, hcl: str = "") -> "Side":
        files = dict(self.files)
        files["main.tf"] = files.get("main.tf", "") + "\n" + hcl + render(list(resources))
        plan = None if self.plan is None else [*self.plan, *plan_entries(list(resources))]
        return Side(files, plan)


def _safe_plan(edit=None) -> list[dict]:
    resources = copy.deepcopy(PLAN_SAFE)
    by_address = {r["address"]: r["values"] for r in resources}
    if edit:
        edit(by_address)
    return resources


def base(swap: tuple[str, str] | None = None, edit=None) -> Side:
    text = SAFE
    if swap:
        assert swap[0] in text
        text = text.replace(swap[0], swap[1], 1)
    return Side({"main.tf": text}, _safe_plan(edit))


def ssh(*cidrs: str) -> Side:
    def edit(values):
        values["aws_security_group.web"]["ingress"][0]["cidr_blocks"] = list(cidrs)
    return base((SSH_HCL, f"cidr_blocks = {json.dumps(list(cidrs))}"), edit)


def retag() -> tuple[tuple[str, str], object]:
    def edit(values):
        values["aws_instance.web_server"].setdefault("tags", {})["Name"] = "web2"
    return (TAG_HCL, 'Name = "web2"'), edit


BASE = base()
EMPTY = Side({"main.tf": "# nothing here\n"}, [])
ONLY_VARS = Side({"main.tf": 'variable "region" {\n  type    = string\n  default = "us-east-1"\n}\n'}, [])


def plan_document(before: Side, after: Side) -> dict:
    def root(entries):
        module: dict = {"resources": []}
        children: dict[str, list] = {}
        for entry in entries:
            item = {k: entry[k] for k in ("address", "mode", "type", "name", "values")}
            if entry.get("module"):
                children.setdefault(entry["module"], []).append(item)
            else:
                module["resources"].append(item)
        if children:
            module["child_modules"] = [{"address": a, "resources": r} for a, r in children.items()]
        return module

    old = {e["address"]: e for e in before.plan}
    new = {e["address"]: e for e in after.plan}
    changes = []
    for address in sorted(set(old) | set(new)):
        entry = new.get(address) or old[address]
        b = old[address]["values"] if address in old else None
        a = new[address]["values"] if address in new else None
        actions = ["create"] if b is None else ["delete"] if a is None else ["no-op"] if a == b else ["update"]
        changes.append({
            "address": address, "mode": "managed", "type": entry["type"], "name": entry["name"],
            "change": {"actions": actions, "before": b, "after": a,
                       "after_unknown": new.get(address, {}).get("unknown", {})},
        })
    return {
        "format_version": "1.2", "terraform_version": "1.9.5",
        "prior_state": {"format_version": "1.0", "terraform_version": "1.9.5",
                        "values": {"root_module": root(before.plan)}},
        "planned_values": {"root_module": root(after.plan)},
        "resource_changes": changes,
        "configuration": copy.deepcopy(PLAN["configuration"]),
    }


# --------------------------------------------------------------------------
# Policy documents
# --------------------------------------------------------------------------
def trust(principal, action="sts:AssumeRole", condition=None, key="Principal") -> dict:
    statement = {"Effect": "Allow", key: principal, "Action": action}
    if condition:
        statement["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [statement]}


def access(principal, action="*", condition=None) -> dict:
    statement = {"Effect": "Allow", "Principal": principal, "Action": action, "Resource": "*"}
    if condition:
        statement["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [statement]}


def role(document, name="extra", **more) -> dict:
    resource = res("aws_iam_role", name, name=name, assume_role_policy=document,
                   arn=f"arn:aws:iam::{OWN}:role/{name}")
    resource.update(more)
    return resource


ANYONE = {"AWS": "*"}
ROOT_OTHER = {"AWS": f"arn:aws:iam::{OTHER}:root"}
GITHUB = {"Federated": f"arn:aws:iam::{OWN}:oidc-provider/token.actions.githubusercontent.com"}
OPEN_TRUST = trust(ANYONE)

DATA_TRUST = '''data "aws_iam_policy_document" "open" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
  }
}

'''
VAR_TRUST = 'variable "trust" {\n  type = string\n}\n\n'
CALLER = 'data "aws_caller_identity" "current" {}\n\n'

KEY_ARN = f"arn:aws:kms:us-east-1:{OWN}:key/1111"
TOPIC_ARN = f"arn:aws:sns:us-east-1:{OWN}:events"


def key(policy=None, name="k", **more) -> dict:
    values = {"description": "data key", "id": "1111", "arn": KEY_ARN}
    if policy is not None:
        values["policy"] = policy
    resource = res("aws_kms_key", name, **values)
    resource.update(more)
    return resource


def topic(policy=None, name="t", **more) -> dict:
    values = {"name": "events", "id": TOPIC_ARN, "arn": TOPIC_ARN}
    if policy is not None:
        values["policy"] = policy
    resource = res("aws_sns_topic", name, **values)
    resource.update(more)
    return resource


KEY_POLICY = res("aws_kms_key_policy", "k", key_id=Raw("aws_kms_key.k.id"), policy=access(ANYONE))
KEY_POLICY["plan"] = {"key_id": "1111"}
TOPIC_POLICY = res("aws_sns_topic_policy", "t", arn=Raw("aws_sns_topic.t.arn"), policy=access(ANYONE))
TOPIC_POLICY["plan"] = {"arn": TOPIC_ARN}
GRANT = res("aws_kms_grant", "g", name="g", key_id=Raw("aws_kms_key.k.id"),
            grantee_principal=f"arn:aws:iam::{OTHER}:role/reader", operations=["Decrypt"])
GRANT["plan"] = {"key_id": "1111"}
OWN_KEY = key(Raw(
    'jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", '
    'Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }, '
    'Action = "kms:*", Resource = "*" }] })'
))

PRIVATE_GROUP = res("aws_security_group", "spare", name="spare", ingress=[
    {"description": "internal", "from_port": 8080, "to_port": 8080, "protocol": "tcp",
     "cidr_blocks": ["10.0.1.0/24"]},
])
LB = 'resource "aws_lb" "front" {\n  name     = "front"\n  internal = true\n}\n'
MODULE = 'module "network" {\n  source = "terraform-aws-modules/vpc/aws"\n%s  name   = "main"\n}\n'
UNPINNED, PINNED, BUMPED = MODULE % "", MODULE % '  version = "5.1.0"\n', MODULE % '  version = "5.2.0"\n'


def hcl_only(text: str, swap: tuple[str, str] | None = None) -> Side:
    side = base(swap)
    return Side({"main.tf": side.files["main.tf"] + "\n" + text})


# --------------------------------------------------------------------------
# The table
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Case:
    id: str
    before: Side
    after: Side
    decision: str            # SAFE, REVIEW or BLOCK
    complete: bool
    code: str | None         # finding or diagnostic that must explain the result
    section: int             # specification section that owns the row
    wrong_today: tuple[str, ...] = ()   # modes ("hcl", "plan") that fail on the base commit
    absent: tuple[str, ...] = field(default=())  # codes that must not appear


BOTH = ("hcl", "plan")
RETAG_SWAP, RETAG_EDIT = retag()

CASES = [
    # --- section 1: IAM trust ---------------------------------------------
    Case("T1", BASE, BASE.plus(role(OPEN_TRUST)), "BLOCK", True, "public_role_trust", 1),
    Case("T2", BASE,
         Side({"main.tf": SAFE.replace(EC2_HCL, '"Principal": { "AWS": "*" }')},
              _safe_plan(lambda v: v["aws_iam_role.app"].update(assume_role_policy=json.dumps(OPEN_TRUST)))),
         "BLOCK", True, "public_role_trust", 1),
    Case("T3", BASE, BASE.plus(role(trust("*"))), "BLOCK", True, "public_role_trust", 1),
    Case("T4", BASE, BASE.plus(role(trust({"AWS": [f"arn:aws:iam::{OTHER}:root", "*"]}))),
         "BLOCK", True, "public_role_trust", 1),
    Case("T5", BASE,
         BASE.plus(role(trust(ANYONE, condition={"StringEquals": {"sts:ExternalId": "partner-7"}}))),
         "REVIEW", False, "TRUST_POLICY_UNRESOLVED", 1),
    Case("T6", BASE,
         BASE.plus(role(trust(ANYONE, condition={"StringEquals": {"aws:PrincipalOrgID": "o-abcd123456"}}))),
         "REVIEW", True, "restricted_role_trust", 1),
    Case("T7", BASE, BASE.plus(role(trust(ROOT_OTHER))), "REVIEW", True, "external_role_trust", 1),
    Case("T8", BASE,
         BASE.plus(role(trust(GITHUB, "sts:AssumeRoleWithWebIdentity", {"StringEquals": {
             "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}))),
         "BLOCK", True, "public_role_trust", 1),
    Case("T9", BASE, BASE.plus(role(trust(ROOT_OTHER, key="NotPrincipal"))),
         "REVIEW", False, "TRUST_POLICY_UNRESOLVED", 1),
    Case("T10", BASE,
         BASE.plus(role(Raw("var.trust"), unknown={"assume_role_policy": True}), hcl=VAR_TRUST),
         "REVIEW", False, "TRUST_POLICY_UNRESOLVED", 1),
    Case("T11", BASE,
         BASE.plus(role(Raw("data.aws_iam_policy_document.open.json"),
                        plan={"assume_role_policy": json.dumps(OPEN_TRUST)}), hcl=DATA_TRUST),
         "BLOCK", True, "public_role_trust", 1),
    Case("T12", BASE.plus(role(OPEN_TRUST)), base(RETAG_SWAP, RETAG_EDIT).plus(role(OPEN_TRUST)),
         "SAFE", True, "existing:public_role_trust", 1, absent=("public_role_trust",)),
    # --- section 2: KMS and SNS -------------------------------------------
    Case("K1", BASE, BASE.plus(key(access(ANYONE))), "BLOCK", True, "public_kms_policy", 2),
    Case("K2", BASE.plus(key(access(ANYONE))),
         base(RETAG_SWAP, RETAG_EDIT).plus(key(access(ANYONE))),
         "SAFE", True, "existing:public_kms_policy", 2, absent=("public_kms_policy",)),
    Case("K3", BASE, BASE.plus(key(), KEY_POLICY), "BLOCK", True, "public_kms_policy", 2),
    Case("K4", BASE, BASE.plus(key(), GRANT), "REVIEW", False, "UNSUPPORTED_RESOURCE", 2),
    Case("S1", BASE, BASE.plus(topic(access(ANYONE))), "REVIEW", True, "public_sns_policy", 2),
    Case("S2", BASE, BASE.plus(topic(), TOPIC_POLICY), "REVIEW", True, "public_sns_policy", 2),
    # --- section 3: network thresholds -------------------------------------
    Case("N1", BASE, ssh("8.0.0.0/8"), "BLOCK", True, "public_admin_port", 3),
    Case("N2", BASE, ssh("8.0.0.0/9"), "REVIEW", True, "ingress_fact", 3),
    Case("N3", BASE, ssh("8.8.0.0/16"), "REVIEW", True, "ingress_fact", 3),
    Case("N4", BASE, ssh("8.8.8.0/24"), "SAFE", True, "ingress_fact", 3),
    Case("N5", BASE, ssh("8.8.8.8/32"), "SAFE", True, "ingress_fact", 3),
    Case("N6", BASE, ssh("8.8.8.0/24", "8.8.9.0/24"), "REVIEW", True, "ingress_fact", 3),
    # --- section 4: empty input and removal --------------------------------
    Case("E1", BASE, EMPTY, "REVIEW", True, "all_resources_removed", 4),
    Case("E2", EMPTY, EMPTY, "REVIEW", False, "NOTHING_TO_ANALYZE", 4),
    Case("E3", ONLY_VARS, ONLY_VARS, "REVIEW", False, "NOTHING_TO_ANALYZE", 4),
    Case("E4", EMPTY, BASE, "SAFE", True, "note:EMPTY_BASELINE", 4),
    Case("E5", EMPTY, ssh("0.0.0.0/0"), "BLOCK", True, "new_critical_path", 4),
    Case("E6", Side({**BASE.files, "spare.tf": render([PRIVATE_GROUP])},
                    [*BASE.plan, *plan_entries([PRIVATE_GROUP])]),
         BASE, "SAFE", True, None, 4),
    # --- section 5: dependency-aware REVIEW (HCL only) ---------------------
    Case("R1", hcl_only(LB), hcl_only(LB, RETAG_SWAP), "SAFE", False, "inherited:UNSUPPORTED_RESOURCE", 5),
    Case("R2", hcl_only(UNPINNED), hcl_only(UNPINNED, RETAG_SWAP), "REVIEW", False, "UNEXPANDED_MODULE", 5),
    Case("R7", hcl_only(PINNED), hcl_only(PINNED, RETAG_SWAP), "SAFE", False, "inherited:UNEXPANDED_MODULE", 5),
    Case("R3", hcl_only(LB), hcl_only(LB.replace("internal = true", "internal = false")),
         "REVIEW", False, "UNSUPPORTED_RESOURCE", 5),
    Case("R4", hcl_only(PINNED), hcl_only(BUMPED), "REVIEW", False, "UNEXPANDED_MODULE", 5),
    Case("R5", hcl_only(PINNED), hcl_only(PINNED, (SSH_HCL, 'cidr_blocks = ["0.0.0.0/0"]')),
         "BLOCK", False, "new_critical_path", 5),
    Case("R6", hcl_only(LB), hcl_only(LB + "\n" + render([PRIVATE_GROUP])),
         "REVIEW", False, "UNSUPPORTED_RESOURCE", 5),
]

# One module case each for T, K and S (plan JSON: HCL modules are not expanded).
IN_MODULE = {"module": "module.shared"}
# A key or topic policy in a module is read in full from the plan values, so coverage stays complete.
MODULE_CASES = [
    Case("TM", BASE, BASE.plus(role(OPEN_TRUST, **IN_MODULE)), "BLOCK", True, "public_role_trust", 1),
    Case("KM", BASE, BASE.plus(key(access(ANYONE), **IN_MODULE)), "BLOCK", True, "public_kms_policy", 2),
    Case("SM", BASE, BASE.plus(topic(access(ANYONE), **IN_MODULE)), "REVIEW", True, "public_sns_policy", 2),
]


def _other(kind: str, /, **values) -> dict:
    return res(kind, "x", **values)


# Already REVIEW today; listed in section 0 as "must not regress" (HCL only).
PUBLIC = access("*")
KEEP_REVIEW = [
    Case("Q1", BASE, hcl_only(render([_other("aws_glacier_vault", name="q", policy=PUBLIC)])),
         "REVIEW", False, "UNSUPPORTED_RESOURCE", 0),
    Case("Q2", BASE, hcl_only(render([_other("aws_ecr_registry_policy", repository="r", policy=PUBLIC)])),
         "REVIEW", False, "UNSUPPORTED_RESOURCE", 0),
    Case("Q3", BASE, hcl_only(render([_other(
        "aws_lambda_permission", action="lambda:InvokeFunction", function_name="f", principal="*")])),
         "REVIEW", False, "UNSUPPORTED_RESOURCE", 0),
    Case("Q4", BASE, hcl_only(render([_other("aws_backup_vault_policy", name="s", policy=PUBLIC)])),
         "REVIEW", False, "UNSUPPORTED_RESOURCE", 0),
    Case("Q5", BASE, hcl_only(render([_other(
        "aws_ami_launch_permission", image_id="ami-0123456789abcdef0", group="all")])),
         "REVIEW", False, "UNSUPPORTED_RESOURCE", 0),
    Case("Q6", BASE, hcl_only(render([_other(
        "aws_vpc_endpoint", vpc_id="vpc-1", service_name="com.amazonaws.us-east-1.s3", policy=PUBLIC)])),
         "REVIEW", False, "UNSUPPORTED_RESOURCE", 0),
    Case("Q7", BASE, hcl_only(render([_other("aws_opensearch_domain", domain_name="d", access_policies=PUBLIC)])),
         "REVIEW", False, "UNSUPPORTED_RESOURCE", 0),
    Case("Q8", BASE,
         hcl_only(render([PRIVATE_GROUP]), (
             SSH_HCL, "security_groups = [aws_security_group.spare.id]")),
         "REVIEW", False, "UNMODELED_SG_HOP", 0),
]

# Harmless twins of the dangerous rows: these must never become stricter.
TWINS = [
    Case("T-ec2", BASE, BASE.plus(role(trust({"Service": "ec2.amazonaws.com"}))), "SAFE", True, None, 1),
    Case("K-nopolicy", BASE, BASE.plus(key()), "SAFE", True, None, 2),
    Case("K-own", BASE, hcl_only(CALLER + render([OWN_KEY])), "SAFE", True, None, 2),
    Case("S-nopolicy", BASE, BASE.plus(topic()), "SAFE", True, None, 2),
    Case("N-host", BASE, ssh("8.8.8.8/32"), "SAFE", True, None, 3),
    Case("E-first", EMPTY, BASE, "SAFE", True, None, 4),
]


# --------------------------------------------------------------------------
# Running a case
# --------------------------------------------------------------------------
def write_side(directory: Path, side: Side) -> Path:
    directory.mkdir(parents=True)
    for name, text in side.files.items():
        (directory / name).write_text(text, encoding="utf-8")
    return directory


def run_case(case: Case, mode: str, tmp_path: Path):
    if mode == "plan":
        plan_file = tmp_path / "plan.json"
        plan_file.write_text(json.dumps(plan_document(case.before, case.after)), encoding="utf-8")
        before, after = parse_plan_pair(plan_file)
    else:
        before = parse_directory(write_side(tmp_path / "before", case.before))
        after = parse_directory(write_side(tmp_path / "after", case.after))
    diff = compare(analyze(build_graph(before), "before"), analyze(build_graph(after), "after"))
    return diff, decide(diff)


def codes(diff) -> set[str]:
    found = {f.kind for f in diff.new_findings}
    found |= {f"existing:{f.kind}" for f in diff.after.exposures if f not in diff.new_findings}
    for result in (diff.before, diff.after):
        for diagnostic in result.diagnostics:
            if getattr(diagnostic, "inherited", False):
                found.add(f"inherited:{diagnostic.code}")
            elif diagnostic.blocks_analysis:
                found.add(diagnostic.code)
            else:
                found.add(f"note:{diagnostic.code}")
    if diff.new_critical_paths:
        found.add("new_critical_path")
    if getattr(diff, "new_ingress_facts", ()):
        found.add("ingress_fact")
    return found


def check(case: Case, mode: str, tmp_path: Path) -> None:
    diff, decision = run_case(case, mode, tmp_path)
    found = codes(diff)
    assert decision.decision.name == case.decision, (case.id, mode, sorted(found))
    assert diff.complete is case.complete, (case.id, mode, sorted(found))
    if case.code:
        assert case.code in found, (case.id, mode, sorted(found))
    for code in case.absent:
        assert code not in found, (case.id, mode, sorted(found))


def params(cases: list[Case], modes=BOTH) -> list:
    out = []
    for case in cases:
        for mode in modes:
            if mode == "plan" and (case.before.plan is None or case.after.plan is None):
                continue
            marks = [pytest.mark.xfail(strict=True, raises=AssertionError, reason=f"section {case.section}")] \
                if mode in case.wrong_today else []
            out.append(pytest.param(case, mode, id=f"{case.id}-{mode}", marks=marks))
    return out


@pytest.mark.parametrize("case, mode", params(CASES))
def test_baseline(case, mode, tmp_path):
    check(case, mode, tmp_path)


@pytest.mark.parametrize("case, mode", params(MODULE_CASES, ("plan",)))
def test_module(case, mode, tmp_path):
    check(case, mode, tmp_path)


@pytest.mark.parametrize("case, mode", params(KEEP_REVIEW, ("hcl",)))
def test_keep_review(case, mode, tmp_path):
    check(case, mode, tmp_path)


@pytest.mark.parametrize("case, mode", params(TWINS))
def test_twin(case, mode, tmp_path):
    """Harmless twins stay SAFE and complete, with no new finding."""
    diff, decision = run_case(case, mode, tmp_path)
    assert decision.decision.name == "SAFE", sorted(codes(diff))
    assert diff.complete
    assert not diff.new_findings


def test_table_is_whole():
    ids = [c.id for c in CASES]
    expected = ([f"T{i}" for i in range(1, 13)] + [f"K{i}" for i in range(1, 5)] + ["S1", "S2"]
                + [f"N{i}" for i in range(1, 7)] + [f"E{i}" for i in range(1, 7)]
                + [f"R{i}" for i in range(1, 8)])
    assert sorted(ids) == sorted(expected) and len(set(ids)) == len(ids)
    for case in CASES:
        if case.id[0] in "TKSNE":
            assert case.before.plan is not None and case.after.plan is not None, case.id


# --------------------------------------------------------------------------
# End to end: CLI exit code, JSON, SARIF, Markdown and the server job result
# --------------------------------------------------------------------------
E2E = {  # case id -> text every output must carry
    "T1": ("public_role_trust", "anyone with AWS credentials"),
    "K1": ("public_kms_policy", "KMS key"),
    "N2": ("8.0.0.0/9", "8.0.0.0/9"),
    "E1": ("all_resources_removed", "resources were removed"),
}
EXIT = {"SAFE": 0, "REVIEW": 0, "BLOCK": 1}
WORDS = {"SAFE": "SAFE TO MERGE", "REVIEW": "REVIEW REQUIRED", "BLOCK": "BLOCK CHANGE"}
BY_ID = {c.id: c for c in CASES}
E2E_FIXED = {"E1", "T1", "K1", "N2"}


def _cli(case: Case, tmp_path: Path, fmt: str, *flags: str) -> tuple[int, str]:
    before = write_side(tmp_path / "before", case.before)
    after = write_side(tmp_path / "after", case.after)
    out = io.StringIO()
    code = cli_run(["--before", str(before), "--after", str(after), "--format", fmt, *flags], out)
    return code, out.getvalue()


def _e2e_cli(case, tmp_path):
    code, _ = _cli(case, tmp_path, "summary")
    assert code == EXIT[case.decision]
    strict, _ = _cli(case, tmp_path / "strict", "summary", "--fail-on-review")
    assert strict == (0 if case.decision == "SAFE" else 1)


def _e2e_json(case, tmp_path):
    _, text = _cli(case, tmp_path, "json")
    payload = json.loads(text)
    assert payload["decision"] == WORDS[case.decision]
    assert payload["analysis_complete"] is case.complete
    assert E2E[case.id][0] in text


def _e2e_sarif(case, tmp_path):
    _, text = _cli(case, tmp_path, "sarif")
    run = json.loads(text)["runs"][0]
    assert run["properties"]["decision"] == WORDS[case.decision]
    assert any(E2E[case.id][0] in json.dumps(result) for result in run["results"])


def _e2e_md(case, tmp_path):
    _, text = _cli(case, tmp_path, "pr")
    assert WORDS[case.decision] in text
    assert E2E[case.id][1].lower() in text.lower()


def _e2e_job(case, tmp_path):
    pytest.importorskip("fastapi")
    from blastradius.server.analysis import analyze_input
    from blastradius.server.schemas import AnalysisInput

    work = tmp_path / "job"
    work.mkdir()
    payload = AnalysisInput(project_id="p", before_files=case.before.files, after_files=case.after.files)
    result = analyze_input(payload, work, 1000)
    assert result["decision"] == WORDS[case.decision]
    assert result["analysis_complete"] is case.complete
    assert E2E[case.id][0] in json.dumps(result)


CHANNELS = {"cli": _e2e_cli, "json": _e2e_json, "sarif": _e2e_sarif, "md": _e2e_md, "job": _e2e_job}


@pytest.mark.parametrize("case_id, channel", [
    pytest.param(case_id, channel, id=f"{case_id}-{channel}", marks=[] if case_id in E2E_FIXED else [
        pytest.mark.xfail(strict=True, raises=AssertionError, reason=f"section {BY_ID[case_id].section}")])
    for case_id in E2E for channel in CHANNELS
])
def test_e2e(case_id, channel, tmp_path):
    CHANNELS[channel](BY_ID[case_id], tmp_path)


# --------------------------------------------------------------------------
# Standing audit of INERT_TYPES
# --------------------------------------------------------------------------
INERT_REASONS = {
    "aws_vpc": "address space only; reachability comes from security groups",
    "aws_subnet": "address space only; no access decision of its own",
    "aws_route_table": "routing is not part of the reachability model",
    "aws_route_table_association": "routing is not part of the reachability model",
    "aws_route": "routing is not part of the reachability model",
    "aws_internet_gateway": "public reachability is decided by security groups",
    "aws_nat_gateway": "outbound only",
    "aws_eip": "an address; access is decided by the attached security groups",
    "aws_vpc_dhcp_options": "DNS and NTP settings only",
    "aws_vpc_dhcp_options_association": "DNS and NTP settings only",
    "aws_flow_log": "logging only",
    "aws_cloudwatch_log_group": "log storage; no policy attribute",
    "aws_cloudwatch_metric_alarm": "monitoring only",
    "aws_kms_alias": "a name for a key; grants nothing",
    "aws_key_pair": "a public key; access is decided by network rules",
    "aws_ebs_volume": "storage attached to an instance; no access policy",
    "aws_ebs_snapshot": "private unless shared by a separate, unsupported resource",
    "aws_volume_attachment": "attaches storage to an instance",
    "aws_placement_group": "placement only",
    "aws_db_subnet_group": "subnet choice; exposure is checked on the database",
    "aws_db_parameter_group": "engine settings only",
    "aws_db_option_group": "engine settings only",
    "aws_ecr_repository": "access is granted by aws_ecr_repository_policy, which is not inert",
    "aws_ssm_parameter": "no resource policy attribute; access needs IAM",
    "aws_s3_bucket_versioning": "keeps old versions; grants nothing",
    "aws_s3_bucket_lifecycle_configuration": "moves or expires objects; grants nothing",
    "aws_s3_bucket_logging": "writes access logs to a bucket of the same account; grants nothing",
    "aws_s3_bucket_metric": "metrics only",
    "aws_s3_bucket_intelligent_tiering_configuration": "storage class only",
    "aws_cloudwatch_composite_alarm": "an alarm; grants nothing",
    "aws_cloudwatch_dashboard": "a display; grants nothing",
    "aws_cloudwatch_event_rule": "a schedule or filter; what it starts is a separate target, which is not listed",
    "aws_cloudwatch_log_metric_filter": "metrics only",
    "aws_cloudwatch_log_stream": "log storage only",
    "aws_dynamodb_table": "access comes from IAM or a separate policy resource, which is not listed",
    "aws_kinesis_stream": "access comes from IAM or a separate policy resource, which is not listed",
    "aws_ecs_cluster": "a group of services; what runs in it is not listed",
    "aws_elasticache_subnet_group": "names subnets; opens nothing",
    "aws_elasticache_parameter_group": "engine settings; opens nothing",
    "aws_rds_cluster_parameter_group": "engine settings; opens nothing",
    "aws_redshift_subnet_group": "names subnets; opens nothing",
    "aws_secretsmanager_secret_version": "the value of a secret; who can read it is checked on the secret",
    "aws_autoscaling_policy": "capacity only",
    "aws_autoscaling_schedule": "capacity only",
    "aws_appautoscaling_policy": "capacity only",
    "aws_appautoscaling_scheduled_action": "capacity only",
    "aws_egress_only_internet_gateway": "outgoing traffic only",
    "aws_main_route_table_association": "like aws_route_table_association",
    "aws_budgets_budget": "cost alerts only",
    "aws_resourcegroups_group": "a saved search; grants nothing",
    "random_integer": "no cloud resource",
    "random_uuid": "no cloud resource",
    "random_bytes": "no cloud resource",
    "random_shuffle": "no cloud resource",
    "time_static": "no cloud resource",
    "time_offset": "no cloud resource",
    "time_rotating": "no cloud resource",
    "terraform_data": "no cloud resource; its commands are reported on their own",
    "local_sensitive_file": "no cloud resource",
    "tls_cert_request": "no cloud resource",
    "tls_self_signed_cert": "no cloud resource",
    "aws_acm_certificate": "a certificate; grants nothing",
    "aws_s3_bucket_server_side_encryption_configuration": "grants nothing; a changed key is reported on its own",
    "aws_acm_certificate_validation": "a certificate check; grants nothing",
    "aws_route53_zone": "DNS only",
    "aws_route53_record": "DNS only",
    "random_string": "no cloud resource",
    "random_id": "no cloud resource",
    "random_password": "no cloud resource",
    "random_pet": "no cloud resource",
    "null_resource": "no cloud resource",
    "time_sleep": "no cloud resource",
    "local_file": "no cloud resource",
    "tls_private_key": "no cloud resource",
}


def test_inert_listed():
    """Adding an inert type needs a written reason here."""
    assert set(INERT_REASONS) == set(INERT_TYPES)
    assert all(reason.strip() and "\n" not in reason for reason in INERT_REASONS.values())


@pytest.mark.parametrize("kind", [
    pytest.param(kind, id=kind) for kind in sorted(INERT_REASONS)
])
def test_inert_policy(kind, tmp_path):
    """A type is not fully inert when the resource carries a ``policy``."""
    case = Case(kind, BASE, hcl_only(render([res(kind, "audit", policy=access("*"))])), "", False, None, 2)
    diff, decision = run_case(case, "hcl", tmp_path)
    assert decision.decision.name != "SAFE"
    assert not diff.complete or diff.new_findings
