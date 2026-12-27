"""A changed input of a registry module is harmless when it is known to be one harmless setting."""

from pathlib import Path

import pytest

from blastradius.parser.module_inputs_table import TABLE
from blastradius.security.decision import Decision
from tests.test_fewer_questions import BUCKET, TAGGED, _answer
from tests.test_variables_followed import _repo_result

RDS = "terraform-aws-modules/rds/aws"


def _db(version="6.10.0", more='  instance_class = "db.t3.micro"\n', source=RDS):
    pinned = f'  version = "{version}"\n' if version else ""
    return f'module "db" {{\n  source = "{source}"\n{pinned}  identifier = "shop"\n{more}}}\n'


LARGER = '  instance_class = "db.t3.large"\n'


@pytest.mark.parametrize("before, after", [
    (_db(), _db(more=LARGER)),
    (_db(), _db(more=LARGER) + TAGGED),
    (_db(more=""), _db(more=LARGER)),
    (_db(more="  allocated_storage = 20\n"), _db(more="  allocated_storage = 50\n")),
    (_db(more="  instance_class = var.size\n") + 'variable "size" {\n  default = "db.t3.micro"\n}\n',
     _db(more="  instance_class = var.size\n") + 'variable "size" {\n  default = "db.t3.large"\n}\n'),
    (_db("8.1.0", "  memory_size = 128\n", "terraform-aws-modules/lambda/aws"),
     _db("8.1.0", "  memory_size = 512\n", "terraform-aws-modules/lambda/aws")),
], ids=["class", "class-and-tag", "added", "storage", "variable", "lambda"])
def test_a_size_inside_a_known_module_needs_no_review(tmp_path, before, after):
    result, _ = _answer(tmp_path, before + BUCKET, after if TAGGED in after else after + BUCKET)
    assert result.decision is Decision.SAFE


@pytest.mark.parametrize("before, after", [
    (_db(), _db("6.11.0", LARGER)),
    (_db("~> 6.0"), _db("~> 6.0", LARGER)),
    (_db("99.0.0"), _db("99.0.0", LARGER)),
    (_db(None), _db(None, LARGER)),
    (_db(source="terraform-aws-modules/rds-aurora/aws"), _db(more=LARGER, source="terraform-aws-modules/rds-aurora/aws")),
    (_db("6.2.0", "  allocated_storage = 20\n"), _db("6.2.0", "  allocated_storage = 50\n")),
    (_db(), _db(more=LARGER + "  publicly_accessible = true\n")),
    (_db(), _db(more=LARGER + "  count = 0\n")),
    (_db(), _db(more=LARGER).replace('"shop"', '"store"')),
    (_db(more=LARGER + "  deletion_protection = true\n"), _db(more=LARGER + "  deletion_protection = false\n")),
    (_db(), _db(more='  instance_class = data.external.size.result["class"]\n') + 'data "external" "size" {\n  program = ["./size"]\n}\n'),
    (_db(), _db(more=LARGER).replace('"db" {', '"other" {')),
    (_db() + 'resource "aws_security_group" "s" {\n  name = module.db.instance_class\n}\n',
     _db(more=LARGER) + 'resource "aws_security_group" "s" {\n  name = module.db.instance_class\n}\n'),
], ids=["new-version", "range", "unknown-version", "no-version", "refused-module", "version-between", "public", "count",
        "other-name", "protection", "program", "renamed", "read-elsewhere"])
def test_everything_else_in_a_module_call_still_needs_a_person(tmp_path, before, after):
    result, _ = _answer(tmp_path, before, after)
    assert result.decision is not Decision.SAFE


@pytest.mark.parametrize("more, decision", [(LARGER, "SAFE"), (LARGER + "  publicly_accessible = true\n", "REVIEW REQUIRED")])
def test_a_known_module_inside_a_local_module(tmp_path, more, decision):
    before, after = ({"infra/main.tf": 'module "data" {\n  source = "./data"\n}\n', "infra/data/main.tf": _db(more=more)}
                     for more in ('  instance_class = "db.t3.micro"\n', more))
    assert _repo_result(tmp_path, before, after)["decision"].startswith(decision)


def test_the_documented_table_is_the_table_in_the_program():
    text = (Path(__file__).parents[1] / "docs" / "coverage.md").read_text(encoding="utf-8")
    for source, inputs in TABLE.items():
        if "//" in source:
            assert inputs == TABLE[source.split("//")[0]]   # one row for both
            continue
        row, = (line for line in text.splitlines() if line.startswith(f"| `{source}`"))
        assert all(f"`{name}`" in row for name in inputs) and row.count("`") == 2 * (len(inputs) + 1 + ("//" in row))
        ends = [end for runs in inputs.values() for end in runs]
        assert "{}.{}.{} to {}.{}.{} |".format(*min(r[0] for r in ends), *max(r[1] for r in ends)) in row
