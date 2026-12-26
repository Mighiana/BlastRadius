"""Inputs of registry modules that are one harmless setting: the table, the lookup and the reader. No network."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from blastradius.parser.harmless import HARMLESS_SETTINGS
from blastradius.parser.module_inputs import exact_version, harmless_input
from blastradius.parser.module_inputs_table import TABLE

ROOT = Path(__file__).resolve().parent.parent
RDS = "terraform-aws-modules/rds/aws"


@pytest.fixture(scope="module")
def reader():
    spec = importlib.util.spec_from_file_location("derive_module_inputs", ROOT / "scripts" / "derive_module_inputs.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


VARIABLE = 'variable "instance_class" {\n  default = null\n}\n'
DATABASE = 'resource "aws_db_instance" "this" {\n  engine = "postgres"\n  instance_class = var.instance_class\n%s}\n'


def test_every_row_of_the_table_is_a_harmless_setting_of_the_same_name():
    assert TABLE
    for source, inputs in TABLE.items():
        assert source.startswith("terraform-aws-modules/")
        for name, runs in inputs.items():
            assert runs
            for low, high, resource_type, setting in runs:
                assert setting == name and name in HARMLESS_SETTINGS[resource_type]
                assert low <= high and low[0] == high[0], "a range never crosses a major version"
                assert name != "tags"


def test_a_version_that_was_read_gives_the_setting():
    low, high, resource_type, setting = TABLE[RDS]["instance_class"][0]
    for version in (low, high):
        text = "{}.{}.{}".format(*version)
        assert harmless_input(RDS, text, "instance_class") == (resource_type, setting)
        assert harmless_input(f"registry.terraform.io/{RDS}", f"= {text}", "instance_class") == (resource_type, setting)
    assert harmless_input(f"{RDS}//modules/db_instance", "{}.{}.{}".format(*low), "instance_class") == (
        "aws_db_instance", "instance_class")


def test_a_version_outside_what_was_read_gives_nothing():
    last = max(run[1] for run in TABLE[RDS]["instance_class"])
    first = min(run[0] for run in TABLE[RDS]["instance_class"])
    assert harmless_input(RDS, f"{last[0]}.{last[1]}.{last[2] + 1}", "instance_class") is None
    assert harmless_input(RDS, f"{last[0] + 1}.0.0", "instance_class") is None
    assert harmless_input(RDS, f"{first[0] - 1}.9.9", "instance_class") is None


@pytest.mark.parametrize("version", ["~> 6.0", ">= 6.1.0", ">= 6.1.0, < 7.0.0", "6.1", "6", "6.1.0-rc1", "6.1.0 ", " 6.1.x",
                                     "", None, 6, "${var.v}", "!= 6.1.0", "6.1.0, 6.2.0"],
                         ids=lambda v: repr(v))
def test_only_one_exact_released_version_counts(version):
    if version == "6.1.0 ":
        assert exact_version(version) == (6, 1, 0)
        return
    assert exact_version(version) is None
    assert harmless_input(RDS, version, "instance_class") is None


@pytest.mark.parametrize("source", [
    "terraform-aws-modules/rds/azurerm", "someone/rds/aws", "terraform-aws-modules/rds", "./modules/rds",
    "git::https://github.com/terraform-aws-modules/terraform-aws-rds.git?ref=v6.1.0",
    "github.com/terraform-aws-modules/terraform-aws-rds", "app.terraform.io/terraform-aws-modules/rds/aws",
    "terraform-aws-modules/rds/aws//modules/db_subnet_group", "terraform-aws-modules/rds/aws//modules/../modules/db_instance",
    "terraform-aws-modules/rds/aws?x=1", "${var.source}", "", None,
])
def test_another_module_gives_nothing(source):
    low = TABLE[RDS]["instance_class"][0][0]
    assert harmless_input(source, "{}.{}.{}".format(*low), "instance_class") is None


def test_another_input_gives_nothing():
    low = TABLE[RDS]["instance_class"][0][0]
    for name in ("tags", "publicly_accessible", "engine", "username", "instance_classes", "", "INSTANCE_CLASS"):
        assert harmless_input(RDS, "{}.{}.{}".format(*low), name) is None


def test_the_reader_accepts_an_input_that_is_one_setting(reader, tmp_path):
    root = write(tmp_path, {"main.tf": DATABASE % "", "variables.tf": VARIABLE})
    assert reader.derive(root, "", ["instance_class", "allocated_storage"]) == {
        "instance_class": ("aws_db_instance", "instance_class")}


@pytest.mark.parametrize("more", [
    '  count = var.instance_class == null ? 0 : 1\n',
    '  tags = { size = var.instance_class }\n',
    '  lifecycle {\n    precondition {\n      condition = var.instance_class != ""\n      error_message = "x"\n    }\n  }\n',
], ids=["count", "tag", "condition"])
def test_the_reader_refuses_an_input_used_a_second_time_in_the_resource(reader, tmp_path, more):
    root = write(tmp_path, {"main.tf": DATABASE % more, "variables.tf": VARIABLE})
    assert reader.derive(root, "", ["instance_class"]) == {}


@pytest.mark.parametrize("more", [
    'locals {\n  size = var.instance_class\n}\n',
    'output "size" {\n  value = var.instance_class\n}\n',
    'resource "aws_ssm_parameter" "p" {\n  name = "p"\n  type = "String"\n  value = var.instance_class\n}\n',
    'resource "aws_rds_cluster" "c" {\n  instance_class = var.instance_class\n}\n',
    'resource "aws_rds_cluster_instance" "i" {\n  instance_class = var.instance_class\n}\n',
    'module "other" {\n  source = "terraform-aws-modules/kms/aws"\n  instance_class = var.instance_class\n}\n',
    'module "other" {\n  source = "./inner"\n  size = var.instance_class\n}\n',
    '# var.instance_class is the size\n',
], ids=["local", "output", "other-resource", "not-harmless-there", "second-type", "registry-module", "other-name", "comment"])
def test_the_reader_refuses_an_input_used_elsewhere(reader, tmp_path, more):
    root = write(tmp_path, {"main.tf": DATABASE % "" + more, "variables.tf": VARIABLE,
                            "inner/main.tf": 'variable "size" {}\n'})
    assert reader.derive(root, "", ["instance_class"]) == {}


@pytest.mark.parametrize("value", ['coalesce(var.instance_class, "db.t3.micro")', '"${var.instance_class}x"',
                                   "var.create ? var.instance_class : null", "local.instance_class", '"db.t3.micro"'],
                         ids=["function", "text", "condition", "local", "fixed"])
def test_the_reader_refuses_a_value_that_is_not_the_input_itself(reader, tmp_path, value):
    root = write(tmp_path, {"main.tf": (DATABASE % "").replace("var.instance_class", value),
                            "variables.tf": VARIABLE + 'variable "create" {}\nlocals {\n  instance_class = "x"\n}\n'})
    assert reader.derive(root, "", ["instance_class"]) == {}


def test_the_reader_refuses_an_input_that_is_not_declared_or_a_folder_it_cannot_read(reader, tmp_path):
    root = write(tmp_path, {"main.tf": DATABASE % ""})
    assert reader.derive(root, "", ["instance_class"]) == {}
    write(root, {"variables.tf": VARIABLE, "more.tf.json": "{}"})
    assert reader.derive(root, "", ["instance_class"]) == {}
    (root / "more.tf.json").unlink()
    write(root, {"broken.tf": 'resource "x" {\n'})
    assert reader.derive(root, "", ["instance_class"]) == {}
    assert reader.derive(root, "missing", ["instance_class"]) == {}
    assert reader.derive(root, "..", ["instance_class"]) == {}


def test_the_reader_follows_a_module_of_the_same_repository(reader, tmp_path):
    call = 'module "db" {\n  source = "./modules/db"\n  instance_class = var.instance_class\n}\n'
    root = write(tmp_path, {"main.tf": call, "variables.tf": VARIABLE,
                            "modules/db/main.tf": DATABASE % "", "modules/db/variables.tf": VARIABLE})
    assert reader.derive(root, "", ["instance_class"]) == {"instance_class": ("aws_db_instance", "instance_class")}
    write(root, {"modules/db/outputs.tf": 'output "size" {\n  value = var.instance_class\n}\n'})
    assert reader.derive(root, "", ["instance_class"]) == {}
    (root / "modules/db/outputs.tf").unlink()
    write(root, {"main.tf": call.replace("./modules/db", "../elsewhere")})
    assert reader.derive(root, "", ["instance_class"]) == {}
    write(root, {"main.tf": 'module "db" {\n  source = "./"\n  instance_class = var.instance_class\n}\n'})
    assert reader.derive(root, "", ["instance_class"]) == {}


def test_ranges_join_only_neighbours_with_the_same_answer_inside_one_major_version(reader):
    yes, other = ("aws_db_instance", "instance_class"), ("aws_rds_cluster_instance", "instance_class")
    answers = {(5, 0, 0): yes, (5, 1, 0): yes, (5, 2, 0): None, (5, 3, 0): yes, (6, 0, 0): yes, (6, 1, 0): other,
               (7, 0, 0): None}
    assert reader.ranges(answers) == [
        ((5, 0, 0), (5, 1, 0), *yes), ((5, 3, 0), (5, 3, 0), *yes), ((6, 0, 0), (6, 0, 0), *yes),
        ((6, 1, 0), (6, 1, 0), *other)]
    assert reader.ranges({}) == []


def test_the_table_in_the_package_is_what_the_reader_writes(reader):
    assert reader.TABLE_FILE.read_text(encoding="utf-8") == reader.render(TABLE)
    assert set(reader.NAMES) <= {name for names in HARMLESS_SETTINGS.values() for name in names}
    assert "tags" not in reader.NAMES
