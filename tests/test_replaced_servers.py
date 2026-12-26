"""Standalone aws_instance replacement checks for HCL, Git, local modules, and saved plans."""

from __future__ import annotations

import pytest

from blastradius.security.decision import Decision, decide
from blastradius.security.exposures import PROTECTED_REMOVED
from tests.test_data_loss import _diff, _dir_diff, _git_decision
from tests.test_harmless_changes import diff_of
from tests.test_protection_settings import plan_of

BASE_SERVER = """resource "aws_instance" "web" {{
  ami           = "{ami}"
  instance_type = "{itype}"
{extra}}}
"""


@pytest.mark.parametrize(("before_extra", "after_extra", "expected_cause"), [
    ('  subnet_id = "subnet-1"\n', '  subnet_id = "subnet-2"\n', "subnet_id"),
    ('  availability_zone = "eu-west-1a"\n', '  availability_zone = "eu-west-1b"\n', "availability_zone"),
    ('  key_name = "k1"\n', '  key_name = "k2"\n', "key_name"),
    ('  private_ip = "10.0.1.10"\n', '  private_ip = "10.0.1.11"\n', "private_ip"),
    (
        '  user_data_replace_on_change = true\n  user_data = "echo v1"\n',
        '  user_data_replace_on_change = true\n  user_data = "echo v2"\n',
        "user_data",
    ),
    (
        "  root_block_device {\n    encrypted = false\n  }\n",
        "  root_block_device {\n    encrypted = true\n  }\n",
        "root_block_device.encrypted",
    ),
    (
        '  root_block_device {\n    encrypted  = true\n    kms_key_id = "arn:aws:kms:eu-west-1:111122223333:key/1"\n  }\n',
        '  root_block_device {\n    encrypted  = true\n    kms_key_id = "arn:aws:kms:eu-west-1:111122223333:key/2"\n  }\n',
        "root_block_device.kms_key_id",
    ),
    (
        '  ebs_block_device {\n    device_name = "/dev/sdf"\n    encrypted   = false\n  }\n',
        '  ebs_block_device {\n    device_name = "/dev/sdf"\n    encrypted   = true\n  }\n',
        "ebs_block_device.encrypted",
    ),
    (
        '  ephemeral_block_device {\n    device_name  = "/dev/sdb"\n    virtual_name = "ephemeral0"\n  }\n',
        '  ephemeral_block_device {\n    device_name  = "/dev/sdc"\n    virtual_name = "ephemeral0"\n  }\n',
        "ephemeral_block_device",
    ),
], ids=[
    "subnet", "az", "key_name", "private_ip", "user_data_replace",
    "root_encrypted", "root_kms", "ebs_encrypted", "ephemeral",
])
def test_aws_instance_force_new_settings_produce_one_review_finding(tmp_path, before_extra, after_extra, expected_cause):
    before = BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra=before_extra)
    after = BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra=after_extra)
    diff = _diff(tmp_path / "case", before, after)
    assert decide(diff).decision is Decision.REVIEW
    assert len(diff.new_findings) == 1
    finding = diff.new_findings[0]
    assert finding.kind == PROTECTED_REMOVED
    assert finding.title == "aws_instance.web is replaced"
    assert expected_cause in finding.detail
    assert "root disk" in finding.detail


def test_aws_instance_ami_change_and_disk_wording(tmp_path):
    before = BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra="")
    after = BASE_SERVER.format(ami="ami-2", itype="t3.micro", extra="")
    diff = _diff(tmp_path / "ami", before, after)
    assert decide(diff).decision is Decision.REVIEW
    assert len(diff.new_findings) == 1
    assert "deletes its root disk" in diff.new_findings[0].detail

    # delete_on_termination = false: root disk kept, new server gets an empty one.
    kept_extra = "  root_block_device {\n    delete_on_termination = false\n  }\n"
    d_kept = _diff(tmp_path / "kept", BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra=kept_extra),
                   BASE_SERVER.format(ami="ami-2", itype="t3.micro", extra=kept_extra))
    assert decide(d_kept).decision is Decision.REVIEW
    assert len(d_kept.new_findings) == 1
    assert "root disk is kept" in d_kept.new_findings[0].detail
    assert "empty root disk" in d_kept.new_findings[0].detail

    # Extra ebs_block_device, ephemeral_block_device, and create_before_destroy.
    disks_extra = (
        '  ebs_block_device {\n    device_name = "/dev/sdf"\n    volume_size = 50\n  }\n'
        '  ephemeral_block_device {\n    device_name  = "/dev/sdb"\n    virtual_name = "ephemeral0"\n  }\n'
        "  lifecycle {\n    create_before_destroy = true\n  }\n"
    )
    d_disks = _diff(tmp_path / "disks", BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra=disks_extra),
                    BASE_SERVER.format(ami="ami-2", itype="t3.micro", extra=disks_extra))
    assert decide(d_disks).decision is Decision.REVIEW
    assert len(d_disks.new_findings) == 1
    detail = d_disks.new_findings[0].detail
    assert "ebs_block_device" in detail
    assert "ephemeral" in detail
    assert "create_before_destroy does not copy disk data" in detail
    before_cause = detail.split(" Caused by:")[0]
    assert before_cause.count(".") <= 2


def test_item2_edge_cases(tmp_path):
    # Module called twice: changing only module "a" input flags only module.a; changing shared module flags both
    mod_var = 'variable "ami" {}\nresource "aws_instance" "web" {\n  ami = var.ami\n  instance_type = "t3.micro"\n}\n'
    r_b = 'module "a" {\n  source = "./srv"\n  ami = "ami-1"\n}\nmodule "b" {\n  source = "./srv"\n  ami = "ami-1"\n}\n'
    r_a = 'module "a" {\n  source = "./srv"\n  ami = "ami-2"\n}\nmodule "b" {\n  source = "./srv"\n  ami = "ami-1"\n}\n'
    d_one = _dir_diff(tmp_path / "mod2_one", {"main.tf": r_b, "srv/main.tf": mod_var}, {"main.tf": r_a, "srv/main.tf": mod_var})
    assert decide(d_one).decision is Decision.REVIEW
    assert [f.title for f in d_one.new_findings] == ["module.a.aws_instance.web is replaced"]

    mod_lit = BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra="")
    mod_lit2 = BASE_SERVER.format(ami="ami-2", itype="t3.micro", extra="")
    r_lit = 'module "a" {\n  source = "./srv"\n}\nmodule "b" {\n  source = "./srv"\n}\n'
    d_both = _dir_diff(tmp_path / "mod2_both", {"main.tf": r_lit, "srv/main.tf": mod_lit}, {"main.tf": r_lit, "srv/main.tf": mod_lit2})
    assert sorted(f.title for f in d_both.new_findings) == ["module.a.aws_instance.web is replaced", "module.b.aws_instance.web is replaced"]

    # ami = var.ami where only terraform.tfvars changes -> REVIEW
    tf_var = 'variable "ami" {}\nresource "aws_instance" "web" {\n  ami = var.ami\n  instance_type = "t3.micro"\n}\n'
    d_tfvars = _dir_diff(tmp_path / "tfvars", {"main.tf": tf_var, "terraform.tfvars": 'ami = "ami-1"\n'},
                         {"main.tf": tf_var, "terraform.tfvars": 'ami = "ami-2"\n'})
    assert decide(d_tfvars).decision is Decision.REVIEW
    assert [f.title for f in d_tfvars.new_findings] == ["aws_instance.web is replaced"]

    # for_each set where one key is only added -> zero replacement findings
    fe1 = BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra='  for_each = toset(["a"])\n')
    fe2 = BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra='  for_each = toset(["a", "b"])\n')
    assert not any(f.kind == PROTECTED_REMOVED for f in _diff(tmp_path / "fe_add", fe1, fe2).new_findings)

    # ASG + launch template changing image_id -> SAFE, no finding
    asg1 = (
        'resource "aws_launch_template" "t" {\n  name_prefix = "app-"\n  image_id = "ami-1"\n  instance_type = "t3.micro"\n}\n'
        'resource "aws_autoscaling_group" "g" {\n  min_size = 1\n  max_size = 2\n'
        '  launch_template {\n    id = aws_launch_template.t.id\n    version = "$Latest"\n  }\n}\n'
    )
    d_asg = _diff(tmp_path / "asg", asg1, asg1.replace("ami-1", "ami-2"))
    assert decide(d_asg).decision is Decision.SAFE
    assert d_asg.new_findings == []

    # Brand-new aws_instance -> SAFE, no finding
    vpc = 'resource "aws_vpc" "v" {\n  cidr_block = "10.0.0.0/16"\n}\n'
    d_new = _diff(tmp_path / "new_srv", vpc, vpc + BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra=""))
    assert decide(d_new).decision is Decision.SAFE
    assert d_new.new_findings == []


def test_aws_instance_ignore_changes_and_in_place_updates_stay_safe(tmp_path):
    # ignore_changes = [ami] -> SAFE
    ig_ami = "  lifecycle {\n    ignore_changes = [ami]\n  }\n"
    assert decide(_diff(tmp_path / "ig_ami", BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra=ig_ami),
                        BASE_SERVER.format(ami="ami-2", itype="t3.micro", extra=ig_ami))).decision is Decision.SAFE

    # ignore_changes = all -> SAFE
    ig_all = "  lifecycle {\n    ignore_changes = all\n  }\n"
    assert decide(_diff(tmp_path / "ig_all", BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra=ig_all),
                        BASE_SERVER.format(ami="ami-2", itype="t3.micro", extra=ig_all))).decision is Decision.SAFE

    # ignore_changes = [root_block_device[0].encrypted] -> SAFE
    ig_root = (
        "  root_block_device {\n    encrypted = %s\n  }\n"
        "  lifecycle {\n    ignore_changes = [root_block_device[0].encrypted]\n  }\n"
    )
    assert decide(_diff(tmp_path / "ig_root", BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra=ig_root % "false"),
                        BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra=ig_root % "true"))).decision is Decision.SAFE

    # instance_type change is an in-place update with a stop, no replacement -> SAFE
    assert decide(_diff(tmp_path / "itype", BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra=""),
                        BASE_SERVER.format(ami="ami-1", itype="t3.large", extra=""))).decision is Decision.SAFE

    # root_block_device volume_size growth is in-place -> SAFE
    r1 = "  root_block_device {\n    volume_size = 20\n    volume_type = \"gp3\"\n  }\n"
    r2 = "  root_block_device {\n    volume_size = 40\n    volume_type = \"gp3\"\n  }\n"
    assert decide(_diff(tmp_path / "vol_grow", BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra=r1),
                        BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra=r2))).decision is Decision.SAFE


def test_aws_instance_count_for_each_vars_locals_data_and_local_module(tmp_path):
    # count: ami change -> REVIEW; growing count -> SAFE
    c1 = BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra="  count = 1\n")
    c2 = BASE_SERVER.format(ami="ami-2", itype="t3.micro", extra="  count = 1\n")
    c_grow = BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra="  count = 2\n")
    assert decide(_diff(tmp_path / "c_ami", c1, c2)).decision is Decision.REVIEW
    assert not any(f.kind == PROTECTED_REMOVED for f in _diff(tmp_path / "c_grow", c1, c_grow).new_findings)

    # for_each key rename -> REVIEW
    fe1 = BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra='  for_each = toset(["a"])\n')
    fe2 = BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra='  for_each = toset(["b"])\n')
    assert decide(_diff(tmp_path / "fe_swap", fe1, fe2)).decision is Decision.REVIEW

    # var.ami: unchanged literal <-> default -> SAFE; default changed -> REVIEW
    v1 = 'variable "ami" {\n  default = "ami-1"\n}\nresource "aws_instance" "web" {\n  ami = var.ami\n  instance_type = "t3.micro"\n}\n'
    v2 = v1.replace("ami-1", "ami-2")
    lit = BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra="")
    assert decide(_diff(tmp_path / "v_same", lit, v1)).decision is Decision.SAFE
    assert decide(_diff(tmp_path / "v_chg", v1, v2)).decision is Decision.REVIEW

    # local.ami: unchanged -> SAFE; changed -> REVIEW
    l1 = 'locals {\n  ami = "ami-1"\n}\nresource "aws_instance" "web" {\n  ami = local.ami\n  instance_type = "t3.micro"\n}\n'
    l2 = l1.replace("ami-1", "ami-2")
    assert decide(_diff(tmp_path / "l_same", l1, l1 + "# comment\n")).decision is Decision.SAFE
    assert decide(_diff(tmp_path / "l_chg", l1, l2)).decision is Decision.REVIEW

    # data "aws_ami" with most_recent = true: unchanged text -> SAFE; filter changed -> REVIEW
    d_ami = (
        'data "aws_ami" "ubuntu" {\n  most_recent = true\n  owners = ["099720109477"]\n'
        '  filter {\n    name = "name"\n    values = ["ubuntu-%s"]\n  }\n}\n'
        'resource "aws_instance" "web" {\n  ami = data.aws_ami.ubuntu.id\n  instance_type = "t3.micro"\n}\n'
    )
    assert decide(_diff(tmp_path / "data_same", d_ami % "22.04", d_ami % "22.04" + "# noop\n")).decision is Decision.SAFE
    assert decide(_diff(tmp_path / "data_chg", d_ami % "22.04", d_ami % "24.04")).decision is Decision.REVIEW

    # Local module & Git mode
    mod_before = BASE_SERVER.format(ami="ami-1", itype="t3.micro", extra="")
    mod_after = BASE_SERVER.format(ami="ami-2", itype="t3.micro", extra="")
    root = 'module "app" {\n  source = "./app"\n}\n'
    d_mod = _dir_diff(tmp_path / "mod", {"main.tf": root, "app/main.tf": mod_before},
                      {"main.tf": root, "app/main.tf": mod_after})
    assert decide(d_mod).decision is Decision.REVIEW
    assert len(d_mod.new_findings) == 1
    assert d_mod.new_findings[0].title == "module.app.aws_instance.web is replaced"
    assert _git_decision(tmp_path / "git_mod", {"main.tf": root, "app/main.tf": mod_before},
                         {"main.tf": root, "app/main.tf": mod_after})["decision"] == "REVIEW REQUIRED"


def test_launch_template_and_asg_do_not_trigger_server_replacement(tmp_path):
    lt1 = 'resource "aws_launch_template" "t" {\n  name_prefix = "app-"\n  image_id = "ami-1"\n  instance_type = "t3.micro"\n}\n'
    lt2 = lt1.replace("ami-1", "ami-2")
    diff = _diff(tmp_path / "lt", lt1, lt2)
    assert not any(f.kind == PROTECTED_REMOVED for f in diff.new_findings)


def test_aws_instance_saved_plan_replace_vs_update():
    # Replaced in plan -> ONE REVIEW finding
    plan_rep = plan_of(
        "aws_instance",
        {"ami": "ami-1", "instance_type": "t3.micro", "root_block_device": [{"delete_on_termination": True}]},
        {"ami": "ami-2", "instance_type": "t3.micro", "root_block_device": [{"delete_on_termination": True}]},
        actions=["delete", "create"],
    )
    plan_rep["resource_changes"][0]["change"]["replace_paths"] = [["ami"]]
    d_rep = diff_of(plan_rep)
    assert decide(d_rep).decision is Decision.REVIEW
    assert len(d_rep.new_findings) == 1
    assert d_rep.new_findings[0].kind == PROTECTED_REMOVED
    assert "ami" in d_rep.new_findings[0].detail

    # Plan with delete_on_termination = false -> honest wording
    plan_kept = plan_of(
        "aws_instance",
        {"ami": "ami-1", "instance_type": "t3.micro", "root_block_device": [{"delete_on_termination": False}]},
        {"ami": "ami-2", "instance_type": "t3.micro", "root_block_device": [{"delete_on_termination": False}]},
        actions=["delete", "create"],
    )
    plan_kept["resource_changes"][0]["change"]["replace_paths"] = [["ami"]]
    d_kept = diff_of(plan_kept)
    assert decide(d_kept).decision is Decision.REVIEW
    assert "root disk is kept" in d_kept.new_findings[0].detail

    # In-place instance_type update in plan -> SAFE
    plan_upd = plan_of(
        "aws_instance",
        {"ami": "ami-1", "instance_type": "t3.micro"},
        {"ami": "ami-1", "instance_type": "t3.large"},
        actions=["update"],
    )
    assert decide(diff_of(plan_upd)).decision is Decision.SAFE
