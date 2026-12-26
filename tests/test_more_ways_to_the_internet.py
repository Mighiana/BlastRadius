"""Public addressing changes on existing services, load balancers and launch settings."""

import pytest

from blastradius.graph import analyze, build_graph, compare
from blastradius.parser.plan_parser import parse_plan
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import Decision, decide
from tests.test_aws_services_doc import resource
from tests.test_direct_exposure import _entry, _hcl_diff

SETTINGS = [
    ("ecs_service", "network_configuration.assign_public_ip"),
    ("lb", "internal"),
    ("alb", "internal"),
    ("launch_template", "network_interfaces.associate_public_ip_address"),
    ("launch_configuration", "associate_public_ip_address"),
]


def setting(path, value):
    block, _, key = path.rpartition(".")
    text = f"{key} = {value}"
    return f"{block} {{ {text} }}" if block else text


def check(diff, address, path):
    assert decide(diff).decision is Decision.REVIEW
    finding, = diff.new_findings
    assert finding.kind == "internet_path"
    assert finding.resource == address and address in finding.title
    assert finding.current == f"{path} = {'false' if path == 'internal' else 'true'}"
    assert path in finding.fix and ("true" if path == "internal" else "false") in finding.fix


@pytest.mark.parametrize("kind,path", SETTINGS)
def test_existing_only(tmp_path, kind, path):
    private, public = ("true", "false") if path == "internal" else ("false", "true")
    before = resource(kind, setting(path, private))
    after = resource(kind, setting(path, public))
    check(_hcl_diff(tmp_path, before, after), f"aws_{kind}.x", path)
    if path == "internal":
        check(_hcl_diff(tmp_path, before, resource(kind, "")), f"aws_{kind}.x", path)
    for old in ("", after):
        assert not _hcl_diff(tmp_path, old, after).new_findings
    assert not _hcl_diff(tmp_path, after, before).new_findings
    unknown = _hcl_diff(tmp_path, before, resource(kind, setting(path, "var.missing")))
    assert not unknown.new_findings and decide(unknown).decision is Decision.REVIEW
    assert any(d.attribute == path for d in unknown.after.diagnostics)


@pytest.mark.parametrize("kind,path", SETTINGS)
@pytest.mark.parametrize("unknown", [False, True])
def test_plans(kind, path, unknown):
    block, _, key = path.rpartition(".")

    def values(flag):
        return {block: [{key: flag, "unused": "omit"}]} if block else {key: flag}

    private = path == "internal"
    old = _entry("aws_" + kind, "x", values(private), "module.app[0]")
    new = {**old, "values": {} if unknown else values(not private)}
    mask = values(True) if unknown else {block: [{"subnets": True}]} if block else {}
    plan = {"prior_state": {"values": {"root_module": {"resources": [old]}}},
            "planned_values": {"root_module": {"resources": [new]}},
            "resource_changes": [{**new, "change": {"actions": ["update"], "after_unknown": mask}}]}
    reduced = reduce_plan(plan)
    assert "omit" not in str(reduced)
    for data in (plan, reduced):
        diff = compare(*(analyze(build_graph(parse_plan(data, side))) for side in ("before", "after")))
        if unknown:
            assert not diff.new_findings and decide(diff).decision is Decision.REVIEW
            assert any(d.attribute == path and d.code == "UNKNOWN_PLAN_VALUE" for d in diff.after.diagnostics)
        else:
            check(diff, new["address"], path)


@pytest.mark.parametrize("repeat", ["count = 2", 'for_each = { a = 1 }'])
def test_moved_with_inputs(tmp_path, repeat):
    kind, path = SETTINGS[0]
    text = ('variable "public" { default = false }\nlocals { enabled = var.public }\n'
            + resource(kind, repeat + "\n" + setting(path, "local.enabled")))
    after = text.replace('"x"', '"y"').replace("false", "true")
    after += 'moved {\n from = aws_ecs_service.x\n to = aws_ecs_service.y\n}\n'
    check(_hcl_diff(tmp_path, text, after), "aws_ecs_service.y", path)


def test_local_module(tmp_path):
    for side, value in (("before", "true"), ("after", "false")):
        folder = tmp_path / side / "child"
        folder.mkdir(parents=True)
        (folder / "main.tf").write_text(resource("lb", f"internal = {value}"))
    call = 'module "app" { source = "./child" }'
    check(_hcl_diff(tmp_path, call, call), "module.app.aws_lb.x", "internal")


@pytest.mark.parametrize("kind,path", SETTINGS)
def test_other_changes_still_need_review(tmp_path, kind, path):
    before = resource(kind, 'name = "old"')
    diff = _hcl_diff(tmp_path, before, before.replace("old", "new"))
    assert not diff.new_findings
    assert decide(diff).decision is Decision.REVIEW
