"""A route of API Gateway without sign-in is named. The API itself stays outside coverage."""

from __future__ import annotations

import json

import pytest

from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.plan_parser import parse_plan
from blastradius.parser.terraform_parser import parse_directory
from blastradius.plan_export import reduce_plan
from blastradius.security.decision import Decision, decide

ROUTE, METHOD = "aws_apigatewayv2_route", "aws_api_gateway_method"
BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'


def files(tmp_path, before, after):
    sides = []
    for side, text in (("before", before), ("after", after)):
        (tmp_path / side).mkdir()
        (tmp_path / side / "main.tf").write_text(BUCKET + text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(tmp_path / side)), side))
    return compare(*sides)


def block(kind, **settings):
    return f'resource "{kind}" "r" {{\n' + "".join(f"  {k} = {json.dumps(v)}\n" for k, v in settings.items()) + "}\n"


def named(diff):
    return [f.resource for f in diff.new_findings if f.kind == "public_api_route"]


@pytest.mark.parametrize("kind, settings, found", [
    (ROUTE, {"route_key": "GET /orders", "authorization_type": "NONE"}, True),
    (ROUTE, {"route_key": "GET /orders"}, True),
    (ROUTE, {"route_key": "$default"}, True),
    (ROUTE, {"route_key": "$connect", "authorization_type": "none"}, True),
    (ROUTE, {"route_key": "GET /orders", "authorization_type": "JWT"}, False),
    (ROUTE, {"route_key": "GET /orders", "authorization_type": "AWS_IAM"}, False),
    (ROUTE, {"route_key": "GET /orders", "authorization_type": "${var.sign_in}"}, False),
    (ROUTE, {"route_key": "OPTIONS /orders"}, False),
    (ROUTE, {"route_key": "$disconnect"}, False),
    (ROUTE, {"route_key": "sendMessage"}, False),
    (ROUTE, {"route_key": "${local.key}"}, True),
    (ROUTE, {"route_key": "${each.key}", "authorization_type": "NONE"}, True),
    (METHOD, {"http_method": "POST", "authorization": "NONE"}, True),
    (METHOD, {"http_method": "OPTIONS", "authorization": "NONE"}, False),
    (METHOD, {"http_method": "POST", "authorization": "COGNITO_USER_POOLS"}, False),
    (METHOD, {"http_method": "ANY", "authorization": "CUSTOM"}, False),
])
def test_a_new_route(tmp_path, kind, settings, found):
    diff = files(tmp_path, "", block(kind, **settings))
    assert named(diff) == ([f"{kind}.r"] if found else [])
    assert decide(diff).decision is Decision.REVIEW   # the API itself is not read


@pytest.mark.parametrize("before, after, found", [("JWT", "NONE", True), ("NONE", "JWT", False), ("NONE", "NONE", False)])
def test_a_route_that_changes(tmp_path, before, after, found):
    diff = files(tmp_path, *(block(ROUTE, route_key="GET /orders", authorization_type=a) for a in (before, after)))
    assert bool(named(diff)) is found
    if found:
        assert f"{ROUTE}.r does not require sign-in" in decide(diff).headline and diff.score_delta < 0


SOCKET = f'''
resource "{ROUTE}" "connect" {{
  api_id             = aws_apigatewayv2_api.chat.id
  route_key          = "$connect"
  authorization_type = "AWS_IAM"
}}
resource "{ROUTE}" "rest" {{
  api_id    = aws_apigatewayv2_api.chat.id
  route_key = "$default"
}}
'''


def test_the_default_route_of_a_websocket_is_checked_when_the_caller_connects(tmp_path):
    http = SOCKET.replace('"rest"', '"web"').split("}\n")[1].replace("chat", "web") + "}\n"
    assert named(files(tmp_path, "", SOCKET + http)) == [f"{ROUTE}.web"]
    (tmp_path / "open").mkdir()
    assert named(files(tmp_path / "open", "", SOCKET.replace("AWS_IAM", "NONE"))) == [f"{ROUTE}.connect"]


def test_a_rest_method_whose_check_is_not_known_yet():
    data = json.loads(json.dumps(plan(None, {"http_method": "GET"}, {"authorization": True})).replace(ROUTE, METHOD))
    for side in (data, reduce_plan(data)):
        assert not named(compare(*(analyze(build_graph(parse_plan(side, phase)), phase) for phase in ("before", "after"))))


def plan(before, after, unknown=None):
    def side(values):
        rows = [] if values is None else [{"address": f'module.api.{ROUTE}.r["a"]', "mode": "managed", "type": ROUTE, "name": "r",
                                           "index": "a", "values": values}]
        return {"root_module": {"resources": [{"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b",
                                               "values": {"bucket": "b"}}],
                                "child_modules": [{"address": "module.api", "resources": rows}]}}
    change = {"actions": ["create" if before is None else "update"], "before": before, "after": after, "after_unknown": unknown or {}}
    return {"format_version": "1.2", "prior_state": {"values": side(before)}, "planned_values": side(after), "resource_changes": [
        {"address": f'module.api.{ROUTE}.r["a"]', "module_address": "module.api", "mode": "managed", "type": ROUTE, "name": "r",
         "index": "a", "change": change}]}


@pytest.mark.parametrize("after, unknown, found", [
    ({"route_key": "GET /a", "authorization_type": "NONE"}, None, True),
    ({"route_key": "GET /a"}, {"authorization_type": True}, False),
    ({"route_key": "OPTIONS /a", "authorization_type": "NONE"}, None, False),
    ({"authorization_type": "NONE"}, {"route_key": True}, True),
])
def test_plans_full_and_reduced(after, unknown, found):
    full = plan(None, after, unknown)
    for data in (full, reduce_plan(full)):
        diff = compare(*(analyze(build_graph(parse_plan(data, side)), side) for side in ("before", "after")))
        assert named(diff) == ([f'module.api.{ROUTE}.r["a"]'] if found else [])
        assert decide(diff).decision is Decision.REVIEW
