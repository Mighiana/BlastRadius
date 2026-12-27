"""A policy document and merged tags count like the same thing written out."""

from itertools import product

import pytest

from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.provider_tags import decisive
from blastradius.parser.terraform_parser import parse_directory
from blastradius.parser.variables import merged_tags
from blastradius.security.decision import Decision, decide
from blastradius.graph import analyze, build_graph, compare

BASE = """
resource "aws_s3_bucket" "b" {
  bucket = "b"
  tags   = %s
}
resource "aws_iam_role" "r" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}
resource "aws_iam_instance_profile" "p" {
  role = aws_iam_role.r.name
}
resource "aws_instance" "i" {
  ami                    = "x"
  vpc_security_group_ids = [aws_security_group.g.id]
  iam_instance_profile   = aws_iam_instance_profile.p.name
}
resource "aws_security_group" "g" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["%s"]
  }
}
"""
SENSITIVE = '{ Sensitive = "true" }'
ARN, OBJECTS = "aws_s3_bucket.b.arn", '"${aws_s3_bucket.b.arn}/*"'
GRANTS = {
    "objects": ('"s3:GetObject"', OBJECTS, "Allow"),
    "bucket and objects": ('"s3:GetObject", "s3:ListBucket"', f"{ARN}, {OBJECTS}", "Allow"),
    "every bucket": ('"s3:*"', '"*"', "Allow"),
    "logs": ('"logs:PutLogEvents"', '"*"', "Allow"),
    "another bucket": ('"s3:GetObject"', '"arn:aws:s3:::other/*"', "Allow"),
    "administrator": ('"*"', '"*"', "Allow"),
    "deny": ('"s3:*"', OBJECTS, "Deny"),
    "unknown": ('"s3:GetObject"', "var.unknown", "Allow"),
    "unknown inside": ('"s3:GetObject"', '"${var.unknown}/*"', "Allow"),
}


def policy(as_document: bool, grant: str, extra: str = "") -> str:
    actions, resources, effect = GRANTS[grant]
    if not as_document:
        return (f'resource "aws_iam_role_policy" "x" {{\n  role = aws_iam_role.r.id\n  policy = jsonencode({{ Statement = '
                f'[{{ Effect = "{effect}", Action = [{actions}], Resource = [{resources}] }}] }})\n}}\n')
    return (f'data "aws_iam_policy_document" "d" {{\n{extra}  statement {{\n    effect = "{effect}"\n    actions = [{actions}]\n'
            f'    resources = [{resources}]\n  }}\n}}\nresource "aws_iam_role_policy" "x" {{\n  role = aws_iam_role.r.id\n'
            '  policy = data.aws_iam_policy_document.d.json\n}\n')


def answer(folder, before: str, after: str) -> Decision:
    results = []
    for side, text in (("before", before), ("after", after)):
        (folder / side).mkdir(parents=True)
        (folder / side / "main.tf").write_text(text, encoding="utf-8")
        results.append(analyze(build_graph(parse_directory(folder / side))))
    return decide(compare(*results)).decision


@pytest.mark.parametrize("ranges", [("10.0.0.0/8", "0.0.0.0/0"), ("0.0.0.0/0", "0.0.0.0/0"), ("10.0.0.0/8", "10.0.0.0/8")],
                         ids=["opened", "open", "closed"])
@pytest.mark.parametrize(("old", "new"), list(product(GRANTS, GRANTS)))
def test_a_document_counts_like_json(tmp_path, old, new, ranges):
    answers = [answer(tmp_path / str(form), BASE % (SENSITIVE, ranges[0]) + policy(form, old),
                      BASE % (SENSITIVE, ranges[1]) + policy(form, new)) for form in (False, True)]
    assert answers[0] is answers[1]
    if ranges[1] == "0.0.0.0/0" and new == "objects" and (ranges[0] != ranges[1] or old in ("logs", "another bucket")):
        assert answers[1] is Decision.BLOCK
    if new.startswith("unknown") and old != new:
        assert answers[1] is not Decision.SAFE


@pytest.mark.parametrize("extra", ["  source_policy_documents = [var.other]\n", '  dynamic "statement" {\n    for_each = var.x\n  }\n'],
                         ids=["source", "dynamic"])
def test_a_document_that_is_not_read_in_full_needs_review(tmp_path, extra):
    closed = BASE % (SENSITIVE, "10.0.0.0/8")
    assert answer(tmp_path, closed + policy(True, "logs"), closed + policy(True, "logs", extra)) is Decision.REVIEW


def test_a_document_that_is_missing_or_there_twice_needs_review(tmp_path):
    closed = BASE % (SENSITIVE, "10.0.0.0/8")
    document, _, role = policy(True, "logs").partition('resource "aws_iam_role_policy"')
    role = 'resource "aws_iam_role_policy"' + role
    assert answer(tmp_path / "missing", closed + document + role, closed + role) is Decision.REVIEW
    assert answer(tmp_path / "twice", closed + document + role, closed + document + document + role) is Decision.REVIEW


@pytest.mark.parametrize(("tags", "sensitive"), [
    ('merge({ Team = "a" }, { Sensitive = "true" })', True),
    ('merge(local.tags, { Sensitive = "true" })', True),
    ('merge({ Sensitive = "true" }, local.tags)', True),
    ('merge({ Sensitive = "false" }, { "Sensitive" = "true" })', True),
    ('merge({ Sensitive = "true" }, { Sensitive = "false" })', False),
    ('merge(local.tags, { Name = "x, y" })', False),
])
def test_merged_tags_count_like_one_map(tmp_path, tags, sensitive):
    shared = 'locals {\n  tags = { Team = "a" }\n}\n' + policy(False, "objects")
    before, after = (BASE % (tags, cidr) + shared for cidr in ("10.0.0.0/8", "0.0.0.0/0"))
    written = '{ Sensitive = "%s" }' % str(sensitive).lower()
    expected = answer(tmp_path / "written", BASE % (written, "10.0.0.0/8") + shared, BASE % (written, "0.0.0.0/0") + shared)
    assert answer(tmp_path / "merged", before, after) is expected
    assert not sensitive or expected is Decision.BLOCK


@pytest.mark.parametrize("tags", ['merge({ Team = "a" }, var.more)', 'merge([{ Sensitive = "true" }]...)', "merge(module.x.tags)"])
def test_tags_that_are_not_known_need_review(tmp_path, tags):
    before, after = (BASE % (value, "10.0.0.0/8") for value in ('{ Team = "a" }', tags))
    assert answer(tmp_path, before, after) is Decision.REVIEW


def _headline(folder, before: str, after: str, in_module: bool = False) -> str:
    results = []
    for side, text in (("before", before), ("after", after)):
        place = folder / side / ("m" if in_module else "")
        place.mkdir(parents=True)
        (place / "main.tf").write_text(text, encoding="utf-8")
        if in_module:
            (folder / side / "main.tf").write_text('module "a" {\n  source = "./m"\n}\n', encoding="utf-8")
        results.append(analyze(build_graph(parse_directory(folder / side))))
    decision = decide(compare(*results))
    assert decision.decision is Decision.REVIEW
    return decision.headline


@pytest.mark.parametrize("resource", [OBJECTS, ARN, f"{ARN}, {OBJECTS}"])
def test_every_action_on_a_bucket_is_every_s3_action(tmp_path, resource):
    texts = {actions: BASE % (SENSITIVE, "0.0.0.0/0") + (
        'resource "aws_iam_role_policy" "x" {\n  role = aws_iam_role.r.id\n  policy = jsonencode({ Statement = [{ Effect = "Allow", '
        f'Action = "{actions}", Resource = [{resource}] }}] }})\n}}\n') for actions in ("s3:GetObject", "s3:*", "*")}
    named = _headline(tmp_path / "all", texts["s3:GetObject"], texts["*"])
    assert named == _headline(tmp_path / "s3", texts["s3:GetObject"], texts["s3:*"])
    assert "aws_iam_role.r is allowed to use s3:*" in named
    assert answer(tmp_path / "same", texts["s3:*"], texts["*"]) is Decision.SAFE


@pytest.mark.parametrize(("in_module", "name"), [(False, "aws_instance.i"), (True, "module.a.aws_instance.i")])
def test_a_review_names_what_became_reachable(tmp_path, in_module, name):
    text = ('resource "aws_security_group" "g" {\n  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = "tcp"\n'
            '    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\nresource "aws_security_group" "h" {}\n'
            'resource "aws_instance" "i" {\n  ami = "x"\n  vpc_security_group_ids = [aws_security_group.%s.id]\n}\n')
    assert _headline(tmp_path, text % "h", text % "g", in_module) == (
        f"{name} can now be reached from the internet. Review this before merging.")


@pytest.mark.parametrize(("tags", "known"), [
    ('merge(var.t, { Sensitive = "true" })', True),
    ('merge({ Sensitive = "true" }, var.t)', False),
    ('merge({ Sensitive = "true" }, { Team = var.team })', True),
    ('merge({ Sensitive = "true" }, { Sensitive = var.team })', False),
    ('merge({ Sensitive = "true" }, { (var.team) = "x" })', False),
    ('merge(local.tags, { Sensitive = "true" }, { Sensitive = "false", Team = var.team })', None),
    ('{ Team = var.team, Sensitive = "true" }', True),
    ('{ Team = var.team, DataClassification = var.team }', False),
    ('{ (var.team) = "true" }', False),
    ('{ Team = var.team }', None),
], ids=range(10))
def test_other_tags_hide_no_sensitive_data(tmp_path, tags, known):
    """True: the bucket is sensitive. None: it is not. False: a person has to look."""
    more = 'variable "t" {}\nvariable "team" {}\nlocals {\n  tags = { Team = var.team }\n}\n' + policy(False, "objects")
    closed, opened = (BASE % (tags, cidr) + more for cidr in ("10.0.0.0/8", "0.0.0.0/0"))
    plain = {True: '{ Sensitive = "true" }', None: '{ Team = "a" }'}.get(known)
    if plain:
        written = [BASE % (plain, cidr) + more for cidr in ("10.0.0.0/8", "0.0.0.0/0")]
        assert answer(tmp_path / "a", closed, opened) is answer(tmp_path / "b", *written)
        assert (answer(tmp_path / "c", closed, opened) is Decision.BLOCK) is (known is True)
    else:
        assert answer(tmp_path / "a", closed, opened) is Decision.REVIEW


@pytest.mark.parametrize("value, expected", [
    ('${merge(var.t, {Sensitive = "1"})}', {"Sensitive": '"1"'}), ("${merge(var.t, {Sensitive = 1})}", {"Sensitive": "1"}),
    ("${merge(var.t, {Sensitive = true})}", {"Sensitive": True}), ("${merge(var.t, {Sensitive = 0})}", None),
    ("${merge({Team = var.t}, {A = 2})}", {"Team": "${var.t}", "A": "2"}), ("${merge({Sensitive = 1}, var.t)}", None),
    ('${merge(var.t, {A = "x"}, {Sensitive = "1"})}', {"A": '"x"', "Sensitive": '"1"'}),
])
def test_the_map_behind_merged_tags(value, expected):
    assert merged_tags(value) == (value if expected is None else expected)


@pytest.mark.parametrize("tags, expected", [
    ({"Sensitive": '"true"', "Team": "${var.t}"}, {}), ({"Sensitive": "true"}, {}), ({"Sensitive": 1}, {}),
    ({'"Team"': "${var.t}"}, {}), ({"Sensitive": "${var.t}", "Team": '"a"'}, {"Sensitive": "${var.t}"}), ("${var.t}", "${var.t}"),
])
def test_the_tags_that_decide(tags, expected):
    assert decisive(tags) == expected


def test_the_team_of_a_sensitive_bucket_changes(tmp_path):
    more = 'variable "team" {\n  default = "a"\n}\nlocals {\n  tags = { Team = %s, Stage = "x" }\n}\n' + policy(False, "objects")
    before, after = (BASE % ('merge(local.tags, { Sensitive = "true" })', "0.0.0.0/0") + more % team for team in ("var.team", '"b"'))
    assert answer(tmp_path, before, after) is Decision.SAFE
