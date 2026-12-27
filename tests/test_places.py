"""Where to look: a REVIEW names the edited parts that nothing settled, and nothing else."""

import io
import json
import subprocess

import pytest

from blastradius.cli import json_payload, run
from blastradius.graph import analyze, build_graph, compare
from blastradius.parser import parse_directory
from blastradius.report import build_pr_comment, build_report
from blastradius.security.decision import Decision, decide
from blastradius.server.github_comment import evidence

# Parts that are not read. They were there before every change below.
OLD = '''
resource "aws_lb" "old" { name = "old" }
resource "aws_iam_role_policy_attachment" "old" {
  role       = "app"
  policy_arn = "arn:aws:iam::123456789012:policy/app"
}
module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "19.11.0"
}
variable "size" { default = "t3.micro" }
resource "aws_instance" "web" {
  ami           = "ami-1"
  instance_type = var.size
}
resource "aws_wafv2_web_acl" "front" {
  name  = "front"
  scope = "REGIONAL"
}
data "aws_iam_policy_document" "app" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["*"]
  }
}
resource "aws_iam_policy" "app" { policy = data.aws_iam_policy_document.app.json }
'''


def diff_of(tmp_path, before, after, **options):
    results = []
    for side, text in (("before", before), ("after", after)):
        folder = tmp_path / side
        folder.mkdir(exist_ok=True)
        (folder / "main.tf").write_text(text, encoding="utf-8")
        results.append(analyze(build_graph(parse_directory(folder)), str(folder)))
    return compare(*results, **{"same_files": True, **options})


def places(diff):
    return [(place.address, place.text) for place in diff.places]


@pytest.mark.parametrize("edit, address, text, topic", [
    pytest.param(lambda t: t.replace("19.11.0", "19.12.0"), "module.eks", "version 19.11.0 -> 19.12.0", "module that is not read",
                 id="module-version"),
    pytest.param(lambda t: t.replace('"REGIONAL"', '"CLOUDFRONT"'), "aws_wafv2_web_acl.front", "scope changed", "network", id="setting"),
    pytest.param(lambda t: t.replace("s3:GetObject", "s3:PutObject"), "data.aws_iam_policy_document.app", "statement changed", "permissions", id="document"),
    pytest.param(lambda t: t + 'resource "aws_lb" "new" { name = "new" }\n', "aws_lb.new", "is new", "network", id="new"),
    pytest.param(lambda t: t.replace('resource "aws_lb" "old" { name = "old" }\n', ""), "aws_lb.old", "was removed", "network", id="removed"),
])
def test_the_edited_part_is_named_and_the_old_parts_are_not(tmp_path, edit, address, text, topic):
    diff = diff_of(tmp_path, OLD, edit(OLD))
    decision = decide(diff)
    assert decision.decision is Decision.REVIEW
    assert places(diff) == [(address, text)]
    assert f"Look at one place before merging ({topic}): {address}: {text}." in decision.headline
    assert "aws_iam_role_policy_attachment.old" not in decision.headline


def test_harmless_edits_are_not_places(tmp_path):
    after = OLD.replace("t3.micro", "t3.small")
    assert decide(diff_of(tmp_path, OLD, after)).decision is Decision.SAFE
    diff = diff_of(tmp_path, OLD, after.replace("19.11.0", "19.12.0"))
    assert places(diff) == [("module.eks", "version 19.11.0 -> 19.12.0")]
    assert decide(diff).headline.endswith("The other edits in this change need no review.")


def test_through_a_local(tmp_path):
    before = OLD + 'locals { rules = ["a"] }\nresource "aws_wafv2_ip_set" "s" { addresses = local.rules }\n'
    diff = diff_of(tmp_path, before, before.replace('["a"]', '["b"]'))
    assert places(diff) == [("aws_wafv2_ip_set.s", "addresses changed through local.rules")]


def test_a_service_outside_aws(tmp_path):
    before = OLD + 'resource "fastly_service_vcl" "cdn" { name = "a" }\n'
    diff = diff_of(tmp_path, before, before.replace('name = "a"', 'name = "b"'))
    headline = decide(diff).headline
    assert decide(diff).decision is Decision.REVIEW
    assert "in AWS changes here. It does not check fastly, so look at this place yourself: fastly_service_vcl.cdn: name changed." in headline
    # Beside an edit in AWS that sentence would be wrong. What is in AWS comes first.
    diff = diff_of(tmp_path, before, before.replace('name = "a"', 'name = "b"').replace("REGIONAL", "CLOUDFRONT"))
    assert decide(diff).headline.startswith("Look at 2 places before merging (network, not AWS): aws_wafv2_web_acl.front")


def test_a_danger_comes_first(tmp_path):
    bucket = '''
resource "aws_s3_bucket" "b" { bucket = "b" }
resource "aws_s3_bucket_policy" "b" {
  bucket = aws_s3_bucket.b.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "${aws_s3_bucket.b.arn}/*" }] })
}
'''
    diff = diff_of(tmp_path, OLD, OLD + bucket)
    assert decide(diff).headline.startswith("aws_s3_bucket.b can now be reached from the internet. Look at one place")
    assert places(diff) == [("aws_s3_bucket_policy.b", "is new")]


def test_a_part_that_is_defined_twice(tmp_path):
    twice = OLD + 'resource "aws_lb" "old" { name = "other" }\n'
    diff = diff_of(tmp_path, twice, twice.replace("t3.micro", "t3.small"))
    assert decide(diff).decision is Decision.REVIEW
    assert places(diff) == [("aws_lb.old", "is defined more than once")]
    for before, after in ((OLD, twice), (twice, OLD), (twice, twice.replace('"other"', '"third"'))):
        assert ("aws_lb.old" in str(places(diff_of(tmp_path, before, after))))


def test_a_harmless_edit_beside_something_unknown(tmp_path):
    before = OLD + 'data "external" "e" { program = ["p", aws_instance.web.id] }\nresource "aws_lb" "e" { name = data.external.e.result.name }\n'
    diff = diff_of(tmp_path, before, before.replace("t3.micro", "t3.small"))
    assert decide(diff).decision is Decision.REVIEW
    assert places(diff) == [("var.size", "default changed, and something that is not read may use it")]


def test_no_place_without_a_review(tmp_path):
    assert diff_of(tmp_path, OLD, OLD).places == []


def test_a_secret_is_never_shown(tmp_path):
    before = OLD.replace("19.11.0", "password-1")
    assert "password" not in str(places(diff_of(tmp_path, before, before.replace("password-1", "password-2"))))


def test_every_report_has_the_places(tmp_path):
    after = OLD + "".join(f'resource "aws_lb" "n{n}" {{ name = "n{n}" }}\n' for n in range(5))
    diff = diff_of(tmp_path, OLD, after)
    decision = decide(diff)
    payload = json_payload(diff, decision)
    assert [row["address"] for row in payload["places_to_look"]] == [f"aws_lb.n{n}" for n in range(5)]
    assert payload["places_to_look"][0]["text"] == "is new"
    assert "and 2 more" in decision.headline
    text, comment = build_report(diff, decision), build_pr_comment(diff, decision)
    assert "Also look at:\n  aws_lb.n3: is new\n  aws_lb.n4: is new\n" in text
    assert "**Also look at:**" in comment and "aws\\_lb.n4: is new" in comment
    assert "There before this change and not read: " in text and "aws_iam_role_policy_attachment.old" in text.replace("\\", "")
    stored = {**payload, "headline": decision.headline, "diagnostics": payload["coverage_diagnostics"]}
    github = evidence(stored, decision.decision.value)
    assert "- `aws_lb.n4`: is new" in github and "role_policy_attachment" not in github


def test_a_changed_data_file_is_named(tmp_path):
    def git(*args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args],
                       cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    (tmp_path / "infra").mkdir()
    (tmp_path / "rules").mkdir()
    (tmp_path / "infra/main.tf").write_text(OLD + 'locals { rules = [for f in fileset("../rules", "*.json") : file("../rules/${f}")] }\n'
                                            'resource "aws_wafv2_ip_set" "s" { addresses = local.rules }\n')
    for value in ("1", "2"):
        (tmp_path / "rules/a.json").write_text(value)
        git("add", "-A")
        git("commit", "-qm", value)
    out = io.StringIO()
    run(["--repo", str(tmp_path), "--base", "HEAD~1", "--head", "HEAD", "--terraform-dir", "infra", "--format", "json"], out)
    result = json.loads(out.getvalue())
    assert result["decision"] == "REVIEW REQUIRED"
    assert [(row["address"], row["text"]) for row in result["places_to_look"]] == [
        ("../rules/a.json", "changed, and the Terraform code may use this file")]


@pytest.mark.parametrize("record, safe", [
    ('type = "A"\n ttl = 60\n records = ["10.0.0.1"]', True), ('type = "TXT"\n records = ["v=spf1 -all"]', False),
    ('type = "NS"\n records = ["ns.example.com"]', False), ('type = "MX"\n records = ["1 mail.example.com"]', False),
    ("type = var.size\n records = []", False), ("records = []", False)])
def test_a_dns_record_opens_nothing(tmp_path, record, safe):
    """It names an address. Who may connect there is decided elsewhere. Other records can give a right."""
    text = f'resource "aws_route53_record" "r" {{\n zone_id = "Z"\n name = "a"\n {record}\n}}\n'
    for before, after in ((OLD, OLD + text), (OLD + text, OLD), (OLD + text, OLD + text.replace('name = "a"', 'name = "b"'))):
        assert (decide(diff_of(tmp_path, before, after)).decision is Decision.SAFE) is safe


@pytest.mark.parametrize("kind, safe", [
    ("datadog_monitor", True), ("datadog_role", False), ("datadog_api_key", False), ("datadog_monitor_config_policy", False),
    ("aws_cloudwatch_query_definition", True), ("aws_cloudwatch_log_destination", False), ("aws_cloudwatch_dashboard", True)])
def test_what_only_watches(tmp_path, kind, safe):
    text = f'resource "{kind}" "x" {{\n name = "a"\n}}\n'
    for before, after in ((OLD, OLD + text), (OLD + text, OLD), (OLD + text, OLD + text.replace('"a"', '"b"'))):
        assert (decide(diff_of(tmp_path, before, after)).decision is Decision.SAFE) is safe
    runs = text.replace('name = "a"', 'name = "a"\n provisioner "local-exec" {\n  command = "x"\n }')
    assert decide(diff_of(tmp_path, OLD, OLD + runs)).decision is Decision.REVIEW


def test_a_larger_first_disk(tmp_path):
    disk = OLD.replace("instance_type = var.size", "instance_type = var.size\n  root_block_device {\n    volume_size = 20\n    encrypted = true\n  }")
    assert decide(diff_of(tmp_path, disk, disk.replace("= 20", "= 40"))).decision is Decision.SAFE
    assert decide(diff_of(tmp_path, disk, disk.replace("= 20", "= 10"))).decision is Decision.REVIEW
    assert decide(diff_of(tmp_path, disk, disk.replace("= 20", "= 40").replace("encrypted = true", "encrypted = false"))).decision is Decision.REVIEW


@pytest.mark.parametrize("setting, topic", [("subnet_ids", "network"), ("policy", "permissions"), ("size", "module that is not read")])
def test_the_topic_of_a_new_module(tmp_path, setting, topic):
    module = f'module "new" {{\n  source = "example/net/aws"\n  {setting} = ["a"]\n}}\n'
    for before, after in ((OLD, OLD + module), (OLD + module, OLD)):
        assert [(place.address, place.topic) for place in diff_of(tmp_path, before, after).places] == [("module.new", topic)]


def test_topics_of_the_whole_list(tmp_path):
    """Files are sorted in with the rest, and a data source of another service is not AWS either."""
    from blastradius.graph.places import edited_places, find_places
    before = OLD + 'data "github_repository" "r" { full_name = "a/b" }\nresource "fastly_service_vcl" "cdn" { name = "a" }\n'
    after = before.replace("a/b", "a/c").replace('name = "a"', 'name = "b"')
    diff = diff_of(tmp_path, before, after, same_values=False, values_file="terraform.tfvars")
    assert [place.topic for place in diff.places] == ["files", "not AWS", "not AWS"]
    blocks = [side.graph.graph["blocks"] for side in (diff.before, diff.after)]
    for found in (find_places(*blocks), edited_places(*blocks)):
        assert {(place.address, place.provider, place.topic) for place in found} >= {
            ("data.github_repository.r", "github", "not AWS")}
