"""Edits that only make a setting stricter answer SAFE beside parts that are not read; similar ones do not.

Every accepted edit has at least two near misses: the reverse direction, a value that is not known,
`count` or `for_each`, a second change in the same block, a replacement, MFA delete, a key of another
account, a removed key group or geographic rule, or a changed function. A wrong SAFE is far worse than
a needless REVIEW, so the near misses are the larger part of this file.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from blastradius.graph.attack_paths import analyze
from blastradius.graph.diff_engine import compare
from blastradius.graph.graph_builder import build_graph
from blastradius.parser.terraform_parser import parse_directory
from blastradius.security.decision import Decision, decide
from tests.test_harmless_changes import PLAN, SAFE, added, decision, entry, quiet
from tests.test_harmless_new_resources import AES, create, named, written

LB = '\nresource "aws_lb" "front" {\n  name = "front"\n}\n'   # a part that is not read
BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
VARIABLE = 'variable "v" {\n  default = "x"\n}\n'
STRICTER, REVIEW = Decision.SAFE, Decision.REVIEW


def files(tmp_path, before: str, after: str) -> Decision:
    sides = []
    for label, text in (("before", before), ("after", after)):
        folder = tmp_path / label
        folder.mkdir()
        (folder / "main.tf").write_text(SAFE + LB + text, encoding="utf-8")
        sides.append(analyze(build_graph(parse_directory(folder)), label))
    return decide(compare(*sides)).decision


def versioning(status: str = '"Enabled"', more: str = "", head: str = "") -> str:
    return (f'resource "aws_s3_bucket_versioning" "v" {{\n{head}  bucket = aws_s3_bucket.b.id\n'
            f'  versioning_configuration {{\n    status = {status}\n{more}  }}\n}}\n')


def encryption(algorithm: str = '"AES256"', key: str = "") -> str:
    return ('resource "aws_s3_bucket_server_side_encryption_configuration" "e" {\n  bucket = aws_s3_bucket.b.id\n  rule {\n'
            f'    apply_server_side_encryption_by_default {{\n      sse_algorithm = {algorithm}\n{key}    }}\n  }}\n}}\n')


def distribution(behavior: str = "", certificate: str = "", restrictions: str = "", ordered: str = "", head: str = "") -> str:
    behavior = behavior or '    viewer_protocol_policy = "allow-all"\n'
    certificate = certificate or '    minimum_protocol_version = "TLSv1"\n'
    restrictions = restrictions or '      restriction_type = "none"\n'
    return (f'resource "aws_cloudfront_distribution" "d" {{\n{head}  enabled = true\n  default_cache_behavior {{\n'
            f'    target_origin_id = "s3"\n    allowed_methods  = ["GET", "HEAD"]\n    cached_methods   = ["GET", "HEAD"]\n{behavior}  }}\n'
            f'{ordered}  viewer_certificate {{\n    acm_certificate_arn = "arn:aws:acm:us-east-1:111122223333:certificate/c"\n'
            f'    ssl_support_method = "sni-only"\n{certificate}  }}\n'
            f'  restrictions {{\n    geo_restriction {{\n{restrictions}    }}\n  }}\n}}\n')


def vpp(value: str, more: str = "") -> str:
    return f"    viewer_protocol_policy = {value}\n{more}"


def ordered(policy: str, more: str = "") -> str:
    return (f'  ordered_cache_behavior {{\n    path_pattern = "/api/*"\n    target_origin_id = "s3"\n'
            f'    allowed_methods = ["GET", "HEAD"]\n    cached_methods = ["GET", "HEAD"]\n    viewer_protocol_policy = {policy}\n{more}  }}\n')


def tls(value: str, more: str = "") -> str:
    return f"    minimum_protocol_version = {value}\n{more}"


def geo(kind: str, places: str = "") -> str:
    return f'      restriction_type = "{kind}"\n' + (f"      locations = {places}\n" if places else "")


def groups(value: str) -> str:
    return vpp('"https-only"', f"    trusted_key_groups = {value}\n" if value else "")


def access_block(values: dict[str, str], head: str = "") -> str:
    lines = "".join(f"  {name} = {value}\n" for name, value in values.items())
    return f'resource "aws_s3_bucket_public_access_block" "p" {{\n{head}  bucket = aws_s3_bucket.b.id\n{lines}}}\n'


FOUR = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
ON = dict.fromkeys(FOUR, "true")


def server(tokens: str, more: str = "", kind: str = "aws_instance") -> str:
    image = 'ami = "ami-01"\n  instance_type = "t3.micro"\n' if kind == "aws_instance" else 'image_id = "ami-01"\n'
    return (f'resource "{kind}" "s" {{\n  {image}  metadata_options {{\n    http_endpoint = "enabled"\n'
            f'    http_tokens = {tokens}\n{more}  }}\n}}\n')


def queue(value: str, more: str = "") -> str:
    return f'resource "aws_sqs_queue" "q" {{\n  name = "jobs"\n  sqs_managed_sse_enabled = {value}\n{more}}}\n'


def repository(scan: str = "false", tags: str = '"MUTABLE"', more: str = "") -> str:
    return (f'resource "aws_ecr_repository" "r" {{\n  name = "app"\n  image_tag_mutability = {tags}\n'
            f'  image_scanning_configuration {{\n    scan_on_push = {scan}\n  }}\n{more}}}\n')


def trail(value: str, more: str = "") -> str:
    return (f'resource "aws_cloudtrail" "t" {{\n  name = "audit"\n  s3_bucket_name = "audit-logs"\n'
            f'  enable_log_file_validation = {value}\n{more}}}\n')


def logs(days: str) -> str:
    return f'resource "aws_cloudwatch_log_group" "g" {{\n  name = "app"\n  retention_in_days = {days}\n}}\n'


def account_block(values: dict[str, str], more: str = "") -> str:
    lines = "".join(f"  {name} = {value}\n" for name, value in values.items())
    return f'resource "aws_s3_account_public_access_block" "a" {{\n{lines}{more}}}\n'


ACCESS_CONTROL = ('resource "aws_cloudfront_origin_access_control" "o" {\n  name = "s3"\n  origin_access_control_origin_type = "s3"\n'
                  '  signing_behavior = "always"\n  signing_protocol = "sigv4"\n}\n')
EACH = '  for_each = toset(["a"])\n'
COUNT = "  count = 1\n"

# name: (before, after, expected answer)
CASES: dict[str, tuple[str, str, Decision]] = {
    # --- S3 versioning, a new resource for a bucket that exists
    "versioning new": (BUCKET, BUCKET + versioning(), STRICTER),
    "versioning new suspended": (BUCKET, BUCKET + versioning('"Suspended"'), REVIEW),
    "versioning new from a variable": (BUCKET + VARIABLE, BUCKET + VARIABLE + versioning("var.v"), REVIEW),
    "versioning new from a local": (BUCKET + 'locals {\n  s = "Enabled"\n}\n', BUCKET + 'locals {\n  s = "Enabled"\n}\n' + versioning("local.s"), REVIEW),
    "versioning new with MFA delete": (BUCKET, BUCKET + versioning(more='    mfa_delete = "Enabled"\n'), REVIEW),
    "versioning new with count": (BUCKET, BUCKET + versioning(head=COUNT), REVIEW),
    "versioning new with for_each": (BUCKET, BUCKET + versioning(head=EACH), REVIEW),
    "versioning new for another account": (BUCKET, BUCKET + versioning(head='  expected_bucket_owner = "444455556666"\n'), REVIEW),
    # --- S3 versioning, switched on in place
    "versioning suspended to enabled": (BUCKET + versioning('"Suspended"'), BUCKET + versioning(), STRICTER),
    "versioning enabled to suspended": (BUCKET + versioning(), BUCKET + versioning('"Suspended"'), REVIEW),
    "versioning suspended to a variable": (BUCKET + VARIABLE + versioning('"Suspended"'), BUCKET + VARIABLE + versioning("var.v"), REVIEW),
    "versioning enabled and MFA delete": (BUCKET + versioning('"Suspended"'), BUCKET + versioning(more='    mfa_delete = "Enabled"\n'), REVIEW),
    "versioning enabled with MFA delete removed": (BUCKET + versioning('"Suspended"', '    mfa_delete = "Enabled"\n'), BUCKET + versioning(), REVIEW),
    "versioning enabled for another bucket": (BUCKET + versioning('"Suspended"'), BUCKET + versioning().replace("aws_s3_bucket.b.id", '"other"'), REVIEW),
    "versioning enabled with count": (BUCKET + versioning('"Suspended"', head=COUNT), BUCKET + versioning(head=COUNT), STRICTER),
    "versioning enabled from count.index": (BUCKET + versioning('"Suspended"', head=COUNT),
                                            BUCKET + versioning('count.index == 0 ? "Enabled" : "Suspended"', head=COUNT), REVIEW),
    "versioning enabled from each.value": (BUCKET + versioning('"Suspended"', head=EACH), BUCKET + versioning("each.value", head=EACH), REVIEW),
    # --- S3 versioning together with encryption
    "versioning and encryption of a new bucket": ("", BUCKET + versioning() + encryption(), STRICTER),
    "versioning and encryption of a bucket that exists": (BUCKET, BUCKET + versioning() + encryption(), REVIEW),
    "versioning and a key of another account": (BUCKET, BUCKET + versioning() + encryption(
        '"aws:kms"', '      kms_master_key_id = "arn:aws:kms:eu-central-1:444455556666:key/k"\n'), REVIEW),
    # --- inline versioning of a bucket (deprecated form)
    "inline versioning on": (BUCKET.replace("}\n", "  versioning {\n    enabled = false\n  }\n}\n"),
                             BUCKET.replace("}\n", "  versioning {\n    enabled = true\n  }\n}\n"), STRICTER),
    "inline versioning off": (BUCKET.replace("}\n", "  versioning {\n    enabled = true\n  }\n}\n"),
                              BUCKET.replace("}\n", "  versioning {\n    enabled = false\n  }\n}\n"), REVIEW),
    "inline versioning on with MFA delete": (BUCKET.replace("}\n", "  versioning {\n    enabled = false\n  }\n}\n"),
                                             BUCKET.replace("}\n", "  versioning {\n    enabled = true\n    mfa_delete = true\n  }\n}\n"), REVIEW),
    "inline versioning from a variable": (VARIABLE + BUCKET.replace("}\n", "  versioning {\n    enabled = false\n  }\n}\n"),
                                          VARIABLE + BUCKET.replace("}\n", "  versioning {\n    enabled = var.v\n  }\n}\n"), REVIEW),
    # --- CloudFront: HTTP for viewers
    "viewer protocol redirect": (distribution(), distribution(vpp('"redirect-to-https"')), STRICTER),
    "viewer protocol https only": (distribution(vpp('"redirect-to-https"')), distribution(vpp('"https-only"')), STRICTER),
    "viewer protocol allow all to https only": (distribution(), distribution(vpp('"https-only"')), STRICTER),
    "viewer protocol of a path": (distribution(ordered=ordered('"allow-all"')), distribution(ordered=ordered('"https-only"')), STRICTER),
    "viewer protocol back to allow all": (distribution(vpp('"https-only"')), distribution(vpp('"allow-all"')), REVIEW),
    "viewer protocol https only to redirect": (distribution(vpp('"https-only"')), distribution(vpp('"redirect-to-https"')), REVIEW),
    "viewer protocol from a variable": (VARIABLE + distribution(), VARIABLE + distribution(vpp("var.v")), REVIEW),
    "viewer protocol from each.value": (distribution(head=EACH), distribution(vpp("each.value"), head=EACH), REVIEW),
    "viewer protocol and another origin": (distribution(), distribution(vpp('"https-only"').replace("", "") + '    path_pattern = "x"\n'), REVIEW),
    "viewer protocol and a new function": (distribution(), distribution(vpp('"https-only"', '    function_association {\n'
                                           '      event_type = "viewer-request"\n      function_arn = "arn:aws:cloudfront::111122223333:function/f"\n    }\n')), REVIEW),
    "viewer protocol and a changed Lambda": (
        distribution(vpp('"allow-all"', '    lambda_function_association {\n      event_type = "origin-request"\n'
                                        '      lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:f:1"\n    }\n')),
        distribution(vpp('"https-only"', '    lambda_function_association {\n      event_type = "origin-request"\n'
                                         '      lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:f:2"\n    }\n')), REVIEW),
    "viewer protocol and a longer cache time": (distribution(vpp('"allow-all"', "    default_ttl = 60\n")),
                                                distribution(vpp('"https-only"', "    default_ttl = 90\n")), REVIEW),
    "key group and a longer cache time": (distribution(groups("") + "    default_ttl = 60\n"),
                                          distribution(groups("[aws_cloudfront_key_group.k.id]") + "    default_ttl = 90\n"), REVIEW),
    "viewer protocol of a path that moved": (distribution(ordered=ordered('"allow-all"')),
                                             distribution(ordered=ordered('"https-only"').replace("/api/*", "/*")), REVIEW),
    # --- CloudFront: TLS for viewers
    "minimum TLS raised": (distribution(), distribution(certificate=tls('"TLSv1.2_2021"')), STRICTER),
    "minimum TLS raised one step": (distribution(certificate=tls('"TLSv1.2_2019"')), distribution(certificate=tls('"TLSv1.2_2021"')), STRICTER),
    "minimum TLS lowered": (distribution(certificate=tls('"TLSv1.2_2021"')), distribution(certificate=tls('"TLSv1"')), REVIEW),
    "minimum TLS to a policy that is not proven": (distribution(certificate=tls('"TLSv1.2_2021"')), distribution(certificate=tls('"TLSv1.3_2025"')), REVIEW),
    "minimum TLS from a variable": (VARIABLE + distribution(), VARIABLE + distribution(certificate=tls("var.v")), REVIEW),
    "minimum TLS and another certificate": (distribution(), distribution(certificate=tls('"TLSv1.2_2021"')).replace("certificate/c", "certificate/d"), REVIEW),
    "minimum TLS and the default certificate": (distribution(), distribution(certificate=tls('"TLSv1.2_2021"', "    cloudfront_default_certificate = true\n")), REVIEW),
    # --- CloudFront: countries
    "geo rule added": (distribution(), distribution(restrictions=geo("blacklist", '["KP"]')), STRICTER),
    "geo allow list added": (distribution(), distribution(restrictions=geo("whitelist", '["DE", "AT"]')), STRICTER),
    "geo more blocked": (distribution(restrictions=geo("blacklist", '["KP"]')), distribution(restrictions=geo("blacklist", '["KP", "IR"]')), STRICTER),
    "geo fewer allowed": (distribution(restrictions=geo("whitelist", '["DE", "AT"]')), distribution(restrictions=geo("whitelist", '["DE"]')), STRICTER),
    "geo rule removed": (distribution(restrictions=geo("whitelist", '["DE"]')), distribution(), REVIEW),
    "geo fewer blocked": (distribution(restrictions=geo("blacklist", '["KP", "IR"]')), distribution(restrictions=geo("blacklist", '["KP"]')), REVIEW),
    "geo more allowed": (distribution(restrictions=geo("whitelist", '["DE"]')), distribution(restrictions=geo("whitelist", '["DE", "US"]')), REVIEW),
    "geo block list turned into an allow list": (distribution(restrictions=geo("blacklist", '["KP"]')),
                                                 distribution(restrictions=geo("whitelist", '["KP"]')), REVIEW),
    "geo countries from a variable": (VARIABLE + distribution(), VARIABLE + distribution(restrictions=geo("blacklist", "var.v")), REVIEW),
    # --- CloudFront: signed URLs
    "key group required": (distribution(groups("")), distribution(groups("[aws_cloudfront_key_group.k.id]")), STRICTER),
    "key group removed": (distribution(groups("[aws_cloudfront_key_group.k.id]")), distribution(groups("")), REVIEW),
    "second key group": (distribution(groups("[aws_cloudfront_key_group.k.id]")),
                         distribution(groups("[aws_cloudfront_key_group.k.id, aws_cloudfront_key_group.j.id]")), REVIEW),
    "key group replaced": (distribution(groups("[aws_cloudfront_key_group.k.id]")), distribution(groups("[aws_cloudfront_key_group.j.id]")), REVIEW),
    "key group from a variable": (VARIABLE + distribution(groups("")), VARIABLE + distribution(groups("[var.v]")), REVIEW),
    "key group beside a trusted signer": (distribution(vpp('"https-only"', '    trusted_signers = ["self"]\n')),
                                          distribution(vpp('"https-only"', '    trusted_signers = ["self"]\n    trusted_key_groups = '
                                                           '[aws_cloudfront_key_group.k.id]\n')), REVIEW),
    "trusted signer removed": (distribution(vpp('"https-only"', '    trusted_signers = ["self"]\n')), distribution(vpp('"https-only"')), REVIEW),
    # --- CloudFront: origin access control
    "origin access control new": ("", ACCESS_CONTROL, STRICTER),
    "origin access control with count": ("", ACCESS_CONTROL.replace('"o" {\n', '"o" {\n' + COUNT), REVIEW),
    "origin access control that a distribution uses": (distribution(), ACCESS_CONTROL + distribution().replace(
        "  enabled = true\n", '  enabled = true\n  origin {\n    domain_name = "b.s3.amazonaws.com"\n    origin_id = "s3"\n'
        '    origin_access_control_id = aws_cloudfront_origin_access_control.o.id\n  }\n'), REVIEW),
    "origin access identity new": ("", 'resource "aws_cloudfront_origin_access_identity" "i" {\n  comment = "s3"\n}\n', REVIEW),
    # --- S3 Block Public Access of a bucket
    **{f"block {name} on": (BUCKET + access_block({**ON, name: "false"}), BUCKET + access_block(ON), STRICTER) for name in FOUR},
    "block all four on": (BUCKET + access_block(dict.fromkeys(FOUR, "false")), BUCKET + access_block(ON), STRICTER),
    "block off": (BUCKET + access_block(ON), BUCKET + access_block({**ON, "block_public_policy": "false"}), REVIEW),
    "block one on and one off": (BUCKET + access_block({**ON, "block_public_acls": "false"}),
                                 BUCKET + access_block({**ON, "restrict_public_buckets": "false"}), REVIEW),
    "block from a variable": (VARIABLE + BUCKET + access_block({**ON, "block_public_acls": "false"}),
                              VARIABLE + BUCKET + access_block({**ON, "block_public_acls": "var.v"}), REVIEW),
    "block of another bucket": (BUCKET + access_block({**ON, "block_public_acls": "false"}),
                                BUCKET + access_block(ON).replace("aws_s3_bucket.b.id", '"other"'), REVIEW),
    # --- S3 Block Public Access of the account
    "account block new": ("", account_block(ON), STRICTER),
    "account block new with one off": ("", account_block({**ON, "block_public_policy": "false"}), REVIEW),
    "account block new for another account": ("", account_block(ON, '  account_id = "444455556666"\n'), REVIEW),
    # --- EC2 metadata (IMDSv2)
    "tokens required on a server": (server('"optional"'), server('"required"'), STRICTER),
    "tokens required on a launch template": (server('"optional"', kind="aws_launch_template"),
                                             server('"required"', kind="aws_launch_template"), STRICTER),
    "tokens optional again": (server('"required"'), server('"optional"'), REVIEW),
    "tokens required and the endpoint changed": (server('"optional"'), server('"required"').replace('"enabled"', '"disabled"'), REVIEW),
    "tokens required and a longer hop limit": (server('"optional"'), server('"required"', "    http_put_response_hop_limit = 3\n"), REVIEW),
    "tokens from a variable": (VARIABLE + server('"optional"'), VARIABLE + server("var.v"), REVIEW),
    "tokens on a launch configuration": (server('"optional"', kind="aws_launch_configuration"),
                                         server('"required"', kind="aws_launch_configuration"), REVIEW),
    # --- SQS encryption with keys of SQS
    "queue encryption on": (queue("false"), queue("true"), STRICTER),
    "queue encryption off": (queue("true"), queue("false"), REVIEW),
    "queue encryption from a variable": (VARIABLE + queue("false"), VARIABLE + queue("var.v"), REVIEW),
    "queue encryption and a KMS key of another account": (queue("false"), queue(
        "true", '  kms_master_key_id = "arn:aws:kms:eu-central-1:444455556666:key/k"\n'), REVIEW),
    # --- ECR
    "scan on push": (repository(), repository("true"), STRICTER),
    "immutable tags": (repository(), repository(tags='"IMMUTABLE"'), STRICTER),
    "no scan on push": (repository("true"), repository(), REVIEW),
    "mutable tags": (repository(tags='"IMMUTABLE"'), repository(), REVIEW),
    "scan on push from a variable": (VARIABLE + repository(), VARIABLE + repository("var.v"), REVIEW),
    "scan on push and new encryption": (repository(), repository("true", more='  encryption_configuration {\n    encryption_type = "KMS"\n  }\n'), REVIEW),
    # --- CloudTrail
    "log file validation": (trail("false"), trail("true"), STRICTER),
    "log file validation off": (trail("true"), trail("false"), REVIEW),
    "log file validation from a variable": (VARIABLE + trail("false"), VARIABLE + trail("var.v"), REVIEW),
    "log file validation and another bucket": (trail("false"), trail("true").replace("audit-logs", "other-logs"), REVIEW),
    # --- CloudWatch log retention (already on the list)
    "longer log retention": (logs("14"), logs("90"), STRICTER),
    "shorter log retention": (logs("90"), logs("14"), REVIEW),
    "log retention from a variable": (VARIABLE + logs("14"), VARIABLE + logs("var.v"), REVIEW),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_terraform_files(tmp_path, name):
    before, after, expected = CASES[name]
    assert files(tmp_path, before, after) is expected


# --- plans


def update(kind: str, old: dict[str, Any], new: dict[str, Any], **change: Any) -> Decision:
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    added(plan, kind, {"id": "x", **old}, {"id": "x", **new}, **change)
    return decision(plan)


def _versions(status: str, mfa: str = "Disabled") -> dict[str, Any]:
    return {"bucket": "blast-used-bucket", "versioning_configuration": [{"status": status, "mfa_delete": mfa}], "mfa": None}


def _behavior(policy: str, **more: Any) -> dict[str, Any]:
    return {"default_cache_behavior": [{"target_origin_id": "s3", "viewer_protocol_policy": policy, "trusted_key_groups": [],
                                        "function_association": [], **more}]}


def _certificate(version: str, arn: str = "arn:aws:acm:us-east-1:111122223333:certificate/c") -> dict[str, Any]:
    return {"viewer_certificate": [{"acm_certificate_arn": arn, "cloudfront_default_certificate": False,
                                    "minimum_protocol_version": version, "ssl_support_method": "sni-only"}]}


def _countries(kind: str, *places: str) -> dict[str, Any]:
    return {"restrictions": [{"geo_restriction": [{"restriction_type": kind, "locations": list(places)}]}]}


def _metadata(tokens: str, endpoint: str = "enabled") -> dict[str, Any]:
    return {"metadata_options": [{"http_endpoint": endpoint, "http_tokens": tokens, "http_put_response_hop_limit": 1,
                                  "instance_metadata_tags": "disabled"}]}


CF, VERSIONING = "aws_cloudfront_distribution", "aws_s3_bucket_versioning"
UNKNOWN = {"after_unknown": {"versioning_configuration": [{"status": True}]}}
# name: (type, before, after, extra parts of the change, expected answer)
UPDATES: dict[str, tuple[str, dict[str, Any], dict[str, Any], dict[str, Any], Decision]] = {
    "versioning suspended to enabled": (VERSIONING, _versions("Suspended"), _versions("Enabled"), {}, STRICTER),
    "versioning enabled to suspended": (VERSIONING, _versions("Enabled"), _versions("Suspended"), {}, REVIEW),
    "versioning enabled and MFA delete": (VERSIONING, _versions("Suspended"), _versions("Enabled", "Enabled"), {}, REVIEW),
    "versioning not known yet": (VERSIONING, _versions("Suspended"), _versions("Enabled"), UNKNOWN, REVIEW),
    "versioning replaced": (VERSIONING, _versions("Suspended"), _versions("Enabled"), {"actions": ["delete", "create"]}, REVIEW),
    "versioning of another bucket": (VERSIONING, _versions("Suspended"), {**_versions("Enabled"), "bucket": "other"}, {}, REVIEW),
    "inline versioning on": ("aws_s3_bucket", {"versioning": [{"enabled": False, "mfa_delete": False}]},
                             {"versioning": [{"enabled": True, "mfa_delete": False}]}, {}, STRICTER),
    "inline versioning with MFA delete": ("aws_s3_bucket", {"versioning": [{"enabled": False, "mfa_delete": False}]},
                                          {"versioning": [{"enabled": True, "mfa_delete": True}]}, {}, REVIEW),
    "viewer protocol redirect": (CF, _behavior("allow-all"), _behavior("redirect-to-https"), {}, STRICTER),
    "viewer protocol back": (CF, _behavior("https-only"), _behavior("allow-all"), {}, REVIEW),
    "viewer protocol and a function": (CF, _behavior("allow-all"), _behavior("https-only", function_association=[
        {"event_type": "viewer-request", "function_arn": "arn:aws:cloudfront::111122223333:function/f"}]), {}, REVIEW),
    "viewer protocol not known yet": (CF, _behavior("allow-all"), _behavior("https-only"),
                                      {"after_unknown": {"default_cache_behavior": [{"viewer_protocol_policy": True}]}}, REVIEW),
    "key group required": (CF, _behavior("https-only"), _behavior("https-only", trusted_key_groups=["k1"]), {}, STRICTER),
    "key group beside a trusted signer": (CF, _behavior("https-only", trusted_signers=["self"]),
                                          _behavior("https-only", trusted_signers=["self"], trusted_key_groups=["k1"]), {}, REVIEW),
    "key group removed": (CF, _behavior("https-only", trusted_key_groups=["k1"]), _behavior("https-only"), {}, REVIEW),
    "key group id of CloudFront": (CF, _behavior("https-only"),
                                   _behavior("https-only", trusted_key_groups=["5a1b2c3d-1111-2222-3333-444455556666"]), {}, STRICTER),
    "key group id from a variable": (CF, _behavior("https-only"), _behavior("https-only", trusted_key_groups=["${var.k}"]), {}, REVIEW),
    "minimum TLS raised": (CF, _certificate("TLSv1"), _certificate("TLSv1.2_2021"), {}, STRICTER),
    "minimum TLS lowered": (CF, _certificate("TLSv1.2_2021"), _certificate("TLSv1"), {}, REVIEW),
    "minimum TLS and another certificate": (CF, _certificate("TLSv1"), _certificate("TLSv1.2_2021", "arn:aws:acm:us-east-1:1:certificate/d"),
                                            {}, REVIEW),
    "geo rule added": (CF, _countries("none"), _countries("blacklist", "KP"), {}, STRICTER),
    "geo rule removed": (CF, _countries("whitelist", "DE"), _countries("none"), {}, REVIEW),
    "geo more allowed": (CF, _countries("whitelist", "DE"), _countries("whitelist", "DE", "US"), {}, REVIEW),
    "block on": ("aws_s3_bucket_public_access_block", {"bucket": "b", "block_public_acls": False},
                 {"bucket": "b", "block_public_acls": True}, {}, STRICTER),
    "block off": ("aws_s3_bucket_public_access_block", {"bucket": "b", "block_public_acls": True},
                  {"bucket": "b", "block_public_acls": False}, {}, REVIEW),
    "tokens required": ("aws_instance", _metadata("optional"), _metadata("required"), {}, STRICTER),
    "tokens optional": ("aws_instance", _metadata("required"), _metadata("optional"), {}, REVIEW),
    "tokens and endpoint": ("aws_instance", _metadata("optional"), _metadata("required", "disabled"), {}, REVIEW),
    "tokens on a replaced server": ("aws_instance", _metadata("optional"), _metadata("required"), {"actions": ["delete", "create"]}, REVIEW),
    "queue encryption on": ("aws_sqs_queue", {"sqs_managed_sse_enabled": False}, {"sqs_managed_sse_enabled": True}, {}, STRICTER),
    "queue encryption off": ("aws_sqs_queue", {"sqs_managed_sse_enabled": True}, {"sqs_managed_sse_enabled": False}, {}, REVIEW),
    "scan on push": ("aws_ecr_repository", {"image_scanning_configuration": [{"scan_on_push": False}]},
                     {"image_scanning_configuration": [{"scan_on_push": True}]}, {}, STRICTER),
    "no scan on push": ("aws_ecr_repository", {"image_scanning_configuration": [{"scan_on_push": True}]},
                        {"image_scanning_configuration": [{"scan_on_push": False}]}, {}, REVIEW),
    "log file validation": ("aws_cloudtrail", {"enable_log_file_validation": False}, {"enable_log_file_validation": True}, {}, STRICTER),
    "log file validation off": ("aws_cloudtrail", {"enable_log_file_validation": True}, {"enable_log_file_validation": False}, {}, REVIEW),
}


@pytest.mark.parametrize("name", sorted(UPDATES))
def test_plans(name):
    kind, old, new, change, expected = UPDATES[name]
    assert update(kind, old, new, **change) is expected


def _plan() -> dict[str, Any]:
    plan = copy.deepcopy(PLAN)
    quiet(plan)
    return plan


def _encrypted(plan: dict[str, Any], rule: list[dict[str, Any]]) -> None:
    """AWS reports how the bucket that stays is encrypted. Since 2023 every bucket has at least AES256."""
    for side in ("before", "after"):
        entry(plan, "aws_s3_bucket.used")["change"][side]["server_side_encryption_configuration"] = [{"rule": copy.deepcopy(rule)}]


KMS = [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms", "kms_master_key_id": "arn:aws:kms:eu-central-1:1:key/k"}],
        "bucket_key_enabled": True}]


@pytest.mark.parametrize("existing, written_rule, expected", [
    ([AES], [AES], STRICTER),
    (KMS, [AES], REVIEW),     # would replace the KMS key that the bucket has
    ([AES], KMS, REVIEW),     # another key, perhaps of another account
    (None, [AES], REVIEW),    # not known how the bucket is encrypted
], ids=["same", "replaces-a-key", "a-key", "not-known"])
def test_versioning_and_encryption_of_a_bucket_that_exists_in_a_plan(existing, written_rule, expected):
    plan = _plan()
    if existing is not None:
        _encrypted(plan, existing)
    create(plan, VERSIONING, {"bucket": named("aws_s3_bucket.used"), "versioning_configuration": {}},
           bucket="blast-used-bucket", versioning_configuration=[{"status": "Enabled", "mfa_delete": None}])
    create(plan, "aws_s3_bucket_server_side_encryption_configuration", {"bucket": named("aws_s3_bucket.used"), "rule": {}},
           name="enc", bucket="blast-used-bucket", rule=written_rule)
    assert decision(plan) is expected


@pytest.mark.parametrize("status, mfa, expected", [
    ("Enabled", None, STRICTER), ("Suspended", None, REVIEW), ("Enabled", "Enabled", REVIEW)])
def test_new_versioning_of_a_bucket_that_exists_in_a_plan(status, mfa, expected):
    plan = _plan()
    create(plan, VERSIONING, {"bucket": named("aws_s3_bucket.used"), "versioning_configuration": {}},
           bucket="blast-used-bucket", versioning_configuration=[{"status": status, "mfa_delete": mfa}])
    assert decision(plan) is expected


@pytest.mark.parametrize("settings, expected", [
    ({"name": "s3", "origin_access_control_origin_type": "s3", "signing_behavior": "always", "signing_protocol": "sigv4"}, STRICTER),
    ({"name": "s3", "signing_behavior": "always", "signing_protocol": "sigv4", "tags": {"DataClassification": "x"}}, REVIEW),
], ids=["origin-access-control", "with-a-setting-that-is-not-listed"])
def test_new_origin_access_control_in_a_plan(settings, expected):
    plan = _plan()
    create(plan, "aws_cloudfront_origin_access_control", written(**settings), unknown={"etag": True})
    assert decision(plan) is expected


@pytest.mark.parametrize("values, expected", [
    (dict.fromkeys(("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"), True), STRICTER),
    ({"block_public_acls": True, "block_public_policy": False, "ignore_public_acls": True, "restrict_public_buckets": True}, REVIEW),
], ids=["all-four", "one-off"])
@pytest.mark.parametrize("unknown", [{}, {"account_id": True}], ids=["account-written", "account-of-the-provider"])
def test_new_account_block_in_a_plan(values, expected, unknown):
    plan = _plan()
    create(plan, "aws_s3_account_public_access_block", written(**values), unknown=unknown)
    assert decision(plan) is expected
