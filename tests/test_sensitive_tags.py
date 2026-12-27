"""Which tags say that a bucket holds sensitive data."""

import pytest

from blastradius.parser.models import TerraformResource
from blastradius.parser.provider_tags import marks_data, says_sensitive
from blastradius.security.decision import Decision, decide
from tests.conftest import ROOT
from tests.test_direct_exposure import _hcl_diff

YES = [
    ("Sensitive", "true"), ("sensitive", "Yes"), ("blastradius_sensitive", "1"), ("ContainsPII", "true"), ("contains-pii", "yes"),
    ("PHI", "true"), ("DataClass", "pii"), ("DataClassification", "Confidential"), ("data-classification", "restricted"),
    ("Data Classification", "Highly Confidential"), ("acme:data_classification", "secret"), ("corp/classification", "sensitive"),
    ("Classification", "sensitive"), ("Classification", "Level 3 - Restricted"), ("Classification", "pci-dss"),
    ("Classification", "Confidential, not for partners"), ("SecurityClassification", "top secret"),
    ("DataClass:customer", "sensitive"), ("acme/dataclass/level", "pii"), ("Sensitivity", "high"), ("DataSensitivity", "Critical"), ("Confidentiality", "high"),
]
NO = [
    ("Sensitive", "false"), ("Sensitive", "no"), ("ContainsPII", "unknown"), ("DataClass", "public"), ("Classification", "internal"),
    ("Classification", "non-sensitive"), ("Classification", "Not Sensitive"), ("Classification", "nonsensitive"),
    ("Classification", "unrestricted"), ("Classification", "No PII"), ("Classification", "high"), ("Sensitivity", "low"),
    ("Name", "sensitive"), ("Team", "pii"), ("DataType", "personal"), ("Classification", ""), ("Classification", None),
]


@pytest.mark.parametrize("key,value", YES, ids=[f"{k}={v}" for k, v in YES])
def test_a_tag_that_marks_the_data(key, value):
    assert marks_data(key) and says_sensitive(key, value)


@pytest.mark.parametrize("key,value", NO, ids=[f"{k}={v}" for k, v in NO])
def test_a_tag_that_does_not(key, value):
    assert not says_sensitive(key, value)


def test_the_documented_keys_and_values_work():
    text = (ROOT / "docs/coverage.md").read_text(encoding="utf-8")
    table = text.split("### Tags that mark a bucket as sensitive")[1].split("### ")[0]
    rows = [line.split("|")[1:3] for line in table.splitlines() if line.startswith("| `")]
    assert len(rows) == 3
    words = [w for w in rows[1][1].split("`")[1::2]]
    for keys, values in rows:
        for key in keys.split("`")[1::2]:
            for value in values.split("`")[1::2] + (words if "the same words" in values else []):
                assert says_sensitive(key, value), (key, value)


BUCKET = 'resource "aws_s3_bucket" "x" {\n  bucket = "a"\n  tags = { %s }\n}\n'
OPEN = 'resource "aws_s3_bucket_acl" "x" {\n  bucket = aws_s3_bucket.x.id\n  acl = "public-read"\n}\n'


@pytest.mark.parametrize("before,after,answer", [
    (BUCKET % 'Classification = "sensitive"', BUCKET % 'Classification = "sensitive"' + OPEN, Decision.BLOCK),
    (BUCKET % 'Classification = "internal"', BUCKET % 'Classification = "internal"' + OPEN, Decision.REVIEW),
    (BUCKET % 'Classification = "sensitive"', BUCKET % 'Classification = "internal"', Decision.REVIEW),
    (BUCKET % 'Classification = "sensitive"', BUCKET % 'data-classification = "confidential"', Decision.SAFE),
], ids=["opened", "ordinary data", "mark removed", "written another way"])
def test_the_answer(tmp_path, before, after, answer):
    assert decide(_hcl_diff(tmp_path, before, after)).decision is answer


def test_a_plan_bucket():
    from blastradius.security.rules import sensitive_tag
    bucket = TerraformResource("aws_s3_bucket", "x", {"tags_all": {"Classification": "Restricted"}, "tags": {"Classification": "Restricted"}})
    assert sensitive_tag(bucket) == 'Classification = "Restricted"'
