import json
from io import StringIO

import pytest

from blastradius import cli
from blastradius.brand import NAME
from blastradius.parser.limits import MAX_INPUT_BYTES
from blastradius.report_compare import compare, finding_id, main, path_id


def report(after, before="examples/safe"):
    stream = StringIO()
    assert cli.run(["--before", before, "--after", str(after), "--format", "json"], stream) in (0, 1)
    return json.loads(stream.getvalue())


def test_identity():
    item, = report("examples/vulnerable")["new_findings"]
    assert item["scope"] == "0.0.0.0/0 tcp 22-22"
    assert item["id"] == finding_id(dict(item, title="changed", severity="LOW", line=42, file="x"))
    changes: list[dict] = [{"scope": "0.0.0.0/0 tcp 3389-3389"}, {"scope": "::/0 tcp 22-22"},
               {"resource": "other"}, {"subject": "other"}, {"kind": "other"},
               {"parties": ["123456789012"]}, {"grants": ["kms:Decrypt"]}]
    assert len({item["id"], *(finding_id({**item, **change}) for change in changes)}) == 8
    a = dict(item, kind="restricted_role_trust", scope="a,b,hash", parties=["a", "b"])
    assert finding_id(a) == finding_id(dict(a, scope="b,a,hash", parties=["b", "a"]))


def test_real_principals_and_order(tmp_path):
    def findings(accounts, extra=""):
        text = extra
        for name, account in accounts:
            policy = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                     "Principal": {"AWS": account}}]}
            text += f'resource "aws_iam_role" "{name}" {{\n assume_role_policy = <<JSON\n{json.dumps(policy)}\nJSON\n}}\n'
        (tmp_path / "main.tf").write_text(text)
        return {f["resource"]: f["id"] for f in report(tmp_path)["new_findings"]
                if f["kind"] == "external_role_trust"}

    roles = [("a", "111122223333"), ("b", "444455556666")]
    original = findings(roles)
    assert len(original) == 2
    assert findings(roles[::-1], 'resource "aws_vpc" "extra" {}\n') == original
    assert findings([("a", roles[1][1])])["aws_iam_role.a"] != original["aws_iam_role.a"]


def test_paths_and_duplicates():
    old = report("examples/vulnerable")
    path, = old["new_critical_path_details"]
    assert path["nodes"][1] == "aws_security_group.web"
    assert path["id"] == path_id(path["nodes"]) != path_id(path["nodes"][::-1])
    fixed = report("examples/safe", "examples/vulnerable")
    assert fixed["removed_critical_path_details"] == [path]
    new = report("examples/vulnerable")
    new["new_critical_paths"][0][1] = "renamed"
    new["new_findings"] *= 2
    result = compare(old, new)
    assert result["critical_paths"]["still_present"] == [path]
    assert result["findings"]["still_present"] == result["findings"]["new"] == old["new_findings"]
    assert compare(new, old)["findings"]["resolved"] == old["new_findings"]


def test_command(tmp_path, capsys):
    safe, risky, incomplete = [tmp_path / name for name in ("safe", "risky", "incomplete")]
    for path, example in zip((safe, risky, incomplete), ("safe", "vulnerable", "customer/review")):
        before = "customer/before" if example.startswith("customer/") else "safe"
        path.write_text(json.dumps(report("examples/" + example, "examples/" + before)))

    def check(a, b, status):
        assert main([str(a), str(b), "--format", "json"]) == status
        return json.loads(capsys.readouterr().out)

    result = check(safe, risky, 1)
    assert result["before"]["score"] == 100 > result["after"]["score"]
    assert result["after"]["decision"] == "BLOCK CHANGE"
    assert result["critical_paths"]["new"] and result["findings"]["new"]
    assert not check(risky, risky, 0)["findings"]["new"]
    partial = tmp_path / "partial"
    data = json.loads(risky.read_text())
    data["new_findings"] = []
    partial.write_text(json.dumps(data))
    assert check(safe, partial, 1)["critical_paths"]["new"]
    assert check(partial, risky, 1)["findings"]["new"]
    lost = check(risky, incomplete, 0)
    assert lost["findings"]["resolved"] and lost["coverage_gaps"]["new"]
    assert "no longer visible" in lost["warning"]
    assert check(incomplete, safe, 0)["coverage_gaps"]["resolved"]
    assert main([str(incomplete), str(risky)]) == 1
    assert "no longer visible" in capsys.readouterr().out


@pytest.mark.parametrize("bad", ["syntax", "array", "object", "legacy", "oversize", "id", "score"])
def test_invalid_report(bad, tmp_path, capsys):
    data = report("examples/vulnerable")
    if bad == "legacy":
        del data["new_critical_path_details"]
    if bad == "id":
        data["new_findings"][0]["id"] = "wrong"
    if bad == "score":
        data["score"]["after"] = True
    path = tmp_path / "report.json"
    content = {"syntax": "{", "array": "[]", "object": "{}"}.get(bad, json.dumps(data))
    path.write_text(content + (" " * MAX_INPUT_BYTES if bad == "oversize" else ""))
    assert main([str(path), str(path)]) == 2
    output = capsys.readouterr()
    assert not output.out and f"invalid {NAME}" in output.err
    if bad == "legacy":
        assert "Regenerate" in output.err
