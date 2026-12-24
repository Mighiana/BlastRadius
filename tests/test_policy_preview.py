import io
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from blastradius import cli, policy_preview

POLICY = "examples/customer/policy.yml"
SSH = ["--change", "ssh", "examples/safe", "examples/vulnerable"]
SAFE = Path("examples/safe/main.tf").read_text(encoding="utf-8")
GROUP = 'resource "aws_security_group" "g" {\n  name = "g"\n%s\n}\n'
ROLE = '''resource "aws_iam_role" "x" {
  name = "x"
  assume_role_policy = <<EOF
{"Statement":[{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}]}
EOF
}
'''


def write(path: Path, data: str) -> str:
    path.write_text(data, encoding="utf-8")
    return str(path)


def test_every_policy_setting_matches_cli(tmp_path, capsys):
    settings = {
        "version": 1, "terraform_dir": "infra",
        "gate": {"block_new_critical_paths": False, "block_new_sensitive_exposure": False,
                 "block_public_admin_ports": False, "strict_coverage": True},
        "trust": {"own_accounts": ["123456789012"], "trusted_accounts": ["111122223333"],
                  "trusted_organizations": ["o-abcdef1234"]},
        "allowed": {"public_https": False},
        "thresholds": {"minimum_security_score": 50},
        "network": {"block_public_ipv4_prefix": 12, "review_public_ipv4_prefix": 24,
                    "block_public_ipv6_prefix": 32, "review_public_ipv6_prefix": 64,
                    "trusted_cidrs": ["8.8.0.0/16"]},
    }
    proposed = write(tmp_path / "policy.yml", json.dumps(settings))
    group = write(tmp_path / "group.tf", GROUP % "")
    gap = '\nresource "aws_lb" "front" {\n name = "front"\n internal = true\n}\n'
    changes = [
        SSH,
        ["--change", "role", group, write(tmp_path / "role.tf", GROUP % "" + ROLE)],
        ["--change", "coverage", write(tmp_path / "base.tf", SAFE + gap),
         write(tmp_path / "head.tf", SAFE.replace("web-server", "web2") + gap)],
    ]
    for name, port, ranges in [
        ("trusted", 22, 'cidr_blocks = ["8.8.0.0/16"]'),
        ("v4", 22, 'cidr_blocks = ["8.0.0.0/12"]'),
        ("v6", 22, 'ipv6_cidr_blocks = ["2600::/32"]'),
        ("https", 443, 'cidr_blocks = ["0.0.0.0/0"]'),
    ]:
        rule = f'ingress {{\n from_port = {port}\n to_port = {port}\n protocol = "tcp"\n {ranges}\n}}'
        changes.append(["--change", name, group, write(tmp_path / f"{name}.tf", GROUP % rule)])

    args = ["--current", POLICY, "--proposed", proposed, "--format", "json"]
    with patch.object(policy_preview, "analyze", wraps=policy_preview.analyze) as analyze:
        assert policy_preview.run(args + sum(changes, [])) == 3
        assert analyze.call_count == 2 * len(changes)
    report = json.loads(capsys.readouterr().out)
    assert set(report["settings"]) == {"terraform_dir"} | {
        f"{section}.{key}" for section, values in settings.items()
        if isinstance(values, dict) for key in values
    }
    rows = {row["name"]: row for row in report["changes"]}
    assert report["changes"][0]["name"] == "role"
    assert rows["role"]["findings"][0]["resource"] == "aws_iam_role.x"
    assert rows["trusted"]["status"] == "looser"
    assert rows["coverage"]["status"] == "stricter"
    assert not rows["coverage"]["analysis_complete"]
    for _, name, before, after in changes:
        for side, policy in (("current", POLICY), ("proposed", proposed)):
            out = io.StringIO()
            assert cli.run(["--policy", policy, "--before", before, "--after", after,
                            "--format", "json"], stream=out) in (0, 1)
            expected = json.loads(out.getvalue())
            for key in ("decision", "policy_notes", "reasons"):
                assert rows[name][side][key] == expected[key]
            assert rows[name]["analysis_complete"] == expected["analysis_complete"]


def test_looser_review_and_remaining_path(tmp_path, capsys):
    relaxed = write(tmp_path / "relaxed.yml", """gate:
  block_new_critical_paths: false
  block_new_sensitive_exposure: false
  block_public_admin_ports: false
trust:
  trusted_accounts: ["111122223333"]
""")
    base = write(tmp_path / "base.tf", GROUP % "")
    role = write(tmp_path / "role.tf", GROUP % "" + ROLE)
    args = ["--proposed", relaxed, *SSH, "--change", "role", base, role]
    assert policy_preview.run(args) == 3
    text = capsys.readouterr().out
    assert text.index("role  LOOSER") < text.index("ssh  LOOSER")
    assert "newly approved 1" in text and "newly needing review 1" in text
    assert "Remaining critical paths (1)" in text and "customer_data" in text
    assert policy_preview.run([*args, "--change", "bad", base, str(tmp_path / "missing.tf")]) == 2
    assert "not evaluated 1" in capsys.readouterr().out


def test_default_and_input_errors(tmp_path, capsys):
    args = ["--proposed", POLICY, "--format", "json", *SSH]
    assert policy_preview.run(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["settings"] == {"gate.block_public_admin_ports": {"old": False, "new": True}}
    empty = write(tmp_path / "empty.tf", "")
    assert policy_preview.run([*args, "--change", "missing", empty, str(tmp_path / "bad.tf"),
                               "--change", "empty", empty, empty]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["summary"] == {"unchanged": 1, "not_evaluated": 2, "newly_approved": 0,
                                 "newly_blocked": 0, "newly_needing_review": 0}
    assert all(row["reason"] for row in report["changes"][1:])


@pytest.mark.parametrize("side", ["--proposed", "--current"])
@pytest.mark.parametrize("data,field", [("gate: {unknown: true}", "unknown"),
                                        ("trust: {own_accounts: [1]}", "own_accounts"),
                                        ("allowed: false", "allowed")])
def test_bad_policy(tmp_path, capsys, side, data, field):
    path = write(tmp_path / "bad.yml", data)
    args = ["--proposed", POLICY] if side == "--current" else []
    with pytest.raises(SystemExit) as error:
        policy_preview.run([*args, side, path, *SSH])
    assert error.value.code == 2
    message = capsys.readouterr().err
    assert path in message and field in message


def test_change_limit():
    with pytest.raises(SystemExit) as error:
        policy_preview.run(["--proposed", POLICY, *(SSH * 51)])
    assert error.value.code == 2
