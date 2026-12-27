import json
import subprocess
from io import StringIO
from pathlib import Path

import pytest

from blastradius.cli import run

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
SAFE = (EXAMPLES / "safe/main.tf").read_text(encoding="utf8")
OPEN = (EXAMPLES / "vulnerable/main.tf").read_text(encoding="utf8")


def git(repo, *args):
    return subprocess.check_output(
        [
            "git",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            *args,
        ],
        cwd=repo,
        text=True,
    ).strip()


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    return tmp_path


def write(repo, folder, text):
    path = repo / folder / "main.tf"
    path.parent.mkdir(exist_ok=True)
    path.write_text(text, encoding="utf8")


def commit(repo, subject):
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", subject)
    return git(repo, "rev-parse", "HEAD")


def replay(repo, *args, fmt="json", code=0):
    out = StringIO()
    assert run(["replay", "--repo", str(repo), "--format", fmt, *args], out) == code
    return json.loads(out.getvalue()) if not code and fmt == "json" else out.getvalue()


def test_history_status_dirty_and_markdown(repo):
    for folder in ("a b", "fixed", "gone"):
        write(repo, folder, SAFE)
    commit(repo, "start")
    for folder in ("a b", "fixed", "gone"):
        write(repo, folder, OPEN)
    opened = commit(repo, "[link](url) | *bad*\x1b @all " + "x" * 200)
    write(repo, "fixed", SAFE)
    (repo / "gone/main.tf").unlink()
    commit(repo, "fix and remove")
    write(repo, "a b", "invalid")
    git(repo, "add", ".")
    write(repo, "fixed", "dirty")
    dirty = git(repo, "status", "--porcelain")
    index = (repo / ".git/index").read_bytes()
    data = replay(repo, "--jobs", "2")
    assert data["schema_version"] == 1
    assert data["summary"]["blocked"] == 1
    change = data["changes"][1]
    assert change["sha"] == opened
    assert change["status"] == "still there"
    assert len(change["subject"]) == 160 and "\x1b" not in change["subject"]
    assert [r["new_critical_path_details"][0]["status"] for r in change["roots"]] == [
        "still there",
        "no longer there",
        "no longer there",   # the folder was removed
    ]
    md = replay(repo, fmt="markdown")
    assert r"\[link\](url) \| \*bad\*" in md
    assert "@all" not in md
    assert (repo / ".git/index").read_bytes() == index
    assert git(repo, "status", "--porcelain") == dirty
    assert (repo / "fixed/main.tf").read_text() == "dirty"
    assert (
        replay(repo, "--ref", opened, "--terraform-dir", "fixed")["changes"][0]["status"]
        == "still there"
    )


def test_merge_squash_and_unreadable(repo):
    write(repo, ".", SAFE)
    commit(repo, "start")
    git(repo, "switch", "-qc", "feature")
    write(repo, ".", OPEN)
    commit(repo, "side")
    git(repo, "switch", "-q", "main")
    (repo / "notes").write_text("hi")
    base = commit(repo, "notes")
    git(repo, "merge", "--no-ff", "-m", "merge", "feature")
    git(repo, "switch", "-qc", "second")
    write(repo, ".", SAFE)
    commit(repo, "fix")
    git(repo, "switch", "-q", "main")
    git(repo, "merge", "--squash", "second")
    commit(repo, "squash")
    write(repo, ".", "resource {")
    commit(repo, "broken")
    broken, squash, merge = replay(repo)["changes"]
    assert broken["decision"] == "UNCHECKED"
    assert "Terraform" in broken["roots"][0]["error"]
    assert squash["subject"] == "squash"
    assert merge["subject"] == "merge" and merge["base"] == base
    assert merge["status"] == "not known"


def test_modules(repo):
    for folder in ("one", "two"):
        write(repo, folder, 'module "mid" { source = "../mid" }')
    write(repo, "mid", 'module "leaf" { source = "../leaf" }')
    write(repo, "leaf", SAFE)
    commit(repo, "start")
    write(repo, "leaf", OPEN)
    commit(repo, "change")
    roots = replay(repo)["changes"][0]["roots"]
    assert [r["root"] for r in roots] == ["one", "two"]
    assert all("error" not in r for r in roots)
    assert len(replay(repo, "--terraform-dir", "two")["changes"][0]["roots"]) == 1


def test_shallow_limits_and_usage(repo, tmp_path_factory):
    for i in range(6):
        write(repo, str(i), SAFE)
    commit(repo, "start")
    replay(repo, code=2)
    for i in range(6):
        (repo / str(i) / "values.tfvars").write_text("a = 1")
    commit(repo, "values")
    clone = tmp_path_factory.mktemp("clone")
    git(clone, "clone", "--depth=2", repo.as_uri(), ".")
    data = replay(clone, "--last", "1")
    assert data["changes"][0]["omitted_roots"] == 1
    assert "the history ends here: this is a shallow clone" in data["notice"]
    for arg in ("--ref=--help", "--last=0", "--last=501", "--jobs=5", "--jobs=0"):
        replay(repo, arg, code=2)


def test_policy_and_gate_parity(repo):
    write(repo, ".", SAFE)
    base = commit(repo, "start")
    policy = repo / "blastradius.yml"
    policy.write_text(
        "version: 1\ngate:\n  block_new_critical_paths: false\n  block_new_sensitive_exposure: false\n  block_public_admin_ports: false\n"
    )
    write(repo, ".", OPEN)
    head = commit(repo, "open")
    change = replay(repo)["changes"][0]
    assert change["decision"] == "BLOCK CHANGE"
    out = StringIO()
    assert (
        run(
            [
                "--repo",
                str(repo),
                "--base",
                base,
                "--head",
                head,
                "--terraform-dir",
                ".",
                "--format",
                "json",
            ],
            out,
        )
        == 1
    )
    gate = json.loads(out.getvalue())
    root = change["roots"][0]
    for field in ("new_findings", "new_critical_path_details"):
        assert [i["id"] for i in root[field]] == [i["id"] for i in gate[field]]
        assert all(i["status"] == "still there" for i in root[field])
    assert replay(repo, "--policy", str(policy))["summary"]["named_reviews"] == 1
    assert "open" in replay(repo, "--policy", str(policy), fmt="summary")


def test_last_counts_terraform_changes(repo):
    write(repo, "infra", SAFE)
    commit(repo, "start")
    write(repo, "infra", OPEN)
    commit(repo, "open")
    env = repo / "infra/env"
    env.mkdir()
    (env / "prod.tfvars").write_text("x = 1")
    commit(repo, "values")
    (repo / "notes").write_text("hi")
    commit(repo, "notes")
    (change,) = replay(repo, "--last", "1")["changes"]
    assert change["subject"] == "values"
    assert change["roots"][0]["root"] == "infra"


def test_the_report_shows_the_risks_first_and_stays_short(repo):
    database = 'resource "aws_db_instance" "d" {\n  publicly_accessible = %s\n}\n'
    balancer = "".join(f'resource "aws_lb" "l{n}" {{\n  internal = %s\n}}\n' for n in range(4))
    write(repo, "app", SAFE + database % "false" + balancer % (("true",) * 4))
    commit(repo, "start")
    write(repo, "app", OPEN + database % "false" + balancer % (("true",) * 4))
    commit(repo, "open the server")
    write(repo, "app", SAFE + database % "true" + balancer % (("true",) * 4))
    commit(repo, "open the database")
    write(repo, "app", SAFE + database % "true" + balancer % (("false",) * 4))
    commit(repo, "open the balancers")
    data = replay(repo)
    assert [c["decision"] for c in data["changes"]] == ["REVIEW REQUIRED", "REVIEW REQUIRED", "BLOCK CHANGE"]
    assert {item["status"] for item in data["changes"][1]["roots"][0]["new_findings"]} == {"still there"}
    text = replay(repo, fmt="summary")
    order = [text.index(title) for title in ("Would have been blocked (1)", "open the server", "open the database")]
    assert order == sorted(order) and "1 would have been blocked" in text and "(still there)" in text
    assert max(map(len, text.splitlines())) < 500
    table = replay(repo, fmt="markdown")
    assert all(line.count(" | ") == 4 for line in table.splitlines() if " | " in line)


def test_a_removal_is_not_called_still_there(repo):
    write(repo, "app", SAFE + 'resource "aws_sqs_queue" "q" {}\nresource "aws_efs_file_system" "f" {}\n')
    commit(repo, "start")
    write(repo, "app", SAFE + 'resource "aws_sqs_queue" "q" {}\n')
    commit(repo, "remove the files")
    text = replay(repo, fmt="summary")
    assert "aws_efs_file_system.f was removed" in text and "still there" not in text


def test_modules_that_change_places(repo):
    """Before the change `a` calls `b`, after it `b` calls `a`."""
    call = 'module "m" {\n  source = "../%s"\n}\n'
    write(repo, "a", SAFE + call % "b")
    write(repo, "b", "")
    commit(repo, "start")
    write(repo, "a", OPEN)
    write(repo, "b", call % "a")
    commit(repo, "turn around")
    data = replay(repo)
    assert data["summary"]["blocked"] == 1 and {r["root"] for r in data["changes"][0]["roots"]} == {"a", "b"}


@pytest.mark.parametrize("value", ["[" * 65 + "]" * 65, " + ".join(["1"] * 1500), '"', '1\n}\nmodule = "oops"\nlocals {'],
                         ids=["deep", "long", "broken", "no-block"])
def test_a_file_beside_that_cannot_be_read_stops_nothing(repo, value):
    write(repo, "z", "# module\nlocals {\n  x = " + value + "\n}\n")
    write(repo, "a", SAFE)
    commit(repo, "start")
    write(repo, "a", OPEN)
    commit(repo, "open")
    for more in ((), ("--terraform-dir", "a")):
        assert replay(repo, *more)["summary"]["blocked"] == 1


def test_a_new_folder_that_is_gone_again(repo):
    write(repo, "app", SAFE)
    commit(repo, "start")
    write(repo, "new", OPEN)
    commit(repo, "add a risky folder")
    (repo / "new/main.tf").unlink()
    commit(repo, "remove it")
    data = replay(repo)
    assert data["changes"][1]["decision"] == "BLOCK CHANGE" and data["changes"][1]["status"] == "no longer there"


def test_what_is_cut_can_be_seen_and_no_text_is_a_link(repo):
    write(repo, "app", SAFE)
    commit(repo, "start")
    write(repo, "app", OPEN)
    commit(repo, "~~open~~ https://example.org www.example.org " + "x" * 200)
    assert replay(repo)["changes"][0]["subject"].endswith("x…")
    for fmt in ("summary", "markdown"):
        text = replay(repo, fmt=fmt)
        assert "… (still there)" in text   # the long path, with what became of it
    assert "~~" not in text and "://" not in text and "www." not in text


def test_modules_that_call_each_other_beside_a_root(repo):
    call = 'module "m" {\n  source = "../%s"\n}\n'
    write(repo, "a", SAFE + call % "b")
    write(repo, "b", call % "a")
    write(repo, "c", "# 1\n")
    commit(repo, "start")
    write(repo, "a", OPEN + call % "b")
    write(repo, "c", "# 2\n")
    commit(repo, "open")
    data = replay(repo)
    assert {r["root"] for r in data["changes"][0]["roots"]} == {"a", "c"} and data["summary"]["blocked"] == 1


def test_what_the_other_changes_are_about(repo):
    """The important ones first, with one topic for each change."""
    start = SAFE + 'resource "fastly_service_vcl" "c" { name = "a" }\nresource "aws_wafv2_web_acl" "w" { scope = "REGIONAL" }\n'
    write(repo, "app", start)
    commit(repo, "start")
    write(repo, "app", start.replace("REGIONAL", "CLOUDFRONT"))
    commit(repo, "firewall")
    write(repo, "app", start.replace("REGIONAL", "CLOUDFRONT").replace('"a"', '"b"'))
    commit(repo, "website")
    for fmt in ("summary", "markdown"):
        text = replay(repo, fmt=fmt)
        assert "What they are about: 1 network, 1 not AWS." in text
        assert text.index("firewall") < text.index("website") and "network: look at 1 place: " in text


def test_a_place_without_a_topic():
    from blastradius.replay import _topic
    root = {"decision": "REVIEW REQUIRED", "places_to_look": [{"address": "aws_lb.x", "text": "is new"}]}
    assert _topic({"roots": [root]}) == _topic({"roots": [{**root, "places_to_look": []}]}) == "files"


def test_a_folder_that_holds_only_values_is_not_checked(repo):
    """Its files give values to other folders. Nothing in it can be analyzed, and that is what the report says."""
    write(repo, "app", SAFE)
    write(repo, "env", 'variable "image" {}\n')
    values = repo / "env/prod.tfvars"
    values.write_text('image = "a"\n')
    commit(repo, "start")
    values.write_text('image = "b"\n')
    commit(repo, "new image")
    write(repo, "app", OPEN)
    values.write_text('image = "c"\n')
    commit(repo, "open SSH and a new image")
    opened, image = replay(repo)["changes"]
    assert image["decision"] == "UNCHECKED"
    assert [root["root"] for root in image["roots"]] == ["env"]
    assert "has no resources or modules" in image["roots"][0]["error"]
    assert opened["decision"] == "BLOCK CHANGE"   # the other folder is checked as before
    assert "has no resources or modules" in replay(repo, fmt="markdown")
