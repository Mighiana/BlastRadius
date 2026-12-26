"""A file of the analyzed folder that the GitHub App cannot read: the rest is checked, and the answer is never SAFE."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    not all(importlib.util.find_spec(name) for name in ("fastapi", "sqlalchemy", "authlib")),
    reason="install .[server,dev] for GitHub App tests")
if not pytestmark.args[0]:
    from blastradius.server.config import Settings
    from blastradius.server.github_api import FILE_NOT_READ, NOTHING_READ, GitHubAPI, GitHubError
    from sqlalchemy import select

    from blastradius.server.models import Project
    from tests.test_github_app import BASE, HEAD, drain, harness, run_record, send, settings  # noqa: F401
    from tests.test_linked_files import _github_transport, _repo_model

ROOT = Path(__file__).resolve().parents[1]
SAFE = (ROOT / "examples/safe/main.tf").read_bytes()
OPEN = (ROOT / "examples/vulnerable/main.tf").read_bytes()
RENAMED = SAFE.replace(b'Name = "web-server"', b'Name = "web-server-2"')
LFS = b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"0" * 64 + b"\nsize 12\n"
HIDDEN = b'{"resource": {"aws_security_group": {"hidden": {"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]}}}}'
# case -> the file beside `main.tf`, its content, and the code of the gap
CASES = {
    "json": ("extra.tf.json", HIDDEN, "UNSUPPORTED_HCL_JSON"),
    "json-override": ("main_override.tf.json", HIDDEN, "UNSUPPORTED_HCL_JSON"),
    "name-with-space": ("my file.tf", b'resource "aws_s3_bucket" "x" {}\n', "TERRAFORM_FILE_NOT_READ"),
    "name-not-ascii": ("r\u00e9seau.tf", b'resource "aws_s3_bucket" "x" {}\n', "TERRAFORM_FILE_NOT_READ"),
    "lfs": ("big.tf", LFS, "TERRAFORM_FILE_NOT_READ"),
}


def check(harness, base, head, more_base, more_head):  # noqa: F811
    app, client, provider, _, _ = harness
    provider.files = {BASE: base, HEAD: head}
    provider.more = {BASE: more_base, HEAD: more_head}
    for index, (_, data) in enumerate([*more_base, *more_head]):
        provider.files[f"more-{index}"] = data   # the provider finds a blob by its content
    send(harness)
    drain(app)
    record = run_record(app)
    assert record.status == "published", record.error
    assert record.error is None and record.analysis_id
    job = client.get(f"/api/analyses/{record.analysis_id}").json()
    return job, provider.comments[-1]["body"], provider.checks[-1]


def gaps(job):
    return {(d["code"], d.get("source_file")) for d in job["result"]["diagnostics"]}


@pytest.mark.parametrize("case", CASES)
def test_a_harmless_edit_beside_the_file_gets_review_with_the_file_named(harness, case):  # noqa: F811
    name, data, code = CASES[case]
    job, body, run = check(harness, SAFE, RENAMED, [(name, data)], [(name, data)])
    assert job["decision"] == "REVIEW REQUIRED" and job["status"] == "succeeded"
    assert (code, name) in gaps(job)
    assert "## REVIEW REQUIRED" in body and "SAFE TO MERGE" not in body
    assert run["conclusion"] == "failure"
    assert name in body.replace("\\", "")   # the comment names the file


def test_the_same_edit_without_such_a_file_is_safe(harness):  # noqa: F811
    job, body, _ = check(harness, SAFE, RENAMED, [], [])
    assert job["decision"] == "SAFE TO MERGE", body


@pytest.mark.parametrize("name", [".old.tf", ".old.tf.json", "#main.tf#", "main.tf~"])
def test_a_file_that_terraform_leaves_out_is_no_gap(harness, name):  # noqa: F811
    job, body, _ = check(harness, SAFE, RENAMED, [], [(name, b"not Terraform {")])
    assert job["decision"] == "SAFE TO MERGE", body
    assert not any(file == name for _, file in gaps(job))


@pytest.mark.parametrize("case", CASES)
def test_a_dangerous_neighbour_is_still_blocked(harness, case):  # noqa: F811
    """Port 22 opened to everyone in `main.tf`, beside a file that is not read on both sides."""
    name, data, code = CASES[case]
    job, body, run = check(harness, SAFE, OPEN, [(name, data)], [(name, data)])
    assert job["decision"] == "BLOCK CHANGE"
    assert "## BLOCK CHANGE" in body and run["conclusion"] == "failure"
    assert (code, name) in gaps(job)


@pytest.mark.parametrize("case", CASES)
def test_only_the_unread_file_changes(harness, case):  # noqa: F811
    """What the file defines is not known, so a change of it alone is never SAFE."""
    name, data, code = CASES[case]
    changed = data + (b"\n" if case != "lfs" else b"x-other 1\n")
    job, body, _ = check(harness, SAFE, SAFE, [(name, data)], [(name, changed)])
    assert job["decision"] == "REVIEW REQUIRED" and "SAFE TO MERGE" not in body
    assert (code, name) in gaps(job)


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("side", ["added", "removed"])
def test_the_file_is_added_or_removed(harness, case, side):  # noqa: F811
    name, data, code = CASES[case]
    more = [(name, data)]
    job, body, _ = check(harness, SAFE, SAFE + b"\n", *(([], more) if side == "added" else (more, [])))
    assert job["decision"] == "REVIEW REQUIRED" and "SAFE TO MERGE" not in body
    assert (code, name) in gaps(job)


@pytest.mark.parametrize("case", CASES)
def test_a_resource_that_moves_into_the_file_is_not_called_safe(harness, case):  # noqa: F811
    """The open security group leaves `main.tf`; it may now be in the file that is not read."""
    name, data, _ = CASES[case]
    job, body, _ = check(harness, OPEN, b"# moved\n", [], [(name, data)])
    assert job["decision"] != "SAFE TO MERGE" and "SAFE TO MERGE" not in body


def snapshot(entries, root="service", diagnostics=True, tree=()):
    transport, sha = _github_transport(entries)
    found: list[dict[str, str]] = []
    handler = transport.handler

    def with_folders(request):
        response = handler(request)
        if "/git/trees/" in request.url.path and tree:
            import httpx
            body = response.json()
            body["tree"] += [{"path": path, "mode": mode, "type": kind, "sha": "c" * 40, "size": 0} for path, mode, kind in tree]
            return httpx.Response(200, json=body)
        return response

    import httpx
    with GitHubAPI(Settings(), httpx.MockTransport(with_folders)) as api:
        files = api.snapshot("tok", _repo_model(), sha, root, diagnostics=found if diagnostics else None)
    return files, found


def test_each_left_out_file_is_named_once_and_the_rest_is_read():
    files, found = snapshot([
        ("service/main.tf", "100644", SAFE),
        ("service/extra.tf.json", "100644", HIDDEN),
        ("service/my file.tf", "100644", b"# x\n"),
        ("service/big.tf", "100644", LFS),
        ("service/prog.tf", "100755", b"# executable is a normal file\n"),
    ], tree=[("service/folder.tf", "040000", "tree")])
    assert sorted(files) == ["main.tf", "prog.tf"]
    assert sorted((d["code"], d["source_file"]) for d in found) == [
        (FILE_NOT_READ, "service/big.tf"),
        (FILE_NOT_READ, "service/my file.tf"), ("UNSUPPORTED_HCL_JSON", "service/extra.tf.json")]
    assert all(set(d) == {"code", "message", "source_file"} and len(d["message"]) <= 512 for d in found)


@pytest.mark.parametrize("only", [
    [("service/main.tf.json", "100644", HIDDEN)],
    [("service/my file.tf", "100644", b"# x\n")],
    [("service/big.tf", "100644", LFS)],
    [("service/main.tf.json", "100644", HIDDEN), ("service/big.tf", "100644", LFS)],
], ids=["json", "name", "lfs", "two"])
def test_a_folder_with_nothing_readable_is_one_empty_file_and_its_gaps(only):
    files, found = snapshot(only)
    assert files == {NOTHING_READ: ""}
    assert sorted(d["source_file"] for d in found) == sorted(path for path, _, _ in only)
    with pytest.raises(GitHubError) as error:
        snapshot(only, diagnostics=False)
    assert error.value.code == "github_unsupported_terraform"


@pytest.mark.parametrize(("entries", "root", "link"), [
    ([("src/main.tf", "100644", OPEN), ("infra", "120000", b"src")], "infra", "infra"),
    ([("src/main.tf", "100644", OPEN), ("infra", "120000", b"src/main.tf")], "infra", "infra"),
    ([("src/prod/main.tf", "100644", OPEN), ("live", "120000", b"src")], "live/prod", "live"),
    ([("src/main.tf", "100644", OPEN), ("infra", "160000", b"")], "infra", "infra"),
], ids=["to-a-folder", "to-a-file", "a-folder-above", "submodule"])
def test_a_folder_that_is_a_link_is_named_and_nothing_is_read(entries, root, link):
    files, found = snapshot(entries, root=root)
    assert files == {NOTHING_READ: ""}
    assert [(d["code"], d["source_file"]) for d in found] == [("UNFOLLOWED_LINK", link)] and link in found[0]["message"]
    with pytest.raises(GitHubError) as error:
        snapshot(entries, root=root, diagnostics=False)
    assert error.value.code == "github_unsupported_tree"


def test_a_caller_that_takes_no_diagnostics_still_stops():
    for extra in (("service/extra.tf.json", "100644", HIDDEN), ("service/big.tf", "100644", LFS)):
        with pytest.raises(GitHubError) as error:
            snapshot([("service/main.tf", "100644", SAFE), extra], diagnostics=False)
        assert error.value.code == "github_unsupported_terraform"


@pytest.mark.parametrize(("entries", "tree", "code"), [
    ([("service/main.tf", "100644", SAFE), ("service/sub.tf", "160000", b"")], (), "github_unsupported_tree"),
    ([("service/main.tf", "100644", SAFE), ("service/bin.tf", "100644", b"\0\1")], (), "github_blob_invalid"),
    ([("service/main.tf", "100644", SAFE), ("service/latin.tf", "100644", "# \u00e9\n".encode("latin-1"))], (), "github_blob_invalid"),
    ([("service/main.tf", "100644", SAFE), ("service/huge.tf", "100644", b"#" * (Settings().max_body_bytes // 2 + 1) if not pytestmark.args[0] else b"")],
     (), "github_source_limit"),
    ([("service/main.tf", "100644", SAFE), ("service/..\\x.tf", "100644", b"# x\n")], (), "github_unsafe_tree"),
], ids=["submodule", "binary", "not-utf8", "too-large", "backslash"])
def test_the_stops_that_stay(entries, tree, code):
    with pytest.raises(GitHubError) as error:
        snapshot(entries, tree=tree)
    assert error.value.code == code


def test_too_many_files_still_stop():
    many = [(f"service/f{i}.tf", "100644", b"# %d\n" % i) for i in range(Settings().max_files + 1)]
    with pytest.raises(GitHubError) as error:
        snapshot([*many, ("service/extra.tf.json", "100644", HIDDEN)])
    assert error.value.code == "github_source_limit"


def test_many_left_out_files_are_all_named_and_more_than_the_limit_stop():
    most = Settings().max_files - 1
    odd = [(f"service/odd {i}.tf", "100644", b"# %d\n" % i) for i in range(most)]
    files, found = snapshot([("service/main.tf", "100644", SAFE), *odd])
    assert list(files) == ["main.tf"] and len(found) == most
    with pytest.raises(GitHubError) as error:
        snapshot([("service/main.tf", "100644", SAFE), *odd, ("service/one more.tf", "100644", b"#\n")])
    assert error.value.code == "github_source_limit"


def test_a_module_with_a_file_in_git_lfs_is_a_module_that_was_not_read():
    call = b'module "net" {\n  source = "../modules/net"\n}\n'
    files, found = snapshot([
        ("service/main.tf", "100644", call),
        ("modules/net/a.tf", "100644", b"# a\n"),
        ("modules/net/z.tf", "100644", LFS),
    ])
    assert list(files) == ["main.tf"] and found == []


def test_a_long_name_fits_the_limits_of_the_analysis_input():
    from blastradius.server.schemas import AnalysisInput
    name = "service/" + "n" * 240 + " " + "m" * 400 + ".tf"
    files, found = snapshot([("service/main.tf", "100644", SAFE), (name, "100644", b"# x\n")])
    assert len(found[0]["source_file"]) == 300
    AnalysisInput(project_id="p", before_files=files, after_files=files, before_diagnostics=found, after_diagnostics=found)


CALL = b'\nmodule "net" {\n  source = "./modules/net"\n}\n'


@pytest.mark.parametrize(("head", "decision"), [(RENAMED, "REVIEW REQUIRED"), (OPEN, "BLOCK CHANGE")], ids=["harmless", "dangerous"])
def test_a_module_with_a_file_in_git_lfs(harness, head, decision):  # noqa: F811
    """Before, this stopped the check. Now the module is one that was not read, as with a `.tf.json` file in it."""
    module = [("modules/net/a.tf", b'resource "aws_s3_bucket" "x" {}\n'), ("modules/net/z.tf", LFS)]
    job, body, _ = check(harness, SAFE + CALL, head + CALL, module, module)
    assert job["decision"] == decision and "SAFE TO MERGE" not in body
    assert "UNEXPANDED_MODULE" in {code for code, _ in gaps(job)}


README = [("README.md", b"# one\n")], [("README.md", b"# two\n")]


@pytest.mark.parametrize("case", ["json", "json-override"])
@pytest.mark.parametrize("document", [False, True], ids=["alone", "with-a-document"])
def test_a_changed_json_file_is_never_nothing_changed(harness, case, document):  # noqa: F811
    """Every `.tf` file is the same on both sides; only the file that is not read differs."""
    name, data, code = CASES[case]
    world = data.replace(b"0.0.0.0/0", b"10.0.0.0/8")
    old, new = (README if document else ([], []))
    job, body, run = check(harness, SAFE, SAFE, [(name, world), *old], [(name, data), *new])
    assert job["decision"] == "REVIEW REQUIRED" and "SAFE TO MERGE" not in body
    assert run["conclusion"] != "success"
    named = [d for d in job["result"]["diagnostics"] if d["code"] == code and d.get("phase") == "after"]
    assert named and named[0]["blocks_analysis"] is True and named[0].get("inherited") is not True
    assert name in body.replace("\\", "")


def test_a_folder_with_only_a_json_file(harness):  # noqa: F811
    """No `.tf` file at all. Before, the check stopped; now it names the file."""
    app, client, provider, _, _ = harness
    provider.entry_path = "main.tf.json"
    job, body, run = check(harness, HIDDEN.replace(b"0.0.0.0/0", b"10.0.0.0/8"), HIDDEN, [], [])
    assert job["decision"] == "REVIEW REQUIRED" and "SAFE TO MERGE" not in body and run["conclusion"] == "failure"
    assert ("UNSUPPORTED_HCL_JSON", "main.tf.json") in gaps(job) and "main.tf.json" in body.replace("\\", "")


@pytest.mark.parametrize(("target", "old", "new"), [
    (b"src", OPEN, OPEN), (b"src", SAFE, OPEN), (b"src/main.tf", SAFE, OPEN),
], ids=["nothing-changed", "opened-behind-the-link", "link-to-a-file"])
def test_the_folder_itself_is_a_link(harness, target, old, new):  # noqa: F811
    """`infra -> src`: the files behind the link are not read, whatever changed there."""
    app, client, provider, _, _ = harness
    with app.state.db.session() as session, session.begin():
        session.scalar(select(Project)).terraform_root = "infra"
    provider.entry_path, provider.entry_mode = "infra", "120000"
    job, body, run = check(harness, target, target, [("src/main.tf", old)], [("src/main.tf", new)])
    assert job["decision"] == "REVIEW REQUIRED" and "SAFE TO MERGE" not in body and run["conclusion"] == "failure"
    assert ("UNFOLLOWED_LINK", "infra") in gaps(job) and "infra" in body
