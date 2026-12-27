"""Tests for symbolic-link `.tf` handling in Git CLI (`gitsource.py`) and GitHub App (`github_api.py`)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import random
import subprocess
from pathlib import Path

import httpx
import pytest

from blastradius.cli import run as run_cli
from blastradius.parser.limits import MAX_FILES, MAX_INPUT_BYTES
from blastradius.parser.links import UNFOLLOWED_LINK, resolve_link
from blastradius.server.config import Settings
from blastradius.server.github_api import GitHubAPI, GitHubError
from blastradius.server.github_types import Repository


SAFE_SG = '''resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
'''

OPEN_SSH_SG = '''resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
'''

VAR_TF = 'variable "env" {\n  type    = string\n  default = "prod"\n}\n'


def _link(target: str, place: Path) -> None:
    try:
        os.symlink(target, place)
    except (OSError, NotImplementedError):
        pytest.skip("this account may not make symbolic links")


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    return repo


def _commit(repo: Path, message: str = "commit") -> str:
    _git(repo, "add", "-A")
    _git(repo, "commit", "--allow-empty", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _run_json(repo: Path, base: str, head: str, terraform_dir: str) -> tuple[int, dict]:
    out = io.StringIO()
    code = run_cli([
        "--repo", str(repo),
        "--base", base,
        "--head", head,
        "--terraform-dir", terraform_dir,
        "--format", "json",
    ], out)
    payload = json.loads(out.getvalue())
    return code, payload


def test_in_repo_tf_symlink_is_read_through_same_commit(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "common").mkdir()
    (repo / "common/sg.tf").write_text(SAFE_SG)
    (repo / "service").mkdir()
    (repo / "service/main.tf").write_text(VAR_TF)
    _link("../common/sg.tf", repo / "service/common-sg.tf")
    base = _commit(repo, "base")

    # Mutate the symlink target in the next commit; the symlink itself is unchanged.
    (repo / "common/sg.tf").write_text(OPEN_SSH_SG)
    head = _commit(repo, "head")

    code, payload = _run_json(repo, base, head, "service")
    assert code == 0
    assert payload["decision"] == "REVIEW REQUIRED"
    assert [f["kind"] for f in payload["new_findings"]] == ["public_admin_port"]


def test_chained_in_repo_tf_symlink_is_followed(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "common").mkdir()
    (repo / "common/real.tf").write_text(SAFE_SG)
    (repo / "mid").mkdir()
    _link("../common/real.tf", repo / "mid/hop.tf")
    (repo / "service").mkdir()
    _link("../mid/hop.tf", repo / "service/main.tf")
    base = _commit(repo, "base")

    (repo / "common/real.tf").write_text(SAFE_SG + "\n# comment\n")
    head = _commit(repo, "head")

    code, payload = _run_json(repo, base, head, "service")
    assert code == 0
    assert payload["decision"] == "SAFE TO MERGE"


def test_in_repo_symlink_inside_local_module_is_followed(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "shared").mkdir()
    (repo / "shared/sg.tf").write_text(SAFE_SG)
    (repo / "modules/net").mkdir(parents=True)
    _link("../../shared/sg.tf", repo / "modules/net/sg.tf")
    (repo / "live").mkdir()
    (repo / "live/main.tf").write_text('module "net" {\n  source = "../modules/net"\n}\n')
    base = _commit(repo, "base")

    (repo / "shared/sg.tf").write_text(OPEN_SSH_SG)
    head = _commit(repo, "head")

    code, payload = _run_json(repo, base, head, "live")
    assert code == 0
    assert payload["decision"] == "REVIEW REQUIRED"
    assert [f["kind"] for f in payload["new_findings"]] == ["public_admin_port"]


@pytest.mark.parametrize(
    ("target", "expected_phrase"),
    [
        ("../../outside.tf", "leaves the repository"),
        ("/etc/passwd", "leaves the repository"),
        ("../common", "points to a folder of .tf files"),
        ("loop.tf", "makes a circle"),
    ],
)
def test_bad_tf_symlink_gives_review_never_exit_2_or_safe(tmp_path: Path, target: str, expected_phrase: str):
    repo = _init_repo(tmp_path)
    (repo / "common").mkdir()
    (repo / "common/real.tf").write_text(SAFE_SG)
    (repo / "service").mkdir()
    (repo / "service/main.tf").write_text(SAFE_SG)
    base = _commit(repo, "base")

    link_name = "loop.tf" if target == "loop.tf" else "bad.tf"
    _link(target, repo / "service" / link_name)
    head = _commit(repo, "head")

    code, payload = _run_json(repo, base, head, "service")
    assert code == 0
    assert payload["decision"] == "REVIEW REQUIRED"
    diags = [d for d in payload["coverage_diagnostics"] if d["code"] == UNFOLLOWED_LINK]
    assert diags and any(expected_phrase in d["message"] for d in diags)


def test_two_file_symlink_cycle_gives_review_never_exit_2_or_safe(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "service").mkdir()
    _link("b.tf", repo / "service/a.tf")
    _link("a.tf", repo / "service/b.tf")
    base = _commit(repo, "base")

    (repo / "service/main.tf").write_text(SAFE_SG)
    head = _commit(repo, "head")

    code, payload = _run_json(repo, base, head, "service")
    assert code == 0
    assert payload["decision"] == "REVIEW REQUIRED"
    diags = [d for d in payload["coverage_diagnostics"] if d["code"] == UNFOLLOWED_LINK]
    assert diags and any("makes a circle" in d["message"] for d in diags)


def test_only_file_is_bad_symlink_gives_review_never_exit_2(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "service").mkdir()
    _link("/etc/passwd", repo / "service/bad.tf")
    base = _commit(repo, "base")

    (repo / "service/bad.tf").unlink()
    _link("../../outside.tf", repo / "service/bad.tf")
    head = _commit(repo, "head")

    code, payload = _run_json(repo, base, head, "service")
    assert code == 0
    assert payload["decision"] == "REVIEW REQUIRED"
    assert any(d["code"] == UNFOLLOWED_LINK for d in payload["coverage_diagnostics"])


def test_folder_symlink_as_terraform_dir_gives_review_never_exit_2(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "common").mkdir()
    (repo / "common/main.tf").write_text(SAFE_SG)
    _link("common", repo / "linked_dir")
    base = _commit(repo, "base")

    (repo / "common/main.tf").write_text(SAFE_SG + "\n# edit\n")
    head = _commit(repo, "head")

    code, payload = _run_json(repo, base, head, "linked_dir")
    assert code == 0
    assert payload["decision"] == "REVIEW REQUIRED"
    assert any(d["code"] == UNFOLLOWED_LINK and "folder" in d["message"] for d in payload["coverage_diagnostics"])


def test_symlink_respects_max_input_bytes(tmp_path: Path, capsys):
    repo = _init_repo(tmp_path)
    (repo / "common").mkdir()
    (repo / "common/big.tf").write_bytes(b"#" * (MAX_INPUT_BYTES + 1))
    (repo / "service").mkdir()
    _link("../common/big.tf", repo / "service/big.tf")
    base = _commit(repo, "base")
    head = _commit(repo, "head")

    out = io.StringIO()
    code = run_cli([
        "--repo", str(repo),
        "--base", base,
        "--head", head,
        "--terraform-dir", "service",
        "--format", "json",
    ], out)
    assert code == 2
    assert "Input exceeds" in (out.getvalue() + capsys.readouterr().err)


# ---------------------------------------------------------------------------
# GitHub App (`github_api.py`) symlink handling
# ---------------------------------------------------------------------------

def _git_sha(data: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data, usedforsecurity=False).hexdigest()


def _github_transport(entries: list[tuple[str, str, bytes]], commit_sha: str = "a" * 40):
    tree_sha = "b" * 40
    blob_map: dict[str, bytes] = {}
    tree_items = []
    for path, mode, data in entries:
        sha = _git_sha(data)
        blob_map[sha] = data
        tree_items.append({"path": path, "mode": mode, "type": "blob", "sha": sha, "size": len(data)})

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(f"/git/commits/{commit_sha}"):
            return httpx.Response(200, json={"sha": commit_sha, "tree": {"sha": tree_sha}})
        if request.url.path.endswith(f"/git/trees/{tree_sha}"):
            return httpx.Response(200, json={"sha": tree_sha, "truncated": False, "tree": tree_items})
        if "/git/blobs/" in request.url.path:
            sha = request.url.path.rsplit("/", 1)[-1]
            data = blob_map[sha]
            return httpx.Response(200, json={
                "sha": sha,
                "size": len(data),
                "encoding": "base64",
                "content": base64.b64encode(data).decode("ascii"),
            })
        return httpx.Response(404)

    return httpx.MockTransport(handler), commit_sha


def _repo_model() -> Repository:
    return Repository.model_validate({
        "id": 1,
        "full_name": "acme/infra",
        "private": True,
        "default_branch": "main",
        "owner": {"id": 2, "login": "acme", "type": "Organization"},
    })


def test_github_api_follows_in_repo_tf_symlink():
    transport, sha = _github_transport([
        ("common/sg.tf", "100644", SAFE_SG.encode()),
        ("service/main.tf", "100644", VAR_TF.encode()),
        ("service/common-sg.tf", "120000", b"../common/sg.tf"),
    ])
    diags: list[dict[str, str]] = []
    with GitHubAPI(Settings(), transport) as api:
        files = api.snapshot("tok", _repo_model(), sha, "service", diagnostics=diags)
    assert files["common-sg.tf"] == SAFE_SG
    assert files["main.tf"] == VAR_TF
    assert diags == []


@pytest.mark.parametrize(
    ("target", "expected_phrase"),
    [
        (b"../../outside.tf", "leaves the repository"),
        (b"/etc/passwd", "leaves the repository"),
        (b"../common", "points to a folder of .tf files"),
        (b"bad.tf", "makes a circle"),
    ],
)
def test_github_api_unfollowed_symlink_records_review_diagnostic(target: bytes, expected_phrase: str):
    transport, sha = _github_transport([
        ("common/real.tf", "100644", SAFE_SG.encode()),
        ("service/main.tf", "100644", SAFE_SG.encode()),
        ("service/bad.tf", "120000", target),
    ])
    diags: list[dict[str, str]] = []
    with GitHubAPI(Settings(), transport) as api:
        files = api.snapshot("tok", _repo_model(), sha, "service", diagnostics=diags)
    assert "main.tf" in files and "bad.tf" not in files
    assert len(diags) == 1
    assert diags[0]["code"] == UNFOLLOWED_LINK
    assert expected_phrase in diags[0]["message"]


def test_github_api_symlink_respects_size_limit():
    settings = Settings()
    oversized = b"#" * (settings.max_body_bytes // 2 + 1)
    transport, sha = _github_transport([
        ("common/big.tf", "100644", oversized),
        ("service/big.tf", "120000", b"../common/big.tf"),
    ])
    with GitHubAPI(settings, transport) as api:
        with pytest.raises(GitHubError) as exc:
            api.snapshot("tok", _repo_model(), sha, "service", diagnostics=[])
    assert exc.value.code == "github_source_limit"


def _counted(entries):
    transport, sha = _github_transport(entries)
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if "/git/blobs/" in request.url.path:
            asked.append(request.url.path)
        return transport.handler(request)

    return httpx.MockTransport(handler), sha, asked


def test_github_api_counts_links_before_it_asks_for_them():
    many = [(f"service/l{n}.tf", "120000", f"/etc/outside_{n}".encode()) for n in range(300)]
    transport, sha, asked = _counted([("service/main.tf", "100644", SAFE_SG.encode()), *many])
    with GitHubAPI(Settings(), transport) as api, pytest.raises(GitHubError) as error:
        api.snapshot("tok", _repo_model(), sha, "service", diagnostics=[])
    assert error.value.code == "github_source_limit"
    assert asked == []


def test_github_api_limits_the_requests_for_chains_of_links():
    chains = [
        (f"hops/{n}-{hop}.tf" if hop else f"service/l{n}.tf", "120000",
         f"{'' if hop else '../hops/'}{n}-{hop + 1}.tf".encode())
        for n in range(40) for hop in range(12)
    ]
    transport, sha, asked = _counted([("service/main.tf", "100644", SAFE_SG.encode()), *chains])
    settings = Settings()
    with GitHubAPI(settings, transport) as api, pytest.raises(GitHubError) as error:
        api.snapshot("tok", _repo_model(), sha, "service", diagnostics=[])
    assert error.value.code == "github_source_limit"
    assert len(asked) <= settings.max_files


def test_github_api_leaves_a_module_with_too_many_links_out():
    links = [(f"net/l{n}.tf", "120000", f"/etc/outside_{n}".encode()) for n in range(100)]
    call = b'module "net" {\n  source = "../net"\n}\n'
    transport, sha, asked = _counted([("service/main.tf", "100644", call), *links])
    with GitHubAPI(Settings(), transport) as api:
        files = api.snapshot("tok", _repo_model(), sha, "service", diagnostics=[])
    assert list(files) == ["main.tf"]
    assert len(asked) == 1


def test_links_lead_where_the_operating_system_leads(tmp_path: Path):
    """Random folders, files and links: the same file as `open()`, or not followed."""
    rnd = random.Random(7)
    names = ["a", "b", "c", "d.tf"]
    followed = 0
    for number in range(400):
        root = (tmp_path / str(number)).resolve()
        root.mkdir()
        folders, entries, links = [""], {}, {}
        for _ in range(rnd.randint(1, 4)):
            folders.append("/".join(filter(None, [rnd.choice(folders), rnd.choice(names[:3])])))

        def put(folder: str, name: str, target: str | None) -> None:
            path = "/".join(filter(None, [folder, name]))
            if path in folders or any(q == path or q.startswith(path + "/") or path.startswith(q + "/") for q in entries):
                return
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            if target is None:
                (root / path).write_text(path)
                entries[path] = "100644"
            else:
                _link(target, root / path)
                entries[path], links[path] = "120000", target

        for folder in folders[1:]:
            put(folder, "keep", None)
        for _ in range(rnd.randint(1, 4)):
            put(rnd.choice(folders), rnd.choice(names), None)
        for _ in range(rnd.randint(1, 6)):
            target = "/".join(rnd.choice([*names, "..", "..", ".", ""]) for _ in range(rnd.randint(1, 5)))
            put(rnd.choice(folders), rnd.choice([*names, "e.tf"]), target.lstrip("/") or ".")
        for path in links:
            found, reason = resolve_link(path, entries, lambda link: links[link].encode())
            if found is not None:
                followed += 1
                assert (root / path).read_text() == found, (path, links)
                continue
            assert reason
            try:
                text = (root / path).read_text()
            except OSError:
                continue
            assert "leaves the repository" in reason or "too many links" in reason, (path, links, text)
    assert followed > 20


def _through_folders(root: Path) -> None:
    """`infra/main.tf` leads to `dir/files/main`; without the links in between it would be `files/main`."""
    for folder in ("infra", "files", "dir/files", "dir/sub"):
        (root / folder).mkdir(parents=True)
    (root / "files/main").write_text(SAFE_SG)
    (root / "dir/files/main").write_text(SAFE_SG)
    (root / "dir/sub/keep").write_text("")
    _link("../alias/main", root / "infra/main.tf")
    _link("via/../files", root / "alias")
    _link("dir/sub", root / "via")


def test_a_parent_folder_behind_a_link_is_the_one_of_its_target(tmp_path: Path):
    repo = _init_repo(tmp_path)
    _through_folders(repo)
    base = _commit(repo, "base")
    (repo / "dir/files/main").write_text(OPEN_SSH_SG)
    head = _commit(repo, "head")
    code, payload = _run_json(repo, base, head, "infra")
    assert code == 0
    assert payload["decision"] == "REVIEW REQUIRED"
    assert [f["kind"] for f in payload["new_findings"]] == ["public_admin_port"]


def test_github_api_goes_the_same_way_through_folders():
    transport, sha = _github_transport([
        ("infra/main.tf", "120000", b"../alias/main"),
        ("alias", "120000", b"via/../files"),
        ("via", "120000", b"dir/sub"),
        ("dir/sub/keep", "100644", b"x"),
        ("files/main", "100644", SAFE_SG.encode()),
        ("dir/files/main", "100644", OPEN_SSH_SG.encode()),
    ])
    with GitHubAPI(Settings(), transport) as api:
        files = api.snapshot("tok", _repo_model(), sha, "infra", diagnostics=[])
    assert files == {"main.tf": OPEN_SSH_SG}


@pytest.mark.parametrize("target", ["../missing/../common", "../common/", "../common/."])
def test_a_link_that_cannot_be_opened_is_not_followed(tmp_path: Path, target: str):
    repo = _init_repo(tmp_path)
    (repo / "infra").mkdir()
    (repo / "infra/main.tf").write_text(SAFE_SG)
    (repo / "common").write_text(SAFE_SG)
    base = _commit(repo, "base")
    (repo / "infra/main.tf").unlink()
    _link(target, repo / "infra/main.tf")
    head = _commit(repo, "head")
    code, payload = _run_json(repo, base, head, "infra")
    assert code == 0
    assert payload["decision"] == "REVIEW REQUIRED"
    assert any(d["code"] == UNFOLLOWED_LINK for d in payload["coverage_diagnostics"])


def _refused(repo: Path, base: str, head: str, capsys) -> str:
    out = io.StringIO()
    assert run_cli(["--repo", str(repo), "--base", base, "--head", head, "--terraform-dir", "infra"], out) == 2
    return out.getvalue() + capsys.readouterr().err


def test_too_many_linked_files_are_refused_with_the_limit(tmp_path: Path, capsys):
    repo = _init_repo(tmp_path)
    (repo / "infra").mkdir()
    (repo / "infra/main.tf").write_text(SAFE_SG)
    base = _commit(repo, "base")
    for number in range(MAX_FILES + 1):
        _link("missing", repo / f"infra/l{number}.tf")
    assert f"exceeds {MAX_FILES}" in _refused(repo, base, _commit(repo, "head"), capsys)


def test_links_to_a_large_file_count_every_time(tmp_path: Path, capsys):
    repo = _init_repo(tmp_path)
    (repo / "infra").mkdir()
    (repo / "infra/main.tf").write_text(SAFE_SG)
    (repo / "large").write_text("#" * (MAX_INPUT_BYTES // 2 + 1))
    base = _commit(repo, "base")
    for number in range(2):
        _link("../large", repo / f"infra/l{number}.tf")
    assert f"Terraform root exceeds {MAX_INPUT_BYTES} bytes" in _refused(repo, base, _commit(repo, "head"), capsys)


def test_a_terraform_folder_that_links_to_a_file_is_named_so(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "src.txt").write_text("x")
    (repo / "infra").mkdir()
    (repo / "infra/main.tf").write_text(SAFE_SG)
    base = _commit(repo, "base")
    (repo / "infra/main.tf").unlink()
    (repo / "infra").rmdir()
    _link("src.txt", repo / "infra")
    code, payload = _run_json(repo, base, _commit(repo, "head"), "infra")
    assert code == 0
    assert payload["decision"] == "REVIEW REQUIRED"
    assert any("points to a file, not to a folder" in d["message"] for d in payload["coverage_diagnostics"])
