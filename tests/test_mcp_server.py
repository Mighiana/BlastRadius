from collections.abc import Callable
import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from blastradius import mcp_server
from blastradius.cli import run


def test_without_extra() -> None:
    result = subprocess.run(
        [sys.executable, "-S", "-m", "blastradius.mcp_server"], capture_output=True, text=True
    )
    assert result.returncode != 0 and not result.stdout
    assert len(result.stderr.splitlines()) == 1
    assert 'pip install ".[mcp]"' in result.stderr


def test_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("mcp", reason="requires MCP tool errors")
    from mcp.server.mcpserver.exceptions import ToolError

    monkeypatch.setattr(mcp_server, "MAX_BYTES", 10)
    with pytest.raises(ToolError, match="answer limit"):
        mcp_server._check([Path.cwd()], "directories", "examples/safe", "examples/vulnerable", None)
    monkeypatch.setattr(mcp_server, "TIMEOUT_SECONDS", 0)
    with pytest.raises(ToolError, match="timed out"):
        mcp_server._check([Path.cwd()], "directories", "examples/safe", "examples/vulnerable", None)


def init_repo(repo: Path) -> Callable[..., str]:
    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args],
            cwd=repo,
            text=True,
            env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"},
        ).strip()

    git("init", "-q")
    return git


def test_directory_errors(tmp_path: Path) -> None:
    pytest.importorskip("mcp")
    from mcp.server.mcpserver.exceptions import ToolError

    root = tmp_path / "allowed"
    root.mkdir()
    (root / "main.tf").write_text("# baseline")
    outside = tmp_path / "private"
    outside.mkdir()
    link = root / "linked"
    link.symlink_to(outside, target_is_directory=True)
    policy = root / "policy.yml"
    policy.write_text("bad: [secret contents")
    broken = root / "broken"
    broken.mkdir()
    (broken / "broken.tf").write_text('# secret contents\nresource "aws_instance" "test"\n')

    for folder, file, reason in (
        (outside, None, "outside the allowed roots"),
        (link, None, "outside the allowed roots"),
        (root / "missing", None, "Folder does not exist"),
        (broken, None, "Terraform syntax error.*broken.tf.*line 2"),
        (root, str(policy), "Invalid policy"),
    ):
        with pytest.raises(ToolError, match=reason) as caught:
            mcp_server._check([root], "directories", str(root), str(folder), file)
        assert str(tmp_path) not in str(caught.value)
        assert "secret contents" not in str(caught.value)


def test_git_errors(tmp_path: Path) -> None:
    pytest.importorskip("mcp")
    from mcp.server.mcpserver.exceptions import ToolError

    git = init_repo(tmp_path)
    for name in ("one", "two"):
        folder = tmp_path / name
        folder.mkdir()
        (folder / "main.tf").write_text("# secret contents")
    git("add", ".")
    git("commit", "-qm", "multiple roots")
    for head, reason in (
        ("--help", "Invalid or unknown Git revision"),
        ("unknown", "Invalid or unknown Git revision"),
        ("HEAD", "Multiple Terraform folders.*terraform_dir"),
    ):
        with pytest.raises(ToolError, match=reason):
            mcp_server._check([tmp_path], "git", str(tmp_path), "HEAD", head, None)

    (tmp_path / "blastradius.yml").write_text("bad: [secret contents")
    git("add", ".")
    git("commit", "-qm", "invalid policy")
    with pytest.raises(ToolError, match="Invalid policy") as caught:
        mcp_server._check([tmp_path], "git", str(tmp_path), "HEAD", "HEAD", None)
    assert "secret contents" not in str(caught.value)


def test_stdio(tmp_path: Path) -> None:
    check_cli_parity(tmp_path, stdio=True)


def test_direct_cli_parity(tmp_path: Path) -> None:
    check_cli_parity(tmp_path, stdio=False)


def check_cli_parity(tmp_path: Path, *, stdio: bool) -> None:
    pytest.importorskip("mcp", reason="requires optional MCP client and server")
    from mcp import ClientSession, StdioServerParameters, stdio_client, types
    from io import StringIO

    root = tmp_path / "allowed"
    repo = root / "repo"
    repo.mkdir(parents=True)

    git = init_repo(repo)
    for name in ("safe", "vulnerable"):
        shutil.copytree(Path("examples") / name, root / name)
        shutil.copy(root / name / "main.tf", repo)
        (repo / "blastradius.yml").write_text("{}" if name == "safe" else "invalid")
        git("add", ".")
        git("commit", "-qm", name)
    dirty = repo / "main.tf"
    dirty.write_text("private dirty work")
    state = git("status", "--porcelain"), git("rev-parse", "HEAD"), git("branch", "--show-current")
    outside = tmp_path / "secret.tf"
    outside.write_text("# secret contents\n" + (root / "safe" / "main.tf").read_text())
    outside_policy = tmp_path / "policy.yml"
    outside_policy.write_text("{}")
    bad_policy = root / "invalid.yml"
    bad_policy.write_text("bad: [secret contents")
    link = root / "linked"
    link.mkdir()
    (link / "main.tf").symlink_to(outside)

    def expected(*args: str) -> dict:
        output = StringIO()
        assert run([*args, "--format=json"], stream=output) == 1
        report = json.loads(output.getvalue())
        assert report["decision"] == "BLOCK CHANGE"
        return report

    faults: list[Exception] = []

    async def record_fault(message: object) -> None:
        if isinstance(message, Exception):
            faults.append(message)

    async def exercise() -> None:
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "blastradius.mcp_server", "--root", str(root)]
        )
        async with (
            stdio_client(params) as (reader, writer),
            ClientSession(reader, writer, message_handler=record_fault) as client,
        ):
            await client.initialize()
            tools = (await client.list_tools()).tools
            assert {tool.name for tool in tools} == {"check_directories", "check_git_change"}
            for tool in tools:
                assert tool.annotations and tool.annotations.read_only_hint
                assert tool.description and "REVIEW REQUIRED" in tool.description
                assert "SAFE TO MERGE" in tool.description

            folders = dict(before=str(root / "safe"), after=str(root / "vulnerable"))
            refs = dict(repo=str(repo), base="HEAD^", head="HEAD")
            result = await client.call_tool("check_directories", folders)
            assert isinstance(result, types.CallToolResult) and not result.is_error, result
            assert result.structured_content == expected(
                "--before", folders["before"], "--after", folders["after"]
            )
            result = await client.call_tool("check_git_change", refs)
            assert isinstance(result, types.CallToolResult) and not result.is_error, result
            assert result.structured_content == expected(
                "--repo", str(repo), "--base", "HEAD^", "--head", "HEAD"
            )
            for change in (
                dict(before=str(tmp_path)),
                dict(after=str(link)),
                dict(after=str(root / "missing")),
                dict(policy=str(outside_policy)),
                dict(policy=str(bad_policy)),
            ):
                result = await client.call_tool("check_directories", folders | change)
                assert isinstance(result, types.CallToolResult) and result.is_error
                assert "secret contents" not in str(result)
            for key in ("base", "head", "terraform_dir"):
                result = await client.call_tool("check_git_change", refs | {key: "--help"})
                assert isinstance(result, types.CallToolResult) and result.is_error

    if stdio:
        asyncio.run(asyncio.wait_for(exercise(), timeout=45))
    else:
        before, after = str(root / "safe"), str(root / "vulnerable")
        assert mcp_server._check([root], "directories", before, after, None) == expected(
            "--before", before, "--after", after
        )
        assert mcp_server._check([root], "git", str(repo), "HEAD^", "HEAD", None) == expected(
            "--repo", str(repo), "--base", "HEAD^", "--head", "HEAD"
        )
    assert not faults
    assert dirty.read_text() == "private dirty work"
    assert state == (
        git("status", "--porcelain"),
        git("rev-parse", "HEAD"),
        git("branch", "--show-current"),
    )
