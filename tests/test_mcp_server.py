from collections.abc import Callable
import asyncio
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib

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

    plan = root / "plan.json"
    shutil.copy("examples/plans/ssh_open_plan.json", plan)
    faults: list[Exception] = []

    async def record_fault(message: object) -> None:
        if isinstance(message, Exception):
            faults.append(message)

    async def exercise() -> None:
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "blastradius.mcp_server", "--root", str(root)],
            env={"PYTHONPATH": str(Path.cwd())},
            cwd=tmp_path,
        )
        async with (
            stdio_client(params) as (reader, writer),
            ClientSession(reader, writer, message_handler=record_fault) as client,
        ):
            hello = await client.initialize()
            assert (hello.instructions or "").startswith(mcp_server.INSTRUCTIONS)
            tools = (await client.list_tools()).tools
            assert {tool.name for tool in tools} == {
                "check_directories",
                "explain_change",
                "preview_fix",
                "check_git_change",
                "check_working_tree",
                "compare_correction",
                "preview_policy",
                "check_plan",
                "get_coverage",
            }
            for tool in tools:
                assert tool.annotations and tool.annotations.read_only_hint
                assert tool.description and "REVIEW REQUIRED" in tool.description
                assert "SAFE TO MERGE" in tool.description
                if tool.name in ("explain_change", "preview_fix"):
                    assert "untrusted" in tool.description and "engine's decision" in tool.description

            from blastradius.parser.terraform_parser import EXPOSURE_TYPES, SUPPORTED_TYPES

            result = await client.call_tool("get_coverage", {})
            assert isinstance(result, types.CallToolResult) and not result.is_error, result
            assert result.structured_content == {
                "supported_types": list(SUPPORTED_TYPES),
                "exposure_types": list(EXPOSURE_TYPES),
                "limits": mcp_server.COVERAGE.strip(),
            }
            result = await client.call_tool("check_plan", {"plan": str(plan)})
            assert isinstance(result, types.CallToolResult) and not result.is_error, result
            assert result.structured_content == expected("--plan", str(plan))
            result = await client.call_tool("check_plan", {"plan": [str(outside)]})
            assert isinstance(result, types.CallToolResult) and result.is_error
            assert "schema" in str(result) and str(outside) not in str(result)

            result = await client.call_tool("check_plan", {"plan": str(outside)})
            assert isinstance(result, types.CallToolResult) and result.is_error
            assert "outside the allowed roots" in str(result) and str(outside) not in str(result)

            folders = dict(before=str(root / "safe"), after=str(root / "vulnerable"))
            refs = dict(repo=str(repo), base="HEAD^", head="HEAD")
            result = await client.call_tool("check_directories", folders)
            assert isinstance(result, types.CallToolResult) and not result.is_error, result
            assert result.structured_content == expected(
                "--before", folders["before"], "--after", folders["after"]
            )
            async def call(name: str, args: dict[str, str]) -> dict:
                reply = await client.call_tool(name, args)
                assert isinstance(reply, types.CallToolResult) and not reply.is_error, reply
                assert reply.structured_content
                return reply.structured_content

            source = (root / "safe" / "main.tf").read_text()
            for name, value in (("review", '["8.8.0.0/16"]'), ("incomplete", "var.sources")):
                folder = root / name
                folder.mkdir()
                (folder / "main.tf").write_text(source.replace('["10.0.0.0/24"]', value))

            for name, decision, complete in (
                ("vulnerable", "BLOCK CHANGE", True),
                ("review", "REVIEW REQUIRED", True),
                ("safe", "SAFE TO MERGE", True),
                ("incomplete", "REVIEW REQUIRED", False),
            ):
                args = folders | {"after": str(root / name)}
                original = (root / name / "main.tf").read_bytes()
                check = await call("check_directories", args)
                explanation = await call("explain_change", args)
                preview = await call("preview_fix", args)
                for answer in (check, explanation, preview):
                    assert answer["decision"] == decision, name
                    assert answer["analysis_complete"] is complete, name
                assert [f["evidence"] for f in explanation["findings"]] == check["new_findings"]
                assert any(decision in sentence for sentence in explanation["overview"])
                if name == "vulnerable":
                    assert "An administration port is open to the internet." in explanation["findings"][0]["text"]
                    technical = await call("explain_change", args | {"style": "technical"})
                    assert check["new_findings"][0]["title"] in technical["findings"][0]["text"]
                    assert preview["diff"] == check["fix"]["diff"]
                    assert preview["diff"].startswith("--- a/main.tf")
                    assert preview["verification"] == {
                        "status": "verified", "decision": "SAFE TO MERGE",
                        "analysis_complete": True, "critical_paths_before": 1, "critical_paths_after": 0,
                    }
                    assert "applied" not in json.dumps(preview)
                if name == "review":
                    assert any("opens port 22/tcp" in sentence for sentence in explanation["overview"])
                if name == "safe":
                    assert preview["reason"] and "diff" not in preview
                assert (root / name / "main.tf").read_bytes() == original

            comparison = await call("compare_correction", folders | {"corrected": folders["before"]})
            assert comparison["before"]["decision"] == "BLOCK CHANGE"
            assert comparison["after"]["decision"] == "SAFE TO MERGE"
            assert comparison["findings"]["resolved"] == (await call("check_directories", folders))["new_findings"]
            incomplete = await call("compare_correction", folders | {"corrected": str(root / "incomplete")})
            assert incomplete["after"]["decision"] == "REVIEW REQUIRED"
            assert "could not read" in incomplete["warning"]

            proposed = root / "proposal.yml"
            proposed.write_text("network: {trusted_cidrs: ['8.8.0.0/16']}")
            preview = await call("preview_policy", dict(before=folders["before"], after=str(root / "review"),
                                                        policy=str(proposed)))
            row = preview["changes"][0]
            assert row["current"]["decision"] == "REVIEW REQUIRED"
            assert row["proposed"]["decision"] == "SAFE TO MERGE"
            for tool, extra in (("preview_policy", {"policy": str(outside_policy)}),
                                ("compare_correction", {"corrected": str(link)})):
                result = await client.call_tool(tool, folders | extra)
                assert result.is_error and "outside the allowed roots" in str(result)

            dirty.write_text(source)
            try:
                working = await call("check_working_tree", {"repo": str(repo), "base": "HEAD^"})
                assert working["decision"] == "SAFE TO MERGE"
            finally:
                dirty.write_text("private dirty work")

            # Blocked by a route; the finding only names that `s3:*` also changes and deletes objects.
            scenario = Path(__file__).resolve().parents[1] / "examples" / "scenarios" / "broad_iam"
            for name in ("before", "after"):
                (root / f"iam-{name}").mkdir()
                (root / f"iam-{name}" / "main.tf").write_bytes((scenario / name / "main.tf").read_bytes())
            iam = {name: str(root / f"iam-{name}") for name in ("before", "after")}
            explanation = await call("explain_change", iam)
            assert explanation["decision"] == "BLOCK CHANGE"
            assert [f["evidence"]["kind"] for f in explanation["findings"]] == ["identity_permissions"]
            assert "The analysis found a new critical route." in explanation["overview"]
            assert [route["nodes"][-1] for route in explanation["critical_routes"]] == ["sensitive_data.customer_data"]
            assert "diff" not in await call("preview_fix", iam)

            for name in ("explain_change", "preview_fix"):
                result = await client.call_tool(name, folders | {"after": str(tmp_path)})
                assert isinstance(result, types.CallToolResult) and result.is_error
                assert "outside the allowed roots" in str(result)
            result = await client.call_tool("explain_change", folders | {"style": "unknown"})
            assert isinstance(result, types.CallToolResult) and result.is_error
            assert "schema" in str(result)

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
        policy = root / "policy.yml"
        policy.write_text("{}")
        assert mcp_server._check([root], "plan", str(plan), str(policy)) == expected(
            "--plan", str(plan), "--policy", str(policy)
        )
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


def test_plan_errors(tmp_path: Path) -> None:
    pytest.importorskip("mcp")
    from blastradius.parser.limits import MAX_INPUT_BYTES
    from mcp.server.mcpserver.exceptions import ToolError

    root = tmp_path / "allowed"
    root.mkdir()
    outside = tmp_path / "private"
    outside.write_text("secret contents")
    link = root / "link"
    link.symlink_to(outside)
    invalid = root / "invalid"
    invalid.write_text("secret contents")
    large = root / "large"
    large.write_bytes(b" " * (MAX_INPUT_BYTES + 1))
    plan = root / "plan.json"
    shutil.copy("examples/plans/ssh_open_plan.json", plan)
    (root / "blastradius.yml").symlink_to(outside)
    for source, policy, reason in (
        (root, None, "regular file"),
        (large, None, "4 MiB"),
        (root / "missing", None, "existing file"),
        (outside, None, "outside"),
        (link, None, "outside"),
        (plan, str(outside), "outside"),
        (plan, None, "outside"),
        (invalid, str(invalid), "Invalid policy"),
    ):
        with pytest.raises(ToolError, match=reason) as caught:
            mcp_server._check([root], "plan", str(source), policy)
        assert str(tmp_path) not in str(caught.value)
        assert "secret contents" not in str(caught.value)
    (root / "blastradius.yml").unlink()
    with pytest.raises(ToolError, match="terraform show") as caught:
        mcp_server._check([root], "plan", str(invalid), None)
    assert "secret contents" not in str(caught.value)


def test_server_extra_warning(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pytest.importorskip("mcp")
    from mcp.server import MCPServer

    monkeypatch.setattr(mcp_server, "find_spec", lambda name: object())
    monkeypatch.setattr(sys, "argv", ["blastradius-mcp"])
    monkeypatch.setattr(MCPServer, "run", lambda self, transport: None)
    mcp_server.main()
    out, err = capsys.readouterr()
    assert not out and len(err.splitlines()) == 1
    assert "separate environments" in err


def test_client_examples() -> None:
    page = Path("docs/mcp.md").read_text(encoding="utf-8")
    for language, parse in (("json", json.loads), ("toml", tomllib.loads)):
        examples = re.findall(rf"^```{language}\n(.*?)^```", page, re.M | re.S)
        assert examples
        for example in examples:
            parse(example)


def test_the_rules_for_assistants_are_the_same_everywhere() -> None:
    rules = mcp_server.INSTRUCTIONS.strip()
    assert f"```text\n{rules}\n```" in Path("docs/mcp.md").read_text(encoding="utf-8")
    assert rules.replace("`", "\\`") in Path("web/src/pages/Guide.tsx").read_text(encoding="utf-8")
    for decision in ("SAFE TO MERGE", "REVIEW REQUIRED", "BLOCK CHANGE"):
        assert decision in rules


def test_working_tree(tmp_path: Path) -> None:
    pytest.importorskip("mcp")
    from mcp.server.mcpserver.exceptions import ToolError

    repo = tmp_path / "repo"
    repo.mkdir()
    git = init_repo(repo)
    infra = repo / "infra"
    infra.mkdir()
    shutil.copy("examples/safe/main.tf", infra)
    (repo / "blastradius.yml").write_text("terraform_dir: infra")
    git("add", ".")
    git("commit", "-qm", "baseline")
    (repo / "blastradius.yml").write_text("invalid")
    (repo / ".gitignore").write_text("ignored.tf\n")
    (infra / "ignored.tf").write_text("invalid {")
    (repo / "other.tf").write_text("# another root")
    (infra / "main.tf").write_text("# staged")
    git("add", "infra/main.tf")
    (infra / "main.tf").write_text("# unstaged")
    shutil.copy("examples/vulnerable/main.tf", infra / "new.tf")

    def snapshot():
        return {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in repo.rglob("*") if p.is_file()}

    original = snapshot()
    result = mcp_server._check([repo], "working", str(repo), "HEAD", None)
    assert result["decision"] == "BLOCK CHANGE"
    assert snapshot() == original
    (repo / "CLAUDE.md").symlink_to("AGENTS.md")   # common, and no Terraform
    (repo / "notes").symlink_to(tmp_path)
    assert mcp_server._check([repo], "working", str(repo), "HEAD", None)["decision"] == "BLOCK CHANGE"
    (infra / "link.tf").symlink_to(tmp_path / "outside")
    with pytest.raises(ToolError, match="outside"):
        mcp_server._check([repo], "working", str(repo), "HEAD", None)


def test_working_tree_like_a_commit(tmp_path: Path) -> None:
    """Files that a sparse checkout leaves out stay in the change; an empty nested repository is no error."""
    pytest.importorskip("mcp")
    repo = tmp_path / "repo"
    repo.mkdir()
    git = init_repo(repo)
    text = Path("examples/safe/main.tf").read_text()
    profile = "  iam_instance_profile   = aws_iam_instance_profile.app.name\n"
    assert text.count(profile) == 1
    (repo / "main.tf").write_text(text.replace(profile, ""))
    (repo / "unchanged.tf").write_text("# as before")
    (repo / "rule.tf").write_text(
        'resource "aws_security_group_rule" "ssh" {\n  type = "ingress"\n  protocol = "tcp"\n  from_port = 22\n'
        '  to_port = 22\n  cidr_blocks = ["0.0.0.0/0"]\n  security_group_id = aws_security_group.web.id\n}\n')
    git("add", ".")
    git("commit", "-qm", "baseline")
    git("sparse-checkout", "set", "--no-cone", "/*", "!/rule.tf")
    assert not (repo / "rule.tf").exists()
    (repo / "main.tf").write_text(text)
    (repo / "nested").mkdir()
    git("init", "-q", "nested")
    def times():
        return {p: p.stat().st_mtime_ns for p in repo.rglob("*") if p.is_file()}

    old = {p: 10**18 for p in times()}
    for path in old:
        os.utime(path, ns=(10**18, 10**18))
    assert mcp_server._check([repo], "working", str(repo), "HEAD", None)["decision"] == "BLOCK CHANGE"
    assert times() == old


def test_demo_ai_workflow() -> None:
    pytest.importorskip("mcp")
    demo = subprocess.check_output(
        [sys.executable, "scripts/demo_ai_workflow.py"], text=True, timeout=45,
    )
    assert "BLOCK CHANGE" in demo and "SAFE TO MERGE" in demo
    assert "resolved ['br1-" in demo and "No AI model" in demo
