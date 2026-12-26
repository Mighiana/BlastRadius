"""Replay a proposed edit and correction over MCP. No AI model runs here."""

import asyncio
from pathlib import Path
import sys
from typing import Any

from mcp import ClientSession, StdioServerParameters, stdio_client

ROOT = Path(__file__).resolve().parents[1]


async def main() -> None:
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "blastradius.mcp_server", "--root", str(ROOT / "examples")],
        cwd=ROOT,
    )
    async with stdio_client(params) as (reader, writer), ClientSession(reader, writer) as client:
        await client.initialize()

        async def call(tool: str, **args: str) -> dict[str, Any]:
            result = await client.call_tool(tool, args)
            if result.is_error or not result.structured_content:
                raise RuntimeError(result.content)
            return dict(result.structured_content)

        print("Replay only. No AI model runs here.")
        print("1. Proposed change: examples/safe -> examples/vulnerable")
        folders = dict(before="examples/safe", after="examples/vulnerable")
        check = await call("check_directories", **folders)
        print("2. MCP decision:", check["decision"])
        for finding in check["new_findings"]:
            print("3.", finding["id"], finding["title"])
        print("4. Restore the SSH range from examples/safe.")
        comparison = await call("compare_correction", **folders, corrected=folders["before"])
        print("5. Second decision:", comparison["after"]["decision"])
        for group, items in comparison["findings"].items():
            print("6.", group, [item["id"] for item in items])
        print(comparison.get("warning", comparison["limits"]))
        print("7. Run the same engine on the pull request. No pull request was opened.")


if __name__ == "__main__":
    asyncio.run(main())
