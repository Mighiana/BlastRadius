"""The name that people see is set in one file; technical names never follow it."""

from hashlib import sha256
import json
from pathlib import Path
import re

from blastradius.brand import BRAND, NAME

ROOT = Path(__file__).resolve().parents[1]
# Files that may still contain the written name, and why.
TECHNICAL = {
    "blastradius/github_pr.py": "User-Agent and log messages",
    "blastradius/sarif.py": "SARIF tool name, which code scanning uses to match results",
    "blastradius/actions_output.py": "SARIF tool name",
    "blastradius/server/github_publish.py": "name of the GitHub check, used in branch protection",
    "blastradius/server/fixtures.py": "generated from the bundled examples",
    "blastradius/mcp_server.py": "MCP server name in client settings",
    "blastradius/showcase.py": "repository address",
    "web/src/pages/Trust.tsx": "repository address",
    "web/src/pages/Guide.tsx": "repository address",
    "web/src/App.tsx": "repository address",
}


def written_names(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".py":
        text = re.sub(r'""".*?"""|^\s*#.*?$', "", text, flags=re.S | re.M)
    return re.findall(r".*BlastRadius.*", text)


def test_the_name_is_only_written_where_it_is_technical():
    files = [*ROOT.glob("blastradius/**/*.py"), *ROOT.glob("web/src/**/*.ts*"), ROOT / "web/index.html"]
    found = {f.relative_to(ROOT).as_posix() for f in files if ".test." not in f.name and written_names(f)}
    assert found <= set(TECHNICAL), "use blastradius.brand.NAME or brand.name from web/src/brand.ts"


def test_previews_only_replace_known_fields():
    previews = sorted((ROOT / "web/brand-previews").glob("*.json"))
    assert previews
    for path in previews:
        preview = json.loads(path.read_text(encoding="utf-8"))
        assert preview["name"] != NAME and set(preview) <= set(BRAND)


def test_a_new_name_changes_reports_but_not_technical_names(monkeypatch):
    from blastradius import report
    from blastradius.github_pr import MARKER
    from blastradius.sarif import build_sarif
    from blastradius.server.github_publish import CHECK_NAME
    from blastradius.graph import analyze, build_graph, compare
    from blastradius.parser import parse_directory

    monkeypatch.setattr(report, "TITLE", "Example Name Security Check")
    safe, risky = (analyze(build_graph(parse_directory(ROOT / "examples" / name))) for name in ("safe", "vulnerable"))
    diff = compare(safe, risky)
    comment = report.build_pr_comment(diff)
    assert comment.startswith(MARKER) and "## Example Name Security Check" in comment
    assert build_sarif(diff)["runs"][0]["tool"]["driver"]["name"] == CHECK_NAME == "BlastRadius"


def test_the_picture_for_shared_links_shows_the_current_name_and_logo():
    logo = BRAND["logo"]
    if not logo.startswith("data:"):
        logo = (ROOT / f"web/public{logo}").read_text(encoding="utf-8")
    text = "\n".join([BRAND["name"], BRAND["headline"], BRAND["tagline"], logo])
    cards = [path.name for path in (ROOT / "web/public").glob("social-*.png")]
    assert cards == [f"social-{sha256(text.encode()).hexdigest()[:8]}.png"], "run `npm run social-card` in web"
