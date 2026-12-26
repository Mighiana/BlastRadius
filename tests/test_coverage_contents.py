"""The list at the top of docs/coverage.md leads to every part of the page."""

import re

from tests.conftest import ROOT


def anchor(title: str) -> str:
    return re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")


def test_every_part_is_in_the_list_and_every_link_works():
    text = (ROOT / "docs/coverage.md").read_text(encoding="utf-8")
    prose = re.sub(r"^```.*?^```$", "", text, flags=re.S | re.M)
    titles = [anchor(title) for title in re.findall(r"^#{2,3} (.+)$", prose, flags=re.M)]
    listed = re.findall(r"\]\(#([^)]+)\)", text.split("\n## ", 1)[0])
    assert len(titles) == len(set(titles))
    assert sorted(listed) == sorted(titles)
