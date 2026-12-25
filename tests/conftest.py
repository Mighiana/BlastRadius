from pathlib import Path

import pytest

from blastradius.graph import analyze, build_graph
from blastradius.parser import parse_directory

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
SAFE_DIR = EXAMPLES / "safe"
VULNERABLE_DIR = EXAMPLES / "vulnerable"


@pytest.fixture
def safe_config():
    return parse_directory(SAFE_DIR)


@pytest.fixture
def vulnerable_config():
    return parse_directory(VULNERABLE_DIR)


@pytest.fixture
def safe_result():
    return analyze(build_graph(parse_directory(SAFE_DIR)), "safe")


@pytest.fixture
def vulnerable_result():
    return analyze(build_graph(parse_directory(VULNERABLE_DIR)), "vulnerable")


@pytest.fixture(autouse=True)
def no_redelivery_round(request, monkeypatch):
    """A started service asks GitHub for missed deliveries; only the tests of that may."""
    if "redelivery_round" in request.fixturenames:
        return
    try:
        from blastradius.server.github_redelivery import MissedDeliveries
    except ImportError:  # the engine is tested without the server's packages
        return
    monkeypatch.setattr(MissedDeliveries, "run", lambda self: {})
