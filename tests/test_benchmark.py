import json
from pathlib import Path

import pytest

from scripts import benchmark


def test_generate() -> None:
    before, after = benchmark.generate(12, seed=7)
    assert (before, after) == benchmark.generate(12, seed=7)
    assert before.count('resource "') == 12
    changes = [
        (a, b) for a, b in zip(before.splitlines(), after.splitlines(), strict=True) if a != b
    ]
    assert len(changes) == 1
    assert "10.0.0.0/24" in changes[0][0]
    assert "0.0.0.0/0" in changes[0][1]


def test_json(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(benchmark, "SIZES", (8,))
    assert benchmark.main(["--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert set(report) == {"python", "platform", "package_version", "seed", "repeats", "results"}
    assert report["repeats"] >= 3
    assert [r["stage"] for r in report["results"]] == [
        "parse",
        "graph",
        "analysis",
        "comparison",
        "decision",
    ]
    for row in report["results"]:
        assert row["resources"] == 8
        assert row["max_ms"] >= row["median_ms"] >= 0
        assert row["peak_bytes"] >= 0


@pytest.mark.parametrize(
    ("old", "current", "options", "exit_code"),
    [
        (10, 15, [], 0),
        (10, 16, [], 1),
        (10, 16, ["--max-slowdown", "2"], 0),
        (0.01, 0.8, [], 0),
        (10, 5, [], 0),
    ],
)
def test_compare(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    old: float,
    current: float,
    options: list[str],
    exit_code: int,
) -> None:
    baseline = tmp_path / "old.json"
    baseline.write_text(
        json.dumps({"results": [{"resources": 8, "stage": "parse", "median_ms": old}]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(benchmark, "SIZES", (8,))
    monkeypatch.setattr(
        benchmark,
        "benchmark",
        lambda size: [benchmark.Result(size, "parse", current, current, 100)],
    )
    args = ["--compare", str(baseline), *options]
    assert benchmark.main([*args, "--json"]) == exit_code
    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["delta_ms"] == current - old
    assert row["regression"] == bool(exit_code)
    assert benchmark.main(args) == exit_code
    table = capsys.readouterr().out
    assert "Delta ms" in table
    assert ("FAIL" in table) == bool(exit_code)


def test_missing_baseline_row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    baseline = tmp_path / "old.json"
    baseline.write_text('{"results": []}', encoding="utf-8")
    monkeypatch.setattr(benchmark, "SIZES", (8,))
    with pytest.raises(SystemExit) as error:
        benchmark.main(["--compare", str(baseline)])
    assert error.value.code == 2
